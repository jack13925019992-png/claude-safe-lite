//! 跨平台隔离目录进程锁与自愈管理模块（ProcessLockManager）
//!
//! 设计铁律：
//! 1. 物理锁严格绑定到隔离目录 `userDataDir`（`.csl-profile.lock`），而非仅按代理名称/IP，
//!    彻底杜绝换代理后双实例互踩同一 Profile 导致指纹污染；
//! 2. 双重身份核验：同时校验 ① PID 存活（排除僵尸态 `Z`）+ ② 对应进程命令行确为目标浏览器/隔离实例
//!    且精确包含当前 `userDataDir` 路径，彻底杜绝 PID 复用误判；
//! 3. 自动自愈（Stale Lock 回收）：未通过双重核验的死锁自动清理 `.csl-profile.lock` 及 Chromium 残留锁
//!    （Unix 含悬空符号链接 `SingletonLock` / `SingletonSocket` / `SingletonCookie`，Windows 含 `lockfile`），
//!    写入 `[LOCK_RECOVERED]` 日志后无感放行；
//! 4. 精准终止红线：严禁使用 `killall Brave` / `pkill Brave` / `taskkill /IM brave.exe`，
//!    仅按命令行精确匹配当前 `userDataDir` 的 PID 执行温和终止 → 超时 2.5s 后强杀；
//! 5. Windows 端所有系统命令均强制附加 `CREATE_NO_WINDOW`，绝不弹出黑框 CMD 窗口。

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chrono::Local;
use serde::{Deserialize, Serialize};

use crate::diagnostics::sanitize_local_paths;
use crate::logger::{LogKind, Logger};

/// 自定义隔离目录进程锁文件名（原子 JSON 写入）
pub const PROFILE_LOCK_FILE_NAME: &str = ".csl-profile.lock";
/// 隔离环境代理/区域/时区绑定元信息文件名
pub const PROFILE_ENV_META_FILE_NAME: &str = ".csl-env-meta.json";

/// Chromium 在 Unix/macOS 下的残留锁文件清单
const CHROMIUM_UNIX_LOCK_FILES: &[&str] = &["SingletonLock", "SingletonSocket", "SingletonCookie"];
/// Chromium 在 Windows 下的残留锁文件清单
const CHROMIUM_WIN_LOCK_FILES: &[&str] = &["lockfile", "SingletonLock"];

/// 锁文件 `.csl-profile.lock` 原子写入的完整元数据
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProfileLockMetadata {
    pub pid: u32,
    pub user_data_dir: String,
    pub profile_name: String,
    pub proxy_id: String,
    pub executable_path: String,
    pub created_at: String,
    /// 可选记录启动时绑定的本地转发端口，便于判断后台驻留实例是否仍指向同一端口
    #[serde(default)]
    pub forwarder_port: Option<u16>,
}

/// 隔离目录绑定的防风控元信息（`.csl-env-meta.json`）
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProfileEnvMetadata {
    pub bound_proxy_key: String,
    /// 向后兼容第一阶段字段（与 `last_country_code` 保持同步）
    #[serde(default)]
    pub bound_region: Option<String>,
    /// 上次成功启动时的出口国家 ISO 二字码（如 `SG`、`US`）
    #[serde(default)]
    pub last_country_code: Option<String>,
    /// 上次成功启动时的可读出口地区名（如 `新加坡 (SG)`）
    #[serde(default)]
    pub last_region_name: Option<String>,
    pub bound_timezone: String,
    pub bound_lang: String,
    pub updated_at: String,
}

impl ProfileEnvMetadata {
    /// 获取有效历史国家码（优先读取 `last_country_code`，兼容旧版 `bound_region`）
    pub fn effective_country_code(&self) -> Option<String> {
        self.last_country_code
            .as_deref()
            .or(self.bound_region.as_deref())
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty())
    }
}

/// 隔离环境跨地区切换防串号提示信息
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CountrySwitchPrompt {
    pub env_name: String,
    pub previous_country_code: String,
    pub previous_region_name: String,
    pub current_country_code: String,
    pub current_region_name: String,
    pub target_timezone: String,
    pub target_lang: String,
}

/// 启动前出口国家比对决策结果
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CountrySwitchDecision {
    /// 首次启动、出口国家一致或暂无出口国家信息，直接无感放行
    Allow,
    /// 检测到同一隔离环境跨国家切换，需由用户二次确认以防串号风控
    RequireConfirm(CountrySwitchPrompt),
}

/// 更换代理/地区时的防风控对齐检查结果
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvAlignmentNotice {
    pub changed: bool,
    pub message: Option<String>,
}

/// 单次检锁结果
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockInspectOutcome {
    /// 目录无锁且无存活隔离进程，可直接启动
    Free,
    /// 发现僵尸锁/失效锁并已自动回收自愈，可直接放行启动
    StaleRecovered {
        reason: String,
        cleaned_files: Vec<String>,
    },
    /// 经双重身份核验，确实存在匹配当前 `userDataDir` 的存活隔离进程
    Active {
        pids: Vec<u32>,
        metadata: Option<ProfileLockMetadata>,
    },
}

/// 供诊断报告展示的脱敏锁状态快照
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LockDiagnosticSnapshot {
    pub user_data_dir: String,
    pub lock_file_present: bool,
    pub lock_metadata: Option<ProfileLockMetadata>,
    pub matching_alive_pids: Vec<u32>,
    pub last_check_result: String,
    pub last_recovery_event: Option<String>,
}

/// 最近一次检锁/自愈记录（供「复制诊断信息」输出）
struct LastLockAudit {
    last_check_result: String,
    last_recovery_event: Option<String>,
}

/// 全局跨平台进程锁管理器
pub struct ProcessLockManager {
    last_audit: Mutex<LastLockAudit>,
}

impl Default for ProcessLockManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessLockManager {
    pub fn new() -> Self {
        Self {
            last_audit: Mutex::new(LastLockAudit {
                last_check_result: "尚未执行检锁".to_string(),
                last_recovery_event: None,
            }),
        }
    }

    pub fn record_check_result(&self, summary: impl Into<String>, recovery: Option<String>) {
        if let Ok(mut g) = self.last_audit.lock() {
            g.last_check_result = summary.into();
            if let Some(rec) = recovery {
                g.last_recovery_event = Some(rec);
            }
        }
    }

    /// 规范化用于命令行匹配的路径候选（同时保留原始路径与 `canonicalize` 后路径，兼容 macOS `/var` -> `/private/var`）
    pub fn path_match_candidates(user_data_dir: &Path) -> Vec<String> {
        let mut raw_variants: Vec<String> = Vec::new();
        let raw = user_data_dir.to_string_lossy().to_string();
        if !raw.trim().is_empty() {
            raw_variants.push(normalize_path_str(&raw));
        }
        if let Ok(canon) = fs::canonicalize(user_data_dir) {
            let c_str = normalize_path_str(&canon.to_string_lossy());
            if !c_str.is_empty() && !raw_variants.contains(&c_str) {
                raw_variants.push(c_str);
            }
        }
        #[cfg(target_os = "macos")]
        {
            // 处理目录尚未创建或 canonicalize 失败时的 /var 与 /private/var 等价映射
            let mut extra = Vec::new();
            for v in &raw_variants {
                if let Some(rest) = v.strip_prefix("/private/var/") {
                    extra.push(format!("/var/{}", rest));
                } else if let Some(rest) = v.strip_prefix("/var/") {
                    extra.push(format!("/private/var/{}", rest));
                }
            }
            for e in extra {
                if !raw_variants.contains(&e) {
                    raw_variants.push(e);
                }
            }
        }
        raw_variants
    }

    /// 读取隔离目录的自定义锁元数据（若存在且可解析）
    pub fn read_lock_metadata(user_data_dir: &Path) -> Option<ProfileLockMetadata> {
        let lock_path = user_data_dir.join(PROFILE_LOCK_FILE_NAME);
        let content = fs::read_to_string(&lock_path).ok()?;
        serde_json::from_str::<ProfileLockMetadata>(&content).ok()
    }

    /// 原子写入 `.csl-profile.lock` 锁元数据文件
    pub fn write_lock_metadata(
        user_data_dir: &Path,
        meta: &ProfileLockMetadata,
    ) -> Result<PathBuf, String> {
        fs::create_dir_all(user_data_dir)
            .map_err(|e| format!("创建隔离目录失败: {}", e))?;
        let lock_path = user_data_dir.join(PROFILE_LOCK_FILE_NAME);
        let serialized = serde_json::to_string_pretty(meta)
            .map_err(|e| format!("序列化进程锁元数据失败: {}", e))?;
        atomic_write_file(&lock_path, serialized.as_bytes())
            .map_err(|e| format!("原子写入进程锁文件失败: {}", e))?;
        Ok(lock_path)
    }

    /// 释放并清理 `.csl-profile.lock` 及 Chromium 残留锁（支持悬空符号链接）
    pub fn cleanup_lock_files(user_data_dir: &Path) -> Vec<String> {
        let mut cleaned = Vec::new();
        let custom_lock = user_data_dir.join(PROFILE_LOCK_FILE_NAME);
        if remove_path_even_if_dangling_symlink(&custom_lock) {
            cleaned.push(PROFILE_LOCK_FILE_NAME.to_string());
        }

        let chromium_files = if cfg!(windows) {
            CHROMIUM_WIN_LOCK_FILES
        } else {
            CHROMIUM_UNIX_LOCK_FILES
        };

        for name in chromium_files {
            let p = user_data_dir.join(name);
            if remove_path_even_if_dangling_symlink(&p) {
                cleaned.push((*name).to_string());
            }
        }
        cleaned
    }

    /// 只读读取隔离目录的防风控国家/地区绑定元信息
    pub fn read_env_metadata(user_data_dir: &Path) -> Option<ProfileEnvMetadata> {
        let meta_path = user_data_dir.join(PROFILE_ENV_META_FILE_NAME);
        fs::read_to_string(&meta_path)
            .ok()
            .and_then(|txt| serde_json::from_str::<ProfileEnvMetadata>(&txt).ok())
    }

    /// 启动前防串号国家比对（只读，不修改磁盘元数据）：
    /// - 首次启动或无历史国家记录 → `Allow`
    /// - 出口国家一致 → `Allow`
    /// - 出口国家发生变更（如 `SG -> US`）→ `RequireConfirm(...)`
    pub fn evaluate_country_switch(
        user_data_dir: &Path,
        env_name: &str,
        current_country_code: Option<&str>,
        current_region_name: Option<&str>,
        target_timezone: &str,
        target_lang: &str,
    ) -> CountrySwitchDecision {
        let Some(cur_code) = current_country_code
            .map(|c| c.trim().to_ascii_uppercase())
            .filter(|c| !c.is_empty())
        else {
            return CountrySwitchDecision::Allow;
        };

        let Some(prev) = Self::read_env_metadata(user_data_dir) else {
            return CountrySwitchDecision::Allow;
        };

        let Some(prev_code) = prev.effective_country_code() else {
            return CountrySwitchDecision::Allow;
        };

        if prev_code == cur_code {
            return CountrySwitchDecision::Allow;
        }

        let prev_region = prev
            .last_region_name
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| crate::checker::format_country_display(&prev_code));
        let cur_region = current_region_name
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| crate::checker::format_country_display(&cur_code));

        CountrySwitchDecision::RequireConfirm(CountrySwitchPrompt {
            env_name: env_name.to_string(),
            previous_country_code: prev_code,
            previous_region_name: prev_region,
            current_country_code: cur_code,
            current_region_name: cur_region,
            target_timezone: target_timezone.to_string(),
            target_lang: target_lang.to_string(),
        })
    }

    /// 读取并检查隔离目录的防风控代理/地区/时区绑定元信息，并自动写入最新对齐配置
    pub fn sync_env_binding_metadata(
        user_data_dir: &Path,
        proxy_key: &str,
        region: Option<&str>,
        timezone: &str,
        lang: &str,
        logger: Option<&Logger>,
    ) -> EnvAlignmentNotice {
        let meta_path = user_data_dir.join(PROFILE_ENV_META_FILE_NAME);
        let prev = Self::read_env_metadata(user_data_dir);

        let normalized_region = region
            .map(|r| r.trim().to_ascii_uppercase())
            .filter(|r| !r.is_empty());
        let region_display_name = normalized_region
            .as_deref()
            .map(crate::checker::format_country_display);

        let mut notice = EnvAlignmentNotice {
            changed: false,
            message: None,
        };

        if let Some(old) = prev {
            let old_code = old.effective_country_code();
            let proxy_changed = old.bound_proxy_key != proxy_key;
            let region_changed = match (&old_code, &normalized_region) {
                (Some(a), Some(b)) => a != b,
                _ => false,
            };
            let tz_changed = old.bound_timezone != timezone;

            if proxy_changed || region_changed || tz_changed {
                notice.changed = true;
                let region_desc = match (&old_code, &normalized_region) {
                    (Some(a), Some(b)) if a != b => format!("地区 {} → {}", a, b),
                    (_, Some(b)) => format!("地区 {}", b),
                    _ => format!("时区 {} → {}", old.bound_timezone, timezone),
                };
                let msg = format!(
                    "检测到当前隔离环境更换了代理或出口配置（{}），已自动重新对齐时区（{}）与语言（{}）；若用于切换新账号，建议先执行「一键净化环境」",
                    region_desc, timezone, lang
                );
                if let Some(l) = logger {
                    l.warn(LogKind::Launch, format!("[ENV_PROXY_CHANGED] {}", msg));
                }
                notice.message = Some(msg);
            }
        }

        let next = ProfileEnvMetadata {
            bound_proxy_key: proxy_key.to_string(),
            bound_region: normalized_region.clone(),
            last_country_code: normalized_region,
            last_region_name: region_display_name,
            bound_timezone: timezone.to_string(),
            bound_lang: lang.to_string(),
            updated_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        };

        if let Ok(serialized) = serde_json::to_string_pretty(&next) {
            let _ = fs::create_dir_all(user_data_dir);
            let _ = atomic_write_file(&meta_path, serialized.as_bytes());
        }

        notice
    }

    /// 双重身份核验并自动自愈 Stale Lock：
    /// 1. 核验自定义 `.csl-profile.lock`（若存在）：PID 是否存活 + 进程命令行是否精确匹配当前 `userDataDir`；
    /// 2. 核验 Chromium `SingletonLock` / `lockfile` 对应的进程及系统中全部进程命令行是否精确匹配当前 `userDataDir`；
    /// 3. 若未发现任何合法存活隔离进程但存在残锁文件，自动清理并写入 `[LOCK_RECOVERED]` 日志后放行！
    pub fn inspect_and_recover(
        &self,
        user_data_dir: &Path,
        expected_exe: Option<&Path>,
        logger: Option<&Logger>,
    ) -> LockInspectOutcome {
        let existing_meta = Self::read_lock_metadata(user_data_dir);
        let lock_file_present = path_exists_or_symlink(&user_data_dir.join(PROFILE_LOCK_FILE_NAME));
        let chromium_lock_present = has_any_chromium_lock_file(user_data_dir);

        let effective_exe_str = existing_meta
            .as_ref()
            .map(|m| m.executable_path.as_str())
            .or_else(|| expected_exe.and_then(|p| p.to_str()));

        let mut verified_pids: Vec<u32> = Vec::new();
        let mut stale_reasons: Vec<String> = Vec::new();

        // 1. 若存在自定义锁文件，优先对其进行严格的双重身份核验
        if let Some(ref meta) = existing_meta {
            if is_pid_alive(meta.pid) {
                match get_process_cmdline(meta.pid) {
                    Some(cmdline)
                        if matches_isolated_process(
                            &cmdline,
                            user_data_dir,
                            Some(meta.executable_path.as_str()),
                        ) =>
                    {
                        verified_pids.push(meta.pid);
                    }
                    Some(_) => {
                        stale_reasons.push(format!(
                            "锁记录 PID={} 已复用为非目标隔离进程（命令行不匹配当前 userDataDir）",
                            meta.pid
                        ));
                    }
                    None => {
                        stale_reasons.push(format!(
                            "锁记录 PID={} 无法读取命令行（进程已退出或不可验证）",
                            meta.pid
                        ));
                    }
                }
            } else {
                stale_reasons.push(format!("锁记录 PID={} 已不存在（崩溃或强杀残留）", meta.pid));
            }
        } else if lock_file_present {
            stale_reasons.push("自定义锁文件损坏或无法解析 JSON".to_string());
        }

        // 2. 扫描全系统进程中命令行严格匹配当前 `userDataDir` 的存活隔离进程（涵盖无自定义锁但有真实孤儿 Brave 存活的情况）
        let scanned_pids = find_processes_for_user_data_dir(user_data_dir, effective_exe_str);
        for pid in scanned_pids {
            if !verified_pids.contains(&pid) {
                verified_pids.push(pid);
            }
        }

        // 3. Unix 下若仍无匹配进程但存在 Chromium `SingletonLock`，核验其目标 PID 是否已失活或复用
        #[cfg(unix)]
        if verified_pids.is_empty() {
            let singleton_lock = user_data_dir.join("SingletonLock");
            if let Ok(target) = fs::read_link(&singleton_lock) {
                let target_str = target.to_string_lossy();
                if let Some((_, pid_str)) = target_str.rsplit_once('-') {
                    if let Ok(pid) = pid_str.trim().parse::<u32>() {
                        if !is_pid_alive(pid) {
                            stale_reasons.push(format!(
                                "Chromium SingletonLock 指向已退出 PID={}",
                                pid
                            ));
                        } else if let Some(cmdline) = get_process_cmdline(pid) {
                            if matches_isolated_process(&cmdline, user_data_dir, effective_exe_str) {
                                verified_pids.push(pid);
                            } else {
                                stale_reasons.push(format!(
                                    "Chromium SingletonLock 指向 PID={} 但已被无关进程复用",
                                    pid
                                ));
                            }
                        } else {
                            stale_reasons.push(format!(
                                "Chromium SingletonLock 指向不可验证 PID={}",
                                pid
                            ));
                        }
                    } else {
                        stale_reasons.push("Chromium SingletonLock 格式异常".to_string());
                    }
                } else {
                    stale_reasons.push("Chromium SingletonLock 缺少 PID 后缀".to_string());
                }
            } else if chromium_lock_present {
                stale_reasons.push("检测到残留 Chromium Singleton 锁文件但无对应存活隔离进程".to_string());
            }
        }

        #[cfg(windows)]
        if verified_pids.is_empty() && chromium_lock_present {
            // Windows 兜底：若存在 lockfile 且被独占句柄锁定，再结合进程扫描确认是否为残留文件
            if is_windows_lockfile_exclusively_held(user_data_dir) {
                // 即使 powershell 扫描因策略受限未返回，若确实存在对应元数据 PID 存活则保留，否则说明被其他进程锁定
                if let Some(ref meta) = existing_meta {
                    if is_pid_alive(meta.pid)
                        && get_process_cmdline(meta.pid)
                            .map(|c| matches_isolated_process(&c, user_data_dir, effective_exe_str))
                            .unwrap_or(false)
                    {
                        verified_pids.push(meta.pid);
                    }
                }
            }
            if verified_pids.is_empty() {
                stale_reasons.push("检测到残留 Windows lockfile 但无匹配的存活隔离进程".to_string());
            }
        }

        if !verified_pids.is_empty() {
            verified_pids.sort_unstable();
            verified_pids.dedup();
            let summary = format!(
                "活跃锁定（匹配当前隔离目录的存活进程数: {}）",
                verified_pids.len()
            );
            self.record_check_result(summary, None);
            return LockInspectOutcome::Active {
                pids: verified_pids,
                metadata: existing_meta,
            };
        }

        // 4. 无合法存活隔离进程：若存在任何残留锁文件，立即自动自愈清理并无感放行！
        if lock_file_present || chromium_lock_present {
            let cleaned_files = Self::cleanup_lock_files(user_data_dir);
            let reason = if stale_reasons.is_empty() {
                "检测到残留锁文件且无匹配存活隔离进程".to_string()
            } else {
                stale_reasons.join("；")
            };
            let log_msg = format!(
                "[LOCK_RECOVERED] 自动回收隔离目录僵尸锁并放行启动 | 原因={} | 已清理={:?} | 目录={}",
                reason,
                cleaned_files,
                sanitize_local_paths(&user_data_dir.to_string_lossy())
            );
            if let Some(l) = logger {
                l.warn(LogKind::Launch, &log_msg);
            }
            self.record_check_result(
                format!("已自愈回收 {} 个残锁文件并放行", cleaned_files.len()),
                Some(log_msg),
            );
            return LockInspectOutcome::StaleRecovered {
                reason,
                cleaned_files,
            };
        }

        self.record_check_result("空闲（无锁冲突）", None);
        LockInspectOutcome::Free
    }

    /// 只读检查某隔离目录当前是否有经双重核验存活的隔离进程（不修改任何文件）
    pub fn has_verified_active_process(
        user_data_dir: &Path,
        expected_exe: Option<&Path>,
    ) -> bool {
        let existing_meta = Self::read_lock_metadata(user_data_dir);
        let exe_str = existing_meta
            .as_ref()
            .map(|m| m.executable_path.as_str())
            .or_else(|| expected_exe.and_then(|p| p.to_str()));

        if let Some(ref meta) = existing_meta {
            if is_pid_alive(meta.pid) {
                if let Some(cmdline) = get_process_cmdline(meta.pid) {
                    if matches_isolated_process(&cmdline, user_data_dir, Some(&meta.executable_path))
                    {
                        return true;
                    }
                }
            }
        }

        !find_processes_for_user_data_dir(user_data_dir, exe_str).is_empty()
    }

    /// 精准终止命令行严格匹配当前 `userDataDir` 的隔离进程（绝不误杀用户日常 Brave 浏览器）：
    /// 先温和终止（SIGTERM / WM_CLOSE），超时 `grace`（默认 2.5s）后对仍存活的精准强杀，确认全部退出并清理锁文件。
    pub fn terminate_isolated_processes(
        &self,
        user_data_dir: &Path,
        expected_exe: Option<&Path>,
        grace: Duration,
        logger: Option<&Logger>,
    ) -> Result<usize, String> {
        let existing_meta = Self::read_lock_metadata(user_data_dir);
        let exe_str = existing_meta
            .as_ref()
            .map(|m| m.executable_path.as_str())
            .or_else(|| expected_exe.and_then(|p| p.to_str()));

        let mut target_pids = find_processes_for_user_data_dir(user_data_dir, exe_str);
        if let Some(ref meta) = existing_meta {
            if is_pid_alive(meta.pid) {
                if let Some(cmdline) = get_process_cmdline(meta.pid) {
                    if matches_isolated_process(&cmdline, user_data_dir, Some(&meta.executable_path))
                        && !target_pids.contains(&meta.pid)
                    {
                        target_pids.push(meta.pid);
                    }
                }
            }
        }

        if target_pids.is_empty() {
            let cleaned = Self::cleanup_lock_files(user_data_dir);
            if !cleaned.is_empty() {
                if let Some(l) = logger {
                    l.info(
                        LogKind::Launch,
                        format!(
                            "[LOCK_RECOVERED] 精准重启前未发现存活隔离进程，已清理残留锁 {:?}",
                            cleaned
                        ),
                    );
                }
            }
            return Ok(0);
        }

        target_pids.sort_unstable();
        target_pids.dedup();
        let initial_count = target_pids.len();

        if let Some(l) = logger {
            l.info(
                LogKind::Launch,
                format!(
                    "开始精准终止当前隔离目录的 {} 个进程（PID={:?}，不触碰日常浏览器）",
                    initial_count, target_pids
                ),
            );
        }

        // 第一步：温和终止（Unix SIGTERM / Windows 优雅关闭）
        send_graceful_terminate(&target_pids);

        let deadline = Instant::now() + grace;
        while Instant::now() < deadline {
            let remaining: Vec<u32> = target_pids
                .iter()
                .copied()
                .filter(|&pid| {
                    is_pid_alive(pid)
                        && get_process_cmdline(pid)
                            .map(|c| matches_isolated_process(&c, user_data_dir, exe_str))
                            .unwrap_or(false)
                })
                .collect();
            if remaining.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }

        // 第二步：超过宽限期仍存活的匹配进程（含可能新派生的同 userDataDir 子进程）精准强杀
        let mut stubborn_pids = find_processes_for_user_data_dir(user_data_dir, exe_str);
        for &pid in &target_pids {
            if is_pid_alive(pid)
                && get_process_cmdline(pid)
                    .map(|c| matches_isolated_process(&c, user_data_dir, exe_str))
                    .unwrap_or(false)
                && !stubborn_pids.contains(&pid)
            {
                stubborn_pids.push(pid);
            }
        }

        if !stubborn_pids.is_empty() {
            if let Some(l) = logger {
                l.warn(
                    LogKind::Launch,
                    format!(
                        "温和终止超时 ({:?})，对仍存活的隔离进程执行精准强杀: PID={:?}",
                        grace, stubborn_pids
                    ),
                );
            }
            send_force_kill(&stubborn_pids);

            let kill_deadline = Instant::now() + Duration::from_millis(1500);
            while Instant::now() < kill_deadline {
                let still_up = find_processes_for_user_data_dir(user_data_dir, exe_str);
                if still_up.is_empty() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(80));
            }
        }

        // 最终确认是否完全退出
        let leftovers = find_processes_for_user_data_dir(user_data_dir, exe_str);
        if !leftovers.is_empty() {
            return Err(format!(
                "仍有 {} 个隔离进程未能退出 (PID={:?})",
                leftovers.len(),
                leftovers
            ));
        }

        let cleaned = Self::cleanup_lock_files(user_data_dir);
        if let Some(l) = logger {
            l.info(
                LogKind::Launch,
                format!(
                    "已彻底终止 {} 个隔离进程并清理锁文件 {:?}",
                    initial_count, cleaned
                ),
            );
        }
        self.record_check_result(
            format!("已精准终止 {} 个隔离进程并清理残锁", initial_count),
            None,
        );

        Ok(initial_count)
    }

    /// 扫描整个 `sandbox/` 目录下所有隔离 Profile，安全清理全部已失活目录的残锁与 Chromium `Singleton*` 残留文件
    pub fn sweep_all_stale_locks(&self, sandbox_root: &Path, logger: Option<&Logger>) -> usize {
        if !sandbox_root.is_dir() {
            return 0;
        }
        let mut recovered_dirs = 0usize;
        if let Ok(entries) = fs::read_dir(sandbox_root) {
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_dir() {
                    continue;
                }
                if matches!(
                    self.inspect_and_recover(&p, None, logger),
                    LockInspectOutcome::StaleRecovered { .. }
                ) {
                    recovered_dirs += 1;
                }
            }
        }
        recovered_dirs
    }

    /// 采集面向诊断报告的脱敏锁与进程快照
    pub fn diagnostic_snapshot(&self, user_data_dir: &Path) -> LockDiagnosticSnapshot {
        let lock_file_present = path_exists_or_symlink(&user_data_dir.join(PROFILE_LOCK_FILE_NAME));
        let raw_meta = Self::read_lock_metadata(user_data_dir);
        let exe_str = raw_meta.as_ref().map(|m| m.executable_path.as_str());
        let matching_alive_pids = find_processes_for_user_data_dir(user_data_dir, exe_str);

        let sanitized_meta = raw_meta.map(|mut m| {
            m.user_data_dir = sanitize_local_paths(&m.user_data_dir);
            m.executable_path = sanitize_local_paths(&m.executable_path);
            m
        });

        let (last_check_result, last_recovery_event) = self
            .last_audit
            .lock()
            .map(|g| (g.last_check_result.clone(), g.last_recovery_event.clone()))
            .unwrap_or_else(|_| ("未知".to_string(), None));

        LockDiagnosticSnapshot {
            user_data_dir: sanitize_local_paths(&user_data_dir.to_string_lossy()),
            lock_file_present,
            lock_metadata: sanitized_meta,
            matching_alive_pids,
            last_check_result,
            last_recovery_event,
        }
    }
}

/// 尝试无感唤起当前隔离 Brave 实例或为其打开一个新窗口（绝不触碰用户普通 Brave）
pub fn try_focus_or_open_isolated_window(
    user_data_dir: &Path,
    executable_path: &Path,
    target_url: &str,
    active_pids: &[u32],
    logger: Option<&Logger>,
) -> Result<String, String> {
    #[cfg(target_os = "macos")]
    {
        use std::ffi::OsString;
        use std::process::{Command, Stdio};

        // 1. 直接调用独立 Brave 二进制并携带 `--user-data-dir=<dir>` 打开新窗口：
        //    Chromium/Brave 检测到同一 userDataDir 已有存活主进程时，会经该隔离目录的 SingletonSocket 精准打开新标签页/新窗口，
        //    绝不会把请求发给用户日常使用的普通 Brave 实例。
        let mut user_data_arg = OsString::from("--user-data-dir=");
        user_data_arg.push(user_data_dir.as_os_str());

        let mut opened_new_window = false;
        if executable_path.is_file() {
            if let Ok(mut child) = Command::new(executable_path)
                .arg(&user_data_arg)
                .arg("--new-window")
                .arg(target_url)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                // Chromium 单实例转发进程通常在数百毫秒内完成移交并退出
                let wait_deadline = Instant::now() + Duration::from_millis(1200);
                while Instant::now() < wait_deadline {
                    if let Ok(Some(status)) = child.try_wait() {
                        opened_new_window = status.success();
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(80));
                }
                if !opened_new_window {
                    // 若仍存活，说明新窗口句柄已拉起
                    opened_new_window = true;
                }
            }
        }

        // 2. 通过精确 unix PID 将该隔离 Brave 进程置前（不按应用名激活，避免误切到普通 Brave）
        let mut focused_by_pid = false;
        for &pid in active_pids {
            let script = format!(
                "tell application \"System Events\" to set frontmost of (first process whose unix id is {}) to true",
                pid
            );
            if let Ok(out) = Command::new("/usr/bin/osascript")
                .args(["-e", &script])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
            {
                if out.success() {
                    focused_by_pid = true;
                    break;
                }
            }
        }

        if opened_new_window || focused_by_pid {
            let msg = if opened_new_window {
                "已为该隔离安全浏览器实例打开并唤起窗口".to_string()
            } else {
                "已将运行中的安全浏览器窗口置前显示".to_string()
            };
            if let Some(l) = logger {
                l.info(LogKind::Launch, format!("macOS 隔离实例唤起成功: {}", msg));
            }
            return Ok(msg);
        }

        Err("未能唤起后台驻留的隔离安全浏览器窗口，请点击「关闭此隔离实例并重启」".to_string())
    }

    #[cfg(windows)]
    {
        use std::ffi::OsString;
        use std::process::{Command, Stdio};

        let mut user_data_arg = OsString::from("--user-data-dir=");
        user_data_arg.push(user_data_dir.as_os_str());

        if executable_path.is_file() {
            if Command::new(executable_path)
                .arg(&user_data_arg)
                .arg("--new-window")
                .arg(target_url)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .is_ok()
            {
                let msg = "已为该隔离安全浏览器实例唤起窗口".to_string();
                if let Some(l) = logger {
                    l.info(LogKind::Launch, &msg);
                }
                return Ok(msg);
            }
        }

        let _ = active_pids;
        Err("未能唤起已运行的隔离安全浏览器窗口，请点击「关闭此隔离实例并重启」".to_string())
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = (user_data_dir, executable_path, target_url, active_pids, logger);
        Err("当前环境不支持自动唤起已有窗口，请点击「关闭此隔离实例并重启」".to_string())
    }
}

// ============================================================================
// 内部跨平台进程探测、命令行精确匹配与安全文件操作实现
// ============================================================================

fn normalize_path_str(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
    #[cfg(windows)]
    {
        let slashed = trimmed.replace('/', "\\");
        let without_unc = slashed.strip_prefix(r"\\?\").unwrap_or(&slashed);
        without_unc.trim_end_matches('\\').to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        let s = trimmed.trim_end_matches('/');
        if s.is_empty() && trimmed.starts_with('/') {
            "/".to_string()
        } else {
            s.to_string()
        }
    }
}

fn path_exists_or_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn remove_path_even_if_dangling_symlink(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
        fs::remove_dir_all(path).is_ok()
    } else {
        fs::remove_file(path).is_ok()
    }
}

fn has_any_chromium_lock_file(user_data_dir: &Path) -> bool {
    let list = if cfg!(windows) {
        CHROMIUM_WIN_LOCK_FILES
    } else {
        CHROMIUM_UNIX_LOCK_FILES
    };
    list.iter()
        .any(|name| path_exists_or_symlink(&user_data_dir.join(name)))
}

/// 原子写入小文件：临时文件 + `sync_all()` + 原子重命名替换
pub fn atomic_write_file(dest: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = dest
        .parent()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "目标缺少父目录"))?;
    fs::create_dir_all(parent)?;

    let file_name = dest
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "tmp".to_string());
    let tmp_path = parent.join(format!(
        ".{}.tmp.{}.{}",
        file_name,
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));

    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }

    match fs::rename(&tmp_path, dest) {
        Ok(()) => Ok(()),
        Err(rename_err) => {
            #[cfg(windows)]
            {
                // Windows 下目标文件已存在时 rename 可能报错，尝试安全替换
                if dest.exists() {
                    let _ = fs::remove_file(dest);
                    if fs::rename(&tmp_path, dest).is_ok() {
                        return Ok(());
                    }
                }
            }
            let _ = fs::remove_file(&tmp_path);
            Err(rename_err)
        }
    }
}

/// 判断给定进程命令行是否属于当前 `userDataDir` 的合法隔离浏览器进程（双重身份核验核心函数）
pub fn matches_isolated_process(
    cmdline: &str,
    user_data_dir: &Path,
    expected_exe: Option<&str>,
) -> bool {
    let trimmed = cmdline.trim();
    if trimmed.is_empty() {
        return false;
    }

    let cmd_lower = trimmed.to_ascii_lowercase();
    // 严禁把系统查询工具或本客户端自身误判为浏览器进程
    if cmd_lower.contains("claude-safe-lite")
        || cmd_lower.starts_with("/bin/ps ")
        || cmd_lower.starts_with("ps ")
        || cmd_lower.contains("win32_process")
    {
        return false;
    }

    // 必须明确包含 `--user-data-dir` 参数且携带精确的当前隔离目录路径（防前缀撞车：如 `/sandbox/p1` 不得误匹配 `/sandbox/p10`）
    let candidates = ProcessLockManager::path_match_candidates(user_data_dir);
    if candidates.is_empty() {
        return false;
    }

    let normalized_cmd = if cfg!(windows) {
        trimmed.replace('/', "\\").to_ascii_lowercase()
    } else {
        trimmed.to_string()
    };

    let has_exact_user_data_dir = candidates.iter().any(|cand| {
        let eq_pat = format!("--user-data-dir={}", cand);
        let sp_pat = format!("--user-data-dir {}", cand);
        let quoted_eq = format!("--user-data-dir=\"{}\"", cand);
        let quoted_sp = format!("--user-data-dir \"{}\"", cand);
        contains_path_boundary(&normalized_cmd, &eq_pat)
            || contains_path_boundary(&normalized_cmd, &sp_pat)
            || normalized_cmd.contains(&quoted_eq)
            || normalized_cmd.contains(&quoted_sp)
    });

    if !has_exact_user_data_dir {
        return false;
    }

    // 核验进程身份确为 Brave / Chromium，或严格匹配锁文件中记录的自定义可执行路径（支持测试用 mock 隔离进程）
    let is_chromium_family = cmd_lower.contains("brave")
        || cmd_lower.contains("chromium")
        || cmd_lower.contains("chrome");
    if is_chromium_family {
        return true;
    }

    if let Some(exe) = expected_exe {
        let exe_norm = normalize_path_str(exe);
        if !exe_norm.is_empty() && normalized_cmd.contains(&exe_norm) {
            return true;
        }
        if let Some(fname) = Path::new(exe).file_name().and_then(|n| n.to_str()) {
            let fname_norm = if cfg!(windows) {
                fname.to_ascii_lowercase()
            } else {
                fname.to_string()
            };
            if !fname_norm.is_empty() && normalized_cmd.contains(&fname_norm) {
                return true;
            }
        }
    }

    false
}

/// 路径边界匹配：匹配模式后必须紧跟字符串结尾、空白字符、引号或路径分隔符结尾（避免 `/p1` 误命中 `/p1__env_2`）
fn contains_path_boundary(haystack: &str, needle: &str) -> bool {
    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(needle) {
        let idx = start + rel;
        let end = idx + needle.len();
        let after_ok = match haystack[end..].chars().next() {
            None => true,
            Some(c) if c.is_whitespace() || matches!(c, '"' | '\'' | ';' | ',' | ')') => true,
            // 允许目录末尾多一个 `/` 或 `\` 紧跟空白/结尾
            Some('/' | '\\') => match haystack[end + 1..].chars().next() {
                None => true,
                Some(c) => c.is_whitespace() || matches!(c, '"' | '\'' | ';' | ','),
            },
            _ => false,
        };
        if after_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

/// 判断给定 PID 是否真实存活（Unix 排除 `<defunct>` 僵尸态；Windows 用原生 Win32 API 零黑框查询）
pub fn is_pid_alive(pid: u32) -> bool {
    if pid <= 1 {
        return false;
    }

    #[cfg(unix)]
    {
        let rc = unsafe { libc::kill(pid as i32, 0) };
        let exists = rc == 0
            || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
        if !exists {
            return false;
        }
        // 排除僵尸态（Z）进程，防止子进程刚退出未 wait 期间被误判为存活
        if let Ok(out) = std::process::Command::new("/bin/ps")
            .args(["-p", &pid.to_string(), "-o", "stat="])
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
        {
            if out.status.success() {
                let stat = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if stat.is_empty() || stat.starts_with('Z') {
                    return false;
                }
            }
        }
        true
    }

    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };

        const STILL_ACTIVE: u32 = 259;
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return false;
        }
        let mut exit_code: u32 = 0;
        let ok = unsafe { GetExitCodeProcess(handle, &mut exit_code) };
        unsafe {
            CloseHandle(handle);
        }
        ok != 0 && exit_code == STILL_ACTIVE
    }
}

/// 读取指定 PID 的完整命令行字符串（macOS/Unix 使用 `-ww` 防止超长命令行被截断；Windows 使用 `CREATE_NO_WINDOW` 零黑框）
pub fn get_process_cmdline(pid: u32) -> Option<String> {
    if pid <= 1 {
        return None;
    }

    #[cfg(unix)]
    {
        let out = std::process::Command::new("/bin/ps")
            .args(["-ww", "-p", &pid.to_string(), "-o", "args="])
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

        let script = format!(
            "$p = Get-CimInstance Win32_Process -Filter \"ProcessId={}\" -ErrorAction SilentlyContinue; if ($p) {{ $p.CommandLine }}",
            pid
        );
        let out = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }
}

/// 扫描系统中所有命令行精确匹配当前 `userDataDir` 的存活隔离进程 PID 列表
pub fn find_processes_for_user_data_dir(
    user_data_dir: &Path,
    expected_exe: Option<&str>,
) -> Vec<u32> {
    let self_pid = std::process::id();
    let mut matched = Vec::new();

    #[cfg(unix)]
    {
        if let Ok(out) = std::process::Command::new("/bin/ps")
            .args(["-ww", "-axo", "pid=,stat=,args="])
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    let trimmed = line.trim_start();
                    let Some((pid_str, rest)) = trimmed.split_once(char::is_whitespace) else {
                        continue;
                    };
                    let Ok(pid) = pid_str.trim().parse::<u32>() else {
                        continue;
                    };
                    if pid <= 1 || pid == self_pid {
                        continue;
                    }
                    let rest_trimmed = rest.trim_start();
                    let Some((stat_str, args_str)) = rest_trimmed.split_once(char::is_whitespace)
                    else {
                        continue;
                    };
                    if stat_str.starts_with('Z') {
                        continue;
                    }
                    if matches_isolated_process(args_str, user_data_dir, expected_exe) {
                        matched.push(pid);
                    }
                }
            }
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

        let ps_script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$procs = Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -and $_.CommandLine -like '*--user-data-dir*' }
foreach ($p in $procs) {
  Write-Output ("$($p.ProcessId)`t$($p.CommandLine)")
}
"#;
        if let Ok(out) = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", ps_script])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    let Some((pid_str, cmdline)) = line.split_once('\t') else {
                        continue;
                    };
                    let Ok(pid) = pid_str.trim().parse::<u32>() else {
                        continue;
                    };
                    if pid <= 4 || pid == self_pid {
                        continue;
                    }
                    if matches_isolated_process(cmdline, user_data_dir, expected_exe) {
                        matched.push(pid);
                    }
                }
            }
        }
    }

    matched.sort_unstable();
    matched.dedup();
    matched
}

#[cfg(windows)]
fn is_windows_lockfile_exclusively_held(user_data_dir: &Path) -> bool {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;

    let lockfile = user_data_dir.join("lockfile");
    if !lockfile.exists() {
        return false;
    }
    match OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(&lockfile)
    {
        Ok(_) => false,
        Err(e) => e.raw_os_error() == Some(32) || e.kind() == std::io::ErrorKind::PermissionDenied,
    }
}

/// 向指定 PID 列表发送温和终止信号（绝不使用宽泛名称杀进程）
fn send_graceful_terminate(pids: &[u32]) {
    #[cfg(unix)]
    {
        for &pid in pids {
            if pid > 1 {
                unsafe {
                    let _ = libc::kill(pid as i32, libc::SIGTERM);
                }
            }
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

        if pids.is_empty() {
            return;
        }
        let pid_csv = pids
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let script = format!(
            "$ErrorActionPreference='SilentlyContinue'; foreach ($id in @({})) {{ $p = Get-Process -Id $id; if ($p) {{ $null = $p.CloseMainWindow() }} }}",
            pid_csv
        );
        let _ = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// 对超时未退出的精准 PID 执行强杀（绝不使用 `killall` / `pkill` / `taskkill /IM`）
fn send_force_kill(pids: &[u32]) {
    #[cfg(unix)]
    {
        for &pid in pids {
            if pid > 1 {
                unsafe {
                    let _ = libc::kill(pid as i32, libc::SIGKILL);
                }
            }
        }
    }

    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, TerminateProcess, PROCESS_TERMINATE,
        };

        for &pid in pids {
            if pid <= 4 {
                continue;
            }
            let h = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
            if !h.is_null() {
                unsafe {
                    let _ = TerminateProcess(h, 1);
                    CloseHandle(h);
                }
            }
        }
    }
}
