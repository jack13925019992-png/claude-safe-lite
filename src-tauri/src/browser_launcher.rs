//! 安全浏览器探测、防泄露参数注入与跨平台进程树隔离管控模块（BrowserLauncher）
//!
//! 核心安全机制（v2.1 强制 Brave 强隔离版）：
//! 1. 探测优先级：手动指定 Brave 路径（macOS 支持直接指定 `.app` 应用包或内部二进制） → 自动探测 Brave（彻底移除 Chrome 降级，完全不含 Edge/Safari）；
//! 2. 路径与参数安全：全程使用 `PathBuf` / `OsString` 与 `Command::arg()`，严禁手动拼接命令行字符串；
//! 3. 零逃逸进程树隔离与精准强杀：
//!    - Windows：`CREATE_SUSPENDED` 挂起态创建子进程 → 绑定设置了 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 的 Win32 `Job Object` → 恢复主线程；
//!      熔断或关闭时调用 `TerminateJobObject` 毫秒级强杀全部子进程；
//!    - macOS / Unix：`process_group(0)` 创建独立进程组（PGID 隔离），结合 `try_wait` 防僵尸进程 + `kill(-pgid, 0)` + `SingletonLock` 监测存活；
//!      熔断或关闭时调用 `kill(-pgid, SIGKILL)` 毫秒级强杀整个进程组，100% 不误杀用户自己打开的普通浏览器窗口。

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Child;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::constants::{BRAVE_DOWNLOAD_URL, CLAUDE_WEB_URL, PROFILES_DIR_NAME};
#[cfg(target_os = "macos")]
use crate::constants::{BRAVE_DOWNLOAD_MAC_ARM64, BRAVE_DOWNLOAD_MAC_X64};
#[cfg(windows)]
use crate::constants::{BRAVE_DOWNLOAD_WIN_ARM64, BRAVE_DOWNLOAD_WIN_X64};
use crate::forwarder::ForwarderLease;
use crate::human_errors::HumanizedError;
use crate::logger::{LogKind, Logger};
use crate::process_lock::{
    atomic_write_file, try_focus_or_open_isolated_window, LockInspectOutcome, ProcessLockManager,
    ProfileLockMetadata,
};

/// 浏览器类型标识（强制仅支持 Brave）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BrowserKind {
    Custom,
    Brave,
}

impl BrowserKind {
    pub fn display_name(self) -> &'static str {
        match self {
            BrowserKind::Custom => "自定义 Brave 浏览器",
            BrowserKind::Brave => "Brave",
        }
    }
}

/// Brave 官方架构直链下载信息
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BraveDownloadInfo {
    pub os_label: String,
    pub arch_label: String,
    pub platform_label: String,
    pub download_url: String,
    pub fallback_url: String,
}

/// 当前本机 Brave 检测结果
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BraveDetectionStatus {
    pub installed: bool,
    pub kind: Option<BrowserKind>,
    /// 探测来源：`custom`（自定义路径） / `auto`（系统自动探测） / `missing`（未检测到）
    pub source: String,
    pub path: Option<String>,
    /// 缺失或自定义路径失效时的结构化说明
    pub detail: Option<String>,
    pub download_info: BraveDownloadInfo,
}

/// 探测到的可用浏览器可执行文件信息
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DetectedBrowser {
    pub kind: BrowserKind,
    pub path: PathBuf,
}

/// 推送给前端的浏览器运行状态（对齐需求文档 8.3 `browser-state`）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BrowserLifecycleState {
    Idle,
    Launching,
    Running,
    Exited,
}

// ============================================================================
// Windows 平台进程树隔离沙箱：Win32 Job Object
// ============================================================================
#[cfg(windows)]
mod win_job {
    use std::mem::{size_of, zeroed};
    use std::os::windows::io::AsRawHandle;
    use std::os::windows::process::CommandExt;
    use std::process::{Child, Command};
    use std::ptr;

    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicAccountingInformation,
        JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
        TerminateJobObject, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::Threading::{
        OpenThread, ResumeThread, CREATE_SUSPENDED, THREAD_SUSPEND_RESUME,
    };

    /// 独占管控一个子进程树的 Win32 Job Object 句柄封装
    pub struct Win32ProcessJob {
        handle: HANDLE,
    }

    // SAFETY: Win32 Job Object 内核句柄是进程级线程安全的内核对象，跨线程查询与终止均受操作系统保护
    unsafe impl Send for Win32ProcessJob {}
    unsafe impl Sync for Win32ProcessJob {}

    impl Win32ProcessJob {
        /// 创建一个配置了 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 的全新匿名 Job Object
        pub fn create() -> Result<Self, String> {
            let handle = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
            if handle.is_null() {
                let err = unsafe { GetLastError() };
                return Err(format!("CreateJobObjectW 失败 (Win32 Error: {})", err));
            }

            let mut ext_info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
            ext_info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

            let ok = unsafe {
                SetInformationJobObject(
                    handle,
                    JobObjectExtendedLimitInformation,
                    &ext_info as *const _ as *const _,
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };

            if ok == 0 {
                let err = unsafe { GetLastError() };
                unsafe {
                    CloseHandle(handle);
                }
                return Err(format!(
                    "SetInformationJobObject(KILL_ON_JOB_CLOSE) 失败 (Win32 Error: {})",
                    err
                ));
            }

            Ok(Self { handle })
        }

        /// 以 `CREATE_SUSPENDED` 零竞态方式启动 `Command`、将其绑定进当前 Job Object 后再恢复主线程执行。
        /// 若绑定失败，立即终止挂起态进程（Fail-Closed），绝不允许脱离管控运行。
        pub fn spawn_command_in_job(
            &self,
            cmd: &mut Command,
            extra_creation_flags: u32,
        ) -> Result<Child, String> {
            cmd.creation_flags(extra_creation_flags | CREATE_SUSPENDED);
            let mut child = cmd
                .spawn()
                .map_err(|e| format!("启动子进程失败: {}", e))?;

            let raw_proc_handle = child.as_raw_handle() as HANDLE;
            let assign_ok = unsafe { AssignProcessToJobObject(self.handle, raw_proc_handle) };
            if assign_ok == 0 {
                let err = unsafe { GetLastError() };
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "AssignProcessToJobObject 失败 (Win32 Error: {})",
                    err
                ));
            }

            if let Err(resume_err) = resume_all_threads_of_process(child.id()) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(resume_err);
            }

            Ok(child)
        }

        /// 查询当前 Job Object 内活跃存活的进程总数（包含子孙进程）
        pub fn active_process_count(&self) -> u32 {
            if self.handle.is_null() {
                return 0;
            }
            let mut info: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { zeroed() };
            let ok = unsafe {
                QueryInformationJobObject(
                    self.handle,
                    JobObjectBasicAccountingInformation,
                    &mut info as *mut _ as *mut _,
                    size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                0
            } else {
                info.ActiveProcesses
            }
        }

        /// 立即强制终止该 Job Object 内的全部父子进程树
        pub fn terminate_all(&mut self, exit_code: u32) {
            if !self.handle.is_null() {
                unsafe {
                    let _ = TerminateJobObject(self.handle, exit_code);
                    let _ = CloseHandle(self.handle);
                }
                self.handle = ptr::null_mut();
            }
        }
    }

    impl Drop for Win32ProcessJob {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                unsafe {
                    let _ = TerminateJobObject(self.handle, 1);
                    let _ = CloseHandle(self.handle);
                }
                self.handle = ptr::null_mut();
            }
        }
    }

    fn resume_all_threads_of_process(pid: u32) -> Result<(), String> {
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "CreateToolhelp32Snapshot(SNAPTHREAD) 失败 (Win32 Error: {})",
                err
            ));
        }

        let mut entry: THREADENTRY32 = unsafe { zeroed() };
        entry.dwSize = size_of::<THREADENTRY32>() as u32;

        let mut resumed_any = false;
        let mut has_item = unsafe { Thread32First(snap, &mut entry) };
        while has_item != 0 {
            if entry.th32OwnerProcessID == pid {
                let h_thread = unsafe { OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID) };
                if !h_thread.is_null() {
                    let prev = unsafe { ResumeThread(h_thread) };
                    unsafe {
                        CloseHandle(h_thread);
                    }
                    if prev != u32::MAX {
                        resumed_any = true;
                    }
                }
            }
            entry.dwSize = size_of::<THREADENTRY32>() as u32;
            has_item = unsafe { Thread32Next(snap, &mut entry) };
        }

        unsafe {
            CloseHandle(snap);
        }

        if !resumed_any {
            return Err(format!("未能找到并恢复子进程 (PID={}) 的挂起主线程", pid));
        }
        Ok(())
    }
}

#[cfg(windows)]
pub use win_job::Win32ProcessJob;

// ============================================================================
// macOS / Unix 平台进程树隔离沙箱：独立进程组 (Process Group, PGID)
// ============================================================================
#[cfg(unix)]
pub struct UnixProcessGroup {
    pgid: Option<i32>,
    root_child: Mutex<Option<Child>>,
}

#[cfg(unix)]
impl UnixProcessGroup {
    pub fn create() -> Result<Self, String> {
        Ok(Self {
            pgid: None,
            root_child: Mutex::new(None),
        })
    }

    /// 以 `process_group(0)` 启动独立进程组，确保该安全浏览器的全部子孙进程归属同一专属 PGID
    pub fn spawn_command_in_group(&mut self, cmd: &mut Command) -> Result<u32, String> {
        use std::os::unix::process::CommandExt;

        cmd.process_group(0);
        let child = cmd
            .spawn()
            .map_err(|e| format!("启动安全浏览器子进程失败: {}", e))?;
        let pid = child.id();
        self.pgid = Some(pid as i32);
        if let Ok(mut guard) = self.root_child.lock() {
            *guard = Some(child);
        }
        Ok(pid)
    }

    /// 检测专属进程组内是否仍有活跃进程（先回收可能已退出的根子进程以消除僵尸态 `<defunct>`）
    pub fn has_active_processes(&self) -> bool {
        let Some(pgid) = self.pgid else {
            return false;
        };
        if pgid <= 1 {
            return false;
        }

        if let Ok(mut guard) = self.root_child.lock() {
            if let Some(ref mut child) = *guard {
                if let Ok(Some(_)) = child.try_wait() {
                    *guard = None;
                }
            }
        }

        // 向负 PGID 发送信号 0：若组内存在至少一个未回收进程，返回 0；若组内进程全部退出，返回 -1 (ESRCH)
        let rc = unsafe { libc::kill(-pgid, 0) };
        if rc == 0 {
            true
        } else {
            let err = std::io::Error::last_os_error();
            err.raw_os_error() == Some(libc::EPERM)
        }
    }

    /// 立即向整个专属进程组发送 `SIGKILL` 强制终止全部父子进程，绝不波及用户普通浏览器
    pub fn terminate_all(&mut self) {
        if let Some(pgid) = self.pgid.take() {
            if pgid > 1 {
                unsafe {
                    let _ = libc::kill(-pgid, libc::SIGKILL);
                }
            }
        }
        if let Ok(mut guard) = self.root_child.lock() {
            if let Some(mut child) = guard.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

#[cfg(unix)]
impl Drop for UnixProcessGroup {
    fn drop(&mut self) {
        self.terminate_all();
    }
}

// 统一跨平台进程沙箱内部抽象
enum PlatformSandbox {
    #[cfg(windows)]
    WinJob(Win32ProcessJob),
    #[cfg(unix)]
    UnixPgrp(UnixProcessGroup),
}

impl PlatformSandbox {
    fn create_and_spawn(cmd: &mut Command) -> Result<(Self, u32), String> {
        #[cfg(windows)]
        {
            let job = Win32ProcessJob::create()?;
            let child = job.spawn_command_in_job(cmd, 0)?;
            let pid = child.id();
            drop(child); // 句柄已由 Win32 Job Object 内核级托管
            Ok((Self::WinJob(job), pid))
        }

        #[cfg(unix)]
        {
            let mut pgrp = UnixProcessGroup::create()?;
            let pid = pgrp.spawn_command_in_group(cmd)?;
            Ok((Self::UnixPgrp(pgrp), pid))
        }
    }

    fn is_alive(&self) -> bool {
        match self {
            #[cfg(windows)]
            Self::WinJob(job) => job.active_process_count() > 0,
            #[cfg(unix)]
            Self::UnixPgrp(pgrp) => pgrp.has_active_processes(),
        }
    }

    fn terminate_all(&mut self) {
        match self {
            #[cfg(windows)]
            Self::WinJob(job) => job.terminate_all(1),
            #[cfg(unix)]
            Self::UnixPgrp(pgrp) => pgrp.terminate_all(),
        }
    }
}

// ============================================================================
// 跨平台 Brave 浏览器路径解析与探测（强制仅支持 Brave，绝不降级 Chrome / Edge / Safari）
// ============================================================================

/// 解析浏览器可执行文件真实路径：
/// - 若传入本身是普通文件，直接返回；
/// - 在 macOS 下，若传入的是 `/Applications/Brave Browser.app` 这类 `.app` 应用包目录，
///   自动定位其 `Contents/MacOS/` 下的真实可执行二进制。
pub fn resolve_browser_executable_path(raw_path: &Path) -> Option<PathBuf> {
    if raw_path.exists() && raw_path.is_file() {
        return Some(raw_path.to_path_buf());
    }

    #[cfg(target_os = "macos")]
    {
        let is_app_bundle = raw_path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("app"))
            .unwrap_or(false);

        if is_app_bundle && raw_path.is_dir() {
            let macos_bin_dir = raw_path.join("Contents").join("MacOS");
            if macos_bin_dir.is_dir() {
                let brave_bin = macos_bin_dir.join("Brave Browser");
                if brave_bin.is_file() {
                    return Some(brave_bin);
                }
                if let Ok(entries) = fs::read_dir(&macos_bin_dir) {
                    for entry in entries.flatten() {
                        let p = entry.path();
                        if p.is_file() {
                            return Some(p);
                        }
                    }
                }
            }
        }
    }

    None
}

/// 自动识别当前操作系统与 CPU 架构，返回 Brave 官方直链下载地址
pub fn get_brave_download_info() -> BraveDownloadInfo {
    #[cfg(windows)]
    {
        let is_arm64 = cfg!(target_arch = "aarch64");
        let (arch_label, platform_label, download_url) = if is_arm64 {
            ("arm64", "Windows ARM64", BRAVE_DOWNLOAD_WIN_ARM64)
        } else {
            ("x64", "Windows 64位", BRAVE_DOWNLOAD_WIN_X64)
        };
        BraveDownloadInfo {
            os_label: "Windows".to_string(),
            arch_label: arch_label.to_string(),
            platform_label: platform_label.to_string(),
            download_url: download_url.to_string(),
            fallback_url: BRAVE_DOWNLOAD_URL.to_string(),
        }
    }

    #[cfg(target_os = "macos")]
    {
        let is_arm64 = if cfg!(target_arch = "aarch64") {
            true
        } else {
            Command::new("/usr/sbin/sysctl")
                .args(["-n", "hw.optional.arm64"])
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "1")
                .unwrap_or(false)
        };
        let (arch_label, platform_label, download_url) = if is_arm64 {
            ("arm64", "macOS Apple Silicon (M系列)", BRAVE_DOWNLOAD_MAC_ARM64)
        } else {
            ("x86_64", "macOS Intel", BRAVE_DOWNLOAD_MAC_X64)
        };
        BraveDownloadInfo {
            os_label: "macOS".to_string(),
            arch_label: arch_label.to_string(),
            platform_label: platform_label.to_string(),
            download_url: download_url.to_string(),
            fallback_url: BRAVE_DOWNLOAD_URL.to_string(),
        }
    }

    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        BraveDownloadInfo {
            os_label: std::env::consts::OS.to_string(),
            arch_label: std::env::consts::ARCH.to_string(),
            platform_label: format!("{} ({})", std::env::consts::OS, std::env::consts::ARCH),
            download_url: BRAVE_DOWNLOAD_URL.to_string(),
            fallback_url: BRAVE_DOWNLOAD_URL.to_string(),
        }
    }
}

/// 静默检测当前系统 Brave 浏览器安装状态（用于 UI 启动/状态检查与零打扰引导）
pub fn check_brave_status(custom_path: Option<&str>) -> BraveDetectionStatus {
    let download_info = get_brave_download_info();
    let has_custom = custom_path
        .map(|s| !s.trim().trim_matches('"').is_empty())
        .unwrap_or(false);

    match detect_browser(custom_path, None) {
        Ok(detected) => BraveDetectionStatus {
            installed: true,
            source: match detected.kind {
                BrowserKind::Custom => "custom".to_string(),
                BrowserKind::Brave => "auto".to_string(),
            },
            kind: Some(detected.kind),
            path: Some(detected.path.to_string_lossy().to_string()),
            detail: None,
            download_info,
        },
        Err(err) => {
            // 若用户填写了失效的自定义路径，尝试静默回退自动探测，但优先向调用方汇报缺失或回退状态
            if has_custom && err.code == "CUSTOM_BROWSER_INVALID" {
                if let Ok(fallback) = detect_browser(None, None) {
                    return BraveDetectionStatus {
                        installed: true,
                        source: "auto".to_string(),
                        kind: Some(fallback.kind),
                        path: Some(fallback.path.to_string_lossy().to_string()),
                        detail: Some(
                            "自定义 Brave 路径已失效，已自动回退至系统默认安装的 Brave 路径"
                                .to_string(),
                        ),
                        download_info,
                    };
                }
            }
            BraveDetectionStatus {
                installed: false,
                kind: None,
                source: "missing".to_string(),
                path: None,
                detail: Some(err.user_message),
                download_info,
            }
        }
    }
}

/// 纯函数路径解析（供自动化单测验证：自定义路径优先级 → 默认候选回退 → 缺失结构化返回）
pub fn resolve_brave_from_candidates(
    custom_path: Option<&str>,
    default_candidates: &[PathBuf],
) -> BraveDetectionStatus {
    let download_info = get_brave_download_info();

    if let Some(raw_custom) = custom_path {
        let trimmed = raw_custom.trim().trim_matches('"');
        if !trimmed.is_empty() {
            if let Some(resolved) = resolve_browser_executable_path(Path::new(trimmed)) {
                return BraveDetectionStatus {
                    installed: true,
                    kind: Some(BrowserKind::Custom),
                    source: "custom".to_string(),
                    path: Some(resolved.to_string_lossy().to_string()),
                    detail: None,
                    download_info,
                };
            }
            // 自定义路径无效时，按回退策略尝试默认候选路径
            for cand in default_candidates {
                if let Some(resolved) = resolve_browser_executable_path(cand) {
                    return BraveDetectionStatus {
                        installed: true,
                        kind: Some(BrowserKind::Brave),
                        source: "auto".to_string(),
                        path: Some(resolved.to_string_lossy().to_string()),
                        detail: Some(
                            "自定义 Brave 路径不存在，已自动回退至默认探测路径".to_string(),
                        ),
                        download_info,
                    };
                }
            }
            return BraveDetectionStatus {
                installed: false,
                kind: None,
                source: "missing".to_string(),
                path: None,
                detail: Some("手动指定的 Brave 路径无效且系统未检测到默认 Brave".to_string()),
                download_info,
            };
        }
    }

    for cand in default_candidates {
        if let Some(resolved) = resolve_browser_executable_path(cand) {
            return BraveDetectionStatus {
                installed: true,
                kind: Some(BrowserKind::Brave),
                source: "auto".to_string(),
                path: Some(resolved.to_string_lossy().to_string()),
                detail: None,
                download_info,
            };
        }
    }

    BraveDetectionStatus {
        installed: false,
        kind: None,
        source: "missing".to_string(),
        path: None,
        detail: Some("未在系统常见安装路径检测到 Brave 浏览器".to_string()),
        download_info,
    }
}

/// 按「手动指定 Brave 路径 → 自动探测 Brave」顺序探测可用 Brave 可执行文件（已彻底移除 Chrome 降级逻辑）
pub fn detect_browser(
    custom_path: Option<&str>,
    logger: Option<&Logger>,
) -> Result<DetectedBrowser, HumanizedError> {
    if let Some(raw_custom) = custom_path {
        let trimmed = raw_custom.trim().trim_matches('"');
        if !trimmed.is_empty() {
            let pb = PathBuf::from(trimmed);
            if let Some(resolved) = resolve_browser_executable_path(&pb) {
                return Ok(DetectedBrowser {
                    kind: BrowserKind::Custom,
                    path: resolved,
                });
            }
            return Err(HumanizedError::new(
                "CUSTOM_BROWSER_INVALID",
                "设置中手动指定的 Brave 路径不存在 → 请重新选择有效 Brave 路径（或清空以使用自动探测）",
                format!("Custom Brave path not found: {}", trimmed),
                logger,
            ));
        }
    }

    #[cfg(windows)]
    {
        if let Some(brave_path) = probe_windows_browser_candidates(
            "brave.exe",
            &[
                ("ProgramFiles", r"BraveSoftware\Brave-Browser\Application\brave.exe"),
                ("ProgramFiles(x86)", r"BraveSoftware\Brave-Browser\Application\brave.exe"),
                ("LOCALAPPDATA", r"BraveSoftware\Brave-Browser\Application\brave.exe"),
            ],
        ) {
            return Ok(DetectedBrowser {
                kind: BrowserKind::Brave,
                path: brave_path,
            });
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(brave_path) =
            probe_macos_app_bundle("Brave Browser.app", "Brave Browser", "com.brave.Browser")
        {
            return Ok(DetectedBrowser {
                kind: BrowserKind::Brave,
                path: brave_path,
            });
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        for bin in ["brave-browser", "brave"] {
            for dir in ["/usr/bin", "/usr/local/bin", "/snap/bin"] {
                let p = Path::new(dir).join(bin);
                if p.is_file() {
                    return Ok(DetectedBrowser {
                        kind: BrowserKind::Brave,
                        path: p,
                    });
                }
            }
        }
    }

    Err(HumanizedError::browser_not_found())
}

#[cfg(target_os = "macos")]
fn probe_macos_app_bundle(
    app_folder_name: &str,
    binary_name: &str,
    bundle_id: &str,
) -> Option<PathBuf> {
    let mut app_dirs = vec![PathBuf::from("/Applications").join(app_folder_name)];
    if let Some(home) = dirs::home_dir() {
        app_dirs.push(home.join("Applications").join(app_folder_name));
    }

    for app_dir in app_dirs {
        let exe = app_dir.join("Contents").join("MacOS").join(binary_name);
        if exe.is_file() {
            return Some(exe);
        }
    }

    // Spotlight 兜底探测（兼容用户将 .app 放在外置盘或自定义文件夹的情况）
    if let Ok(out) = Command::new("/usr/bin/mdfind")
        .arg(format!("kMDItemCFBundleIdentifier == '{}'", bundle_id))
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let p = PathBuf::from(line.trim());
                if let Some(resolved) = resolve_browser_executable_path(&p) {
                    return Some(resolved);
                }
            }
        }
    }

    None
}

#[cfg(windows)]
fn probe_windows_browser_candidates(
    exe_name: &str,
    env_rel_paths: &[(&str, &str)],
) -> Option<PathBuf> {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    // 1. 先查注册表 HKCU 与 HKLM 下的 App Paths
    let subkey = format!(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{}",
        exe_name
    );
    for root in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
        if let Some(reg_path) = query_registry_default_path(root, &subkey) {
            if reg_path.exists() && reg_path.is_file() {
                return Some(reg_path);
            }
        }
    }

    // 2. 再查常见标准安装路径（全部用 OsString 拼接，兼容非 ASCII 用户目录）
    for (env_key, rel) in env_rel_paths {
        if let Some(base) = std::env::var_os(env_key) {
            let candidate = PathBuf::from(base).join(rel);
            if candidate.exists() && candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    None
}

#[cfg(windows)]
fn query_registry_default_path(
    root_hkey: windows_sys::Win32::System::Registry::HKEY,
    subkey: &str,
) -> Option<PathBuf> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::ptr;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, KEY_READ, REG_EXPAND_SZ, REG_SZ,
    };

    let wide_subkey: Vec<u16> = OsStr::new(subkey)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut hkey: HKEY = ptr::null_mut();

    let open_status = unsafe {
        RegOpenKeyExW(
            root_hkey,
            wide_subkey.as_ptr(),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if open_status != 0 || hkey.is_null() {
        return None;
    }

    let mut val_type: u32 = 0;
    let mut byte_len: u32 = 0;
    let query_size = unsafe {
        RegQueryValueExW(
            hkey,
            ptr::null(),
            ptr::null_mut(),
            &mut val_type,
            ptr::null_mut(),
            &mut byte_len,
        )
    };

    if query_size != 0 || byte_len == 0 || (val_type != REG_SZ && val_type != REG_EXPAND_SZ) {
        unsafe {
            RegCloseKey(hkey);
        }
        return None;
    }

    let u16_len = (byte_len as usize).div_ceil(2) + 1;
    let mut buf: Vec<u16> = vec![0u16; u16_len];
    let mut actual_bytes = (buf.len() * 2) as u32;
    let query_ok = unsafe {
        RegQueryValueExW(
            hkey,
            ptr::null(),
            ptr::null_mut(),
            &mut val_type,
            buf.as_mut_ptr() as *mut u8,
            &mut actual_bytes,
        )
    };

    unsafe {
        RegCloseKey(hkey);
    }

    if query_ok != 0 {
        return None;
    }

    let end_pos = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let raw_str = OsString::from_wide(&buf[..end_pos]);
    let cleaned = raw_str.to_string_lossy();
    let unquoted = cleaned.trim().trim_matches('"');
    if unquoted.is_empty() {
        None
    } else {
        Some(PathBuf::from(unquoted))
    }
}

/// 检查指定浏览器隔离配置目录是否正被经双重身份核验存活的隔离进程锁定（防 PID 复用误判）
pub fn is_profile_dir_locked(profile_dir: &Path) -> bool {
    ProcessLockManager::has_verified_active_process(profile_dir, None)
}

/// 根据出口 IP 所在国家/地区二字码映射匹配的 IANA 时区标识符（未知地区默认返回 `"UTC"`）
pub fn map_country_to_iana_timezone(country_code: Option<&str>) -> &'static str {
    let Some(raw) = country_code else {
        return "UTC";
    };
    match raw.trim().to_ascii_uppercase().as_str() {
        "JP" => "Asia/Tokyo",
        "US" => "America/New_York",
        "SG" => "Asia/Singapore",
        "GB" | "UK" => "Europe/London",
        "KR" => "Asia/Seoul",
        "TW" => "Asia/Taipei",
        "DE" => "Europe/Berlin",
        "FR" => "Europe/Paris",
        "NL" => "Europe/Amsterdam",
        "CA" => "America/Toronto",
        "AU" => "Australia/Sydney",
        "CH" => "Europe/Zurich",
        "SE" => "Europe/Stockholm",
        "IE" => "Europe/Dublin",
        "IN" => "Asia/Kolkata",
        "BR" => "America/Sao_Paulo",
        "IT" => "Europe/Rome",
        "ES" => "Europe/Madrid",
        "PL" => "Europe/Warsaw",
        "FI" => "Europe/Helsinki",
        "NO" => "Europe/Oslo",
        "DK" => "Europe/Copenhagen",
        "AT" => "Europe/Vienna",
        "BE" => "Europe/Brussels",
        "PT" => "Europe/Lisbon",
        "NZ" => "Pacific/Auckland",
        "MY" => "Asia/Kuala_Lumpur",
        "TH" => "Asia/Bangkok",
        "VN" => "Asia/Ho_Chi_Minh",
        "PH" => "Asia/Manila",
        "ID" => "Asia/Jakarta",
        "AE" => "Asia/Dubai",
        "IL" => "Asia/Jerusalem",
        "TR" => "Europe/Istanbul",
        "MX" => "America/Mexico_City",
        "AR" => "America/Argentina/Buenos_Aires",
        "CL" => "America/Santiago",
        "ZA" => "Africa/Johannesburg",
        _ => "UTC",
    }
}

/// 写入或合并 Brave 隔离沙盒 `Default/Preferences` 防泄露隐私策略：
/// 1. 写入前强校验该 `userDataDir` 无存活隔离浏览器进程，防止被浏览器关闭时内存刷盘覆写或写坏 JSON；
/// 2. 全局永久禁止地理位置权限 (`geolocation = 2`)，静默拒绝不弹窗；
/// 3. 锁定 WebRTC 仅允许代理通道 (`disable_non_proxied_udp`)；
/// 4. 对齐接受语言 (`en-US,en`) 并关闭默认浏览器提示 (`check_default_browser = false`)；
/// 5. 使用临时文件 + `sync_all()` + 原子重命名替换写入。
pub fn ensure_brave_privacy_preferences(profile_dir: &Path) -> Result<(), String> {
    if ProcessLockManager::has_verified_active_process(profile_dir, None) {
        return Err(
            "该隔离目录仍有存活浏览器进程，已跳过 Preferences 写入以防止配置被覆写损坏"
                .to_string(),
        );
    }

    let default_dir = profile_dir.join("Default");
    fs::create_dir_all(&default_dir)
        .map_err(|e| format!("创建 Default 配置目录失败: {}", e))?;

    let prefs_path = default_dir.join("Preferences");
    let mut root_obj = if prefs_path.is_file() {
        fs::read_to_string(&prefs_path)
            .ok()
            .and_then(|txt| serde_json::from_str::<serde_json::Value>(&txt).ok())
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default()
    } else {
        serde_json::Map::new()
    };

    fn ensure_child_object<'a>(
        map: &'a mut serde_json::Map<String, serde_json::Value>,
        key: &str,
    ) -> &'a mut serde_json::Map<String, serde_json::Value> {
        let need_insert = !matches!(map.get(key), Some(serde_json::Value::Object(_)));
        if need_insert {
            map.insert(
                key.to_string(),
                serde_json::Value::Object(serde_json::Map::new()),
            );
        }
        map.get_mut(key)
            .and_then(|v| v.as_object_mut())
            .expect("inserted object must exist")
    }

    // 1. profile -> default_content_setting_values & managed_default_content_settings -> geolocation = 2
    {
        let profile_map = ensure_child_object(&mut root_obj, "profile");
        {
            let dcsv = ensure_child_object(profile_map, "default_content_setting_values");
            dcsv.insert("geolocation".to_string(), serde_json::json!(2));
        }
        {
            let mdcs = ensure_child_object(profile_map, "managed_default_content_settings");
            mdcs.insert("geolocation".to_string(), serde_json::json!(2));
        }
    }

    // 2. webrtc -> ip_handling_policy = "disable_non_proxied_udp" 等防 IP 泄露锁定
    {
        let webrtc_map = ensure_child_object(&mut root_obj, "webrtc");
        webrtc_map.insert(
            "ip_handling_policy".to_string(),
            serde_json::json!("disable_non_proxied_udp"),
        );
        webrtc_map.insert("multiple_routes_enabled".to_string(), serde_json::json!(false));
        webrtc_map.insert("nonproxied_udp_enabled".to_string(), serde_json::json!(false));
    }

    // 3. browser -> check_default_browser = false
    {
        let browser_map = ensure_child_object(&mut root_obj, "browser");
        browser_map.insert("check_default_browser".to_string(), serde_json::json!(false));
    }

    // 4. intl -> accept_languages 与启动参数 `--lang=en-US` 对齐
    {
        let intl_map = ensure_child_object(&mut root_obj, "intl");
        intl_map.insert("accept_languages".to_string(), serde_json::json!("en-US,en"));
    }

    let serialized = serde_json::to_string_pretty(&serde_json::Value::Object(root_obj))
        .map_err(|e| format!("序列化 Brave Preferences 失败: {}", e))?;
    atomic_write_file(&prefs_path, serialized.as_bytes())
        .map_err(|e| format!("原子写入 Preferences 失败: {}", e))?;

    Ok(())
}

/// 精准终止「本软件隔离沙盒目录拉起的孤儿 Brave 进程」（严禁波及用户日常打开的默认 Brave 窗口）
pub fn kill_sandbox_brave_processes(sandbox_root: &Path, logger: &Logger) -> usize {
    let legacy_profiles_dir = sandbox_root
        .parent()
        .map(|p| p.join(PROFILES_DIR_NAME))
        .unwrap_or_else(|| sandbox_root.to_path_buf());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

        let sandbox_str = sandbox_root.to_string_lossy().to_string();
        let legacy_str = legacy_profiles_dir.to_string_lossy().to_string();
        let ps_script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$s1 = $env:CSL_SANDBOX_DIR
$s2 = $env:CSL_LEGACY_DIR
$killed = 0
$procs = Get-CimInstance Win32_Process -Filter "Name='brave.exe'"
foreach ($p in $procs) {
  $cmd = $p.CommandLine
  if ($cmd -and (($s1 -and $cmd.IndexOf($s1, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) -or ($s2 -and $cmd.IndexOf($s2, [System.StringComparison]::OrdinalIgnoreCase) -ge 0))) {
    Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
    $killed++
  }
}
Write-Output $killed
"#;
        let out = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", ps_script])
            .env("CSL_SANDBOX_DIR", &sandbox_str)
            .env("CSL_LEGACY_DIR", &legacy_str)
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output();

        if let Ok(output) = out {
            let count = String::from_utf8_lossy(&output.stdout)
                .trim()
                .parse::<usize>()
                .unwrap_or(0);
            if count > 0 {
                logger.info(
                    LogKind::Launch,
                    format!("已精准清理 {} 个孤儿沙盒 Brave 进程（未触碰日常浏览器）", count),
                );
            }
            return count;
        }
        0
    }

    #[cfg(unix)]
    {
        let sandbox_str = sandbox_root.to_string_lossy().to_string();
        let legacy_str = legacy_profiles_dir.to_string_lossy().to_string();
        let self_pid = std::process::id() as i32;
        let mut killed = 0usize;

        if let Ok(out) = Command::new("/bin/ps")
            .args(["-axo", "pid=,args="])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    let trimmed = line.trim_start();
                    let Some((pid_str, args_str)) = trimmed.split_once(char::is_whitespace) else {
                        continue;
                    };
                    let Ok(pid) = pid_str.trim().parse::<i32>() else {
                        continue;
                    };
                    if pid <= 1 || pid == self_pid {
                        continue;
                    }
                    let args_lower = args_str.to_ascii_lowercase();
                    let is_brave = args_lower.contains("brave");
                    let in_our_sandbox = args_str.contains(&sandbox_str)
                        || (!legacy_str.is_empty() && args_str.contains(&legacy_str));
                    if is_brave && in_our_sandbox {
                        let rc = unsafe { libc::kill(pid, libc::SIGKILL) };
                        if rc == 0 {
                            killed += 1;
                        }
                    }
                }
            }
        }
        if killed > 0 {
            logger.info(
                LogKind::Launch,
                format!("已精准清理 {} 个孤儿沙盒 Brave 进程（未触碰日常浏览器）", killed),
            );
        }
        killed
    }
}

/// 构造安全浏览器全部防泄露与防风控命令行参数（返回 `Vec<OsString>` 供 `Command::args` 逐项安全传入）
pub fn build_hardened_browser_args(profile_dir: &Path, forwarder_port: u16) -> Vec<OsString> {
    let mut user_data_arg = OsString::from("--user-data-dir=");
    user_data_arg.push(profile_dir.as_os_str());

    vec![
        user_data_arg,
        OsString::from(format!("--proxy-server=socks5://127.0.0.1:{}", forwarder_port)),
        OsString::from("--no-first-run"),
        OsString::from("--no-default-browser-check"),
        OsString::from("--disable-quic"),
        OsString::from("--force-webrtc-ip-handling-policy=disable_non_proxied_udp"),
        OsString::from("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"),
        OsString::from("--test-type"),
        OsString::from("--lang=en-US"),
        OsString::from(CLAUDE_WEB_URL),
    ]
}

// ============================================================================
// 安全浏览器会话控制器（BrowserLauncher）
// ============================================================================

/// 启动结果扩展详情（承载浏览器信息、是否无感唤起已有实例以及换代理/换区防风控提示）
#[derive(Debug, Clone)]
pub struct LaunchDetailedResult {
    pub browser: DetectedBrowser,
    pub recovered_existing: bool,
    pub env_notice: Option<String>,
}

struct ActiveBrowserSession {
    session_id: u64,
    proxy_id: String,
    proxy_name: String,
    env_id: String,
    browser: DetectedBrowser,
    profile_dir: PathBuf,
    sandbox: PlatformSandbox,
    /// 持有本地 Forwarder 引用计数租约；会话销毁时自动 Drop 释放端口
    _forwarder_lease: ForwarderLease,
}

type BrowserStateListener = Arc<dyn Fn(BrowserLifecycleState) + Send + Sync>;

pub struct BrowserLauncher {
    logger: Arc<Logger>,
    lock_manager: Arc<ProcessLockManager>,
    active: Mutex<Option<ActiveBrowserSession>>,
    next_session_id: Mutex<u64>,
    state_listener: Mutex<Option<BrowserStateListener>>,
    natural_exit_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl BrowserLauncher {
    pub fn new(logger: Arc<Logger>) -> Arc<Self> {
        Arc::new(Self {
            logger,
            lock_manager: Arc::new(ProcessLockManager::new()),
            active: Mutex::new(None),
            next_session_id: Mutex::new(1),
            state_listener: Mutex::new(None),
            natural_exit_hook: Mutex::new(None),
        })
    }

    pub fn lock_manager(&self) -> &Arc<ProcessLockManager> {
        &self.lock_manager
    }

    pub fn set_state_listener<F>(&self, cb: F)
    where
        F: Fn(BrowserLifecycleState) + Send + Sync + 'static,
    {
        if let Ok(mut g) = self.state_listener.lock() {
            *g = Some(Arc::new(cb));
        }
    }

    /// 注册浏览器自然退出时的联动回调（例如停止 Watchdog 巡检、更新托盘菜单）
    pub fn set_natural_exit_hook<F>(&self, cb: F)
    where
        F: Fn() + Send + Sync + 'static,
    {
        if let Ok(mut g) = self.natural_exit_hook.lock() {
            *g = Some(Arc::new(cb));
        }
    }

    fn emit_state(&self, state: BrowserLifecycleState) {
        let cb = self
            .state_listener
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(f) = cb {
            f(state);
        }
    }

    pub fn is_running(&self) -> bool {
        self.active
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_some()
    }

    pub fn running_proxy_id(&self) -> Option<String> {
        self.active
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .map(|s| s.proxy_id.clone())
    }

    pub fn running_browser(&self) -> Option<DetectedBrowser> {
        self.active
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .map(|s| s.browser.clone())
    }

    pub fn running_env_id(&self) -> Option<String> {
        self.active
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .map(|s| s.env_id.clone())
    }

    /// 启动隔离安全浏览器（默认环境与默认时区入口，兼容自动化测试调用）
    pub fn launch_isolated(
        self: &Arc<Self>,
        proxy_id: String,
        proxy_name: String,
        profile_dir: PathBuf,
        custom_browser_path: Option<&str>,
        forwarder_lease: ForwarderLease,
    ) -> Result<DetectedBrowser, HumanizedError> {
        self.launch_isolated_with_env(
            proxy_id,
            proxy_name,
            "default".to_string(),
            "默认环境".to_string(),
            profile_dir,
            custom_browser_path,
            None,
            forwarder_lease,
        )
    }

    /// 启动带多账号独立环境与出口时区/语言自动对齐的安全隔离浏览器（向后兼容入口）
    #[allow(clippy::too_many_arguments)]
    pub fn launch_isolated_with_env(
        self: &Arc<Self>,
        proxy_id: String,
        proxy_name: String,
        env_id: String,
        env_name: String,
        profile_dir: PathBuf,
        custom_browser_path: Option<&str>,
        exit_country_code: Option<&str>,
        forwarder_lease: ForwarderLease,
    ) -> Result<DetectedBrowser, HumanizedError> {
        let proxy_key = proxy_id.clone();
        self.launch_isolated_detailed(
            proxy_id,
            proxy_key,
            proxy_name,
            env_id,
            env_name,
            profile_dir,
            custom_browser_path,
            exit_country_code,
            forwarder_lease,
            false,
        )
        .map(|r| r.browser)
    }

    /// 完整隔离启动入口：绑定 `userDataDir` 物理锁 + 双重身份核验 + 僵尸锁自愈 + macOS 无窗口驻留自救 + 代理/地区变更对齐
    #[allow(clippy::too_many_arguments)]
    pub fn launch_isolated_detailed(
        self: &Arc<Self>,
        proxy_id: String,
        proxy_key: String,
        proxy_name: String,
        env_id: String,
        env_name: String,
        profile_dir: PathBuf,
        custom_browser_path: Option<&str>,
        exit_country_code: Option<&str>,
        forwarder_lease: ForwarderLease,
        allow_auto_focus_existing: bool,
    ) -> Result<LaunchDetailedResult, HumanizedError> {
        // 1. 探测 Brave 浏览器真实独立二进制路径（严禁走 macOS `open -a`）
        let detected = detect_browser(custom_browser_path, Some(&self.logger))?;
        let forwarder_port = forwarder_lease.port();

        // 2. 校验当前内存托管会话（若是同一隔离目录，支持优先无感唤起；否则先检查其物理主进程是否实际已退出）
        let mut stale_active_session_cleared = false;
        {
            let mut guard = self.active.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(ref mut existing) = *guard {
                let verified_profile_alive = ProcessLockManager::has_verified_active_process(
                    &existing.profile_dir,
                    Some(&existing.browser.path),
                );
                // 若锁文件记录的主进程 PID 已死且全系统已无匹配当前 userDataDir 的隔离进程，
                // 说明主浏览器已崩溃退出（即使沙箱内仍残留 crashpad/辅助子进程），应立即清理残余并自愈放行！
                let main_pid_dead = ProcessLockManager::read_lock_metadata(&existing.profile_dir)
                    .map(|m| !crate::process_lock::is_pid_alive(m.pid))
                    .unwrap_or(false);
                let existing_alive = if !verified_profile_alive && main_pid_dead {
                    false
                } else {
                    existing.sandbox.is_alive() || verified_profile_alive
                };
                if !existing_alive {
                    // 内存会话主进程已失活：终止可能残留的辅助子进程并立即自愈清理锁文件
                    existing.sandbox.terminate_all();
                    let dead_dir = existing.profile_dir.clone();
                    let _ = guard.take();
                    let _ = ProcessLockManager::cleanup_lock_files(&dead_dir);
                    stale_active_session_cleared = true;
                } else if existing.profile_dir == profile_dir {
                    // 同一隔离目录仍在运行：若允许自动唤起（如 macOS 红叉后台驻留），先尝试无感打开/置前窗口
                    if allow_auto_focus_existing && is_real_brave_binary(&detected.path) {
                        let pids = crate::process_lock::find_processes_for_user_data_dir(
                            &profile_dir,
                            Some(&detected.path.to_string_lossy()),
                        );
                        if try_focus_or_open_isolated_window(
                            &profile_dir,
                            &detected.path,
                            CLAUDE_WEB_URL,
                            &pids,
                            Some(&self.logger),
                        )
                        .is_ok()
                        {
                            return Ok(LaunchDetailedResult {
                                browser: detected,
                                recovered_existing: true,
                                env_notice: None,
                            });
                        }
                    }
                    return Err(HumanizedError::profile_in_use_with_detail(
                        &proxy_name,
                        &format!(
                            "Active session holds userDataDir={} (proxy={})",
                            profile_dir.to_string_lossy(),
                            proxy_name
                        ),
                        Some(&self.logger),
                    ));
                } else {
                    return Err(HumanizedError::new(
                        "BROWSER_ALREADY_RUNNING",
                        format!(
                            "已有安全浏览器正在运行（当前代理：{}），请先关闭后再启动新会话",
                            existing.proxy_name
                        ),
                        format!(
                            "Active safe browser session already exists for userDataDir={}",
                            existing.profile_dir.to_string_lossy()
                        ),
                        Some(&self.logger),
                    ));
                }
            }
        }

        if stale_active_session_cleared {
            self.logger.warn(
                LogKind::Launch,
                "[LOCK_RECOVERED] 检测到失活的内存浏览器会话残留，已自动回收并放行启动",
            );
        }

        fs::create_dir_all(&profile_dir).map_err(|e| {
            HumanizedError::new(
                "PROFILE_DIR_ERROR",
                "创建浏览器隔离配置目录失败 → 请检查磁盘空间或目录权限",
                e.to_string(),
                Some(&self.logger),
            )
        })?;

        // 3. 物理锁严格绑定 `userDataDir`：双重身份核验 + 僵尸锁自动自愈回收
        match self.lock_manager.inspect_and_recover(
            &profile_dir,
            Some(&detected.path),
            Some(&self.logger),
        ) {
            LockInspectOutcome::Free | LockInspectOutcome::StaleRecovered { .. } => {}
            LockInspectOutcome::Active { pids, metadata } => {
                // macOS / Windows 后台驻留无感自救：仅当目标确为真实 Brave 二进制且锁记录的转发端口与当前一致时尝试自动唤起
                let port_matches = metadata
                    .as_ref()
                    .and_then(|m| m.forwarder_port)
                    .map(|p| p == forwarder_port)
                    .unwrap_or(false);

                if allow_auto_focus_existing
                    && port_matches
                    && is_real_brave_binary(&detected.path)
                    && try_focus_or_open_isolated_window(
                        &profile_dir,
                        &detected.path,
                        CLAUDE_WEB_URL,
                        &pids,
                        Some(&self.logger),
                    )
                    .is_ok()
                {
                    self.logger.info(
                        LogKind::Launch,
                        format!(
                            "检测到隔离目录已有同端口 Brave 驻留 (PID={:?})，已无感唤起窗口",
                            pids
                        ),
                    );
                    return Ok(LaunchDetailedResult {
                        browser: detected,
                        recovered_existing: true,
                        env_notice: None,
                    });
                }

                let detail = format!(
                    "Profile lock active for userDataDir={} | proxy={} | matchedPids={:?} | lockedPort={:?} | currentPort={}",
                    profile_dir.to_string_lossy(),
                    proxy_name,
                    pids,
                    metadata.as_ref().and_then(|m| m.forwarder_port),
                    forwarder_port
                );
                return Err(HumanizedError::profile_in_use_with_detail(
                    &proxy_name,
                    &detail,
                    Some(&self.logger),
                ));
            }
        }

        // 4. 校验并更新隔离目录的代理/区域/时区绑定元信息（防风控自动对齐）
        let tz_iana = map_country_to_iana_timezone(exit_country_code);
        let align_notice = ProcessLockManager::sync_env_binding_metadata(
            &profile_dir,
            &proxy_key,
            exit_country_code,
            tz_iana,
            "en-US",
            Some(&self.logger),
        );

        // 5. 启动前原子写入防泄露隐私策略（已确保无存活 Brave 进程，防止内存刷盘覆写）
        if let Err(pref_err) = ensure_brave_privacy_preferences(&profile_dir) {
            self.logger.warn(
                LogKind::Launch,
                format!(
                    "写入 Brave 隐私防泄露策略失败（将继续注入命令行参数防护）: {}",
                    pref_err
                ),
            );
        }

        self.emit_state(BrowserLifecycleState::Launching);

        // 6. 直接拉起独立 Brave 二进制并放入系统级隔离沙箱（Win32 Job Object / macOS Process Group）
        let args = build_hardened_browser_args(&profile_dir, forwarder_port);
        let mut cmd = Command::new(&detected.path);
        cmd.args(&args)
            .env("TZ", tz_iana)
            .env("LANG", "en_US.UTF-8")
            .env("LANGUAGE", "en-US")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        let (sandbox, root_pid) = PlatformSandbox::create_and_spawn(&mut cmd).map_err(|err_msg| {
            self.emit_state(BrowserLifecycleState::Idle);
            HumanizedError::new(
                "BROWSER_SPAWN_ERROR",
                "启动安全浏览器进程失败 → 请检查浏览器文件是否完整或系统安全权限设置",
                err_msg,
                Some(&self.logger),
            )
        })?;

        // 7. 原子写入自定义进程锁元数据（绑定到 `userDataDir`）
        let lock_meta = ProfileLockMetadata {
            pid: root_pid,
            user_data_dir: profile_dir.to_string_lossy().to_string(),
            profile_name: env_name.clone(),
            proxy_id: proxy_id.clone(),
            executable_path: detected.path.to_string_lossy().to_string(),
            created_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            forwarder_port: Some(forwarder_port),
        };
        if let Err(lock_err) = ProcessLockManager::write_lock_metadata(&profile_dir, &lock_meta) {
            self.logger.warn(
                LogKind::Launch,
                format!("写入自定义进程锁元数据失败（沙箱隔离仍生效）: {}", lock_err),
            );
        }

        // 8. 启动后校验独立进程身份（确认子进程确为携带目标 `--user-data-dir` 的独立实例）
        let verified_cmd = crate::process_lock::get_process_cmdline(root_pid)
            .map(|c| {
                crate::process_lock::matches_isolated_process(
                    &c,
                    &profile_dir,
                    Some(&detected.path.to_string_lossy()),
                )
            })
            .unwrap_or(false);

        let session_id = {
            let mut id_guard = self
                .next_session_id
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let id = *id_guard;
            *id_guard += 1;
            id
        };

        self.logger.info(
            LogKind::Launch,
            format!(
                "已启动安全浏览器: {} ({:?}) | 初始PID={} | 独立身份校验={} | 代理={} | 环境={} | 时区TZ={} | 语言=en-US | 本地转发端口=127.0.0.1:{}",
                detected.kind.display_name(),
                detected.path,
                root_pid,
                if verified_cmd { "PASS" } else { "DEFERRED" },
                proxy_name,
                env_name,
                tz_iana,
                forwarder_port
            ),
        );

        {
            let mut guard = self.active.lock().unwrap_or_else(|p| p.into_inner());
            *guard = Some(ActiveBrowserSession {
                session_id,
                proxy_id,
                proxy_name,
                env_id,
                browser: detected.clone(),
                profile_dir: profile_dir.clone(),
                sandbox,
                _forwarder_lease: forwarder_lease,
            });
        }

        self.emit_state(BrowserLifecycleState::Running);

        // 9. 启动每秒一次的沙箱进程数 + 双重身份进程锁存活监控协程（安全跨线程派发，绝不在无 Reactor 线程 panic）
        let launcher_clone = self.clone();
        let watch_fut = async move {
            let launch_instant = Instant::now();
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;

                let still_alive = {
                    let guard = launcher_clone
                        .active
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    let Some(ref sess) = *guard else {
                        return;
                    };
                    if sess.session_id != session_id {
                        return;
                    }

                    let _ = launch_instant;
                    if sess.sandbox.is_alive() {
                        true
                    } else {
                        ProcessLockManager::has_verified_active_process(
                            &sess.profile_dir,
                            Some(&sess.browser.path),
                        )
                    }
                };

                if !still_alive {
                    let removed = {
                        let mut guard = launcher_clone
                            .active
                            .lock()
                            .unwrap_or_else(|p| p.into_inner());
                        if guard.as_ref().map(|s| s.session_id) == Some(session_id) {
                            guard.take()
                        } else {
                            None
                        }
                    };

                    if let Some(sess) = removed {
                        let _ = ProcessLockManager::cleanup_lock_files(&sess.profile_dir);
                        launcher_clone.logger.info(
                            LogKind::Launch,
                            format!(
                                "检测到安全浏览器已退出 (代理: {})，已清理隔离锁并自动释放本地转发端口",
                                sess.proxy_name
                            ),
                        );
                        drop(sess);
                        launcher_clone.emit_state(BrowserLifecycleState::Exited);
                        launcher_clone.emit_state(BrowserLifecycleState::Idle);

                        let hook = launcher_clone
                            .natural_exit_hook
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .clone();
                        if let Some(cb) = hook {
                            cb();
                        }
                    }
                    return;
                }
            }
        };
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(watch_fut);
        } else {
            tauri::async_runtime::spawn(watch_fut);
        }

        Ok(LaunchDetailedResult {
            browser: detected,
            recovered_existing: false,
            env_notice: align_notice.message,
        })
    }

    /// 唤起当前隔离目录正在后台驻留的 Brave 实例（用于「唤起已有窗口」按钮）
    pub fn focus_isolated_profile(
        &self,
        profile_dir: &Path,
        custom_browser_path: Option<&str>,
    ) -> Result<String, HumanizedError> {
        let detected = detect_browser(custom_browser_path, Some(&self.logger))?;
        let pids = crate::process_lock::find_processes_for_user_data_dir(
            profile_dir,
            Some(&detected.path.to_string_lossy()),
        );
        if pids.is_empty() {
            // 实际已无存活进程：顺手清理残锁并提示可直接重新启动
            let _ = ProcessLockManager::cleanup_lock_files(profile_dir);
            return Err(HumanizedError::new(
                "PROFILE_NOT_RUNNING",
                "未检测到该隔离环境的后台浏览器进程（已自动清理残留锁） → 请直接点击「启动安全浏览器访问 Claude」",
                format!("No active isolated process for {}", profile_dir.to_string_lossy()),
                Some(&self.logger),
            ));
        }

        try_focus_or_open_isolated_window(
            profile_dir,
            &detected.path,
            CLAUDE_WEB_URL,
            &pids,
            Some(&self.logger),
        )
        .map_err(|e| {
            HumanizedError::new(
                "FOCUS_BROWSER_FAILED",
                "未能唤起后台浏览器窗口 → 请点击「关闭此隔离实例并重启」恢复",
                e,
                Some(&self.logger),
            )
        })
    }

    /// 仅精准终止命令行严格匹配当前 `userDataDir` 的隔离进程（先温和终止，超时 2.5s 再强杀），绝不触碰用户日常 Brave
    pub fn terminate_isolated_profile(
        &self,
        profile_dir: &Path,
        custom_browser_path: Option<&str>,
        reason: &str,
    ) -> Result<usize, HumanizedError> {
        // 若内存托管会话正好对应当前 profile_dir，先安全卸下并终止其沙箱进程组
        let removed_matching_session = {
            let mut guard = self.active.lock().unwrap_or_else(|p| p.into_inner());
            if guard
                .as_ref()
                .map(|s| s.profile_dir == profile_dir)
                .unwrap_or(false)
            {
                guard.take()
            } else {
                None
            }
        };

        let expected_exe = custom_browser_path
            .and_then(|p| resolve_browser_executable_path(Path::new(p)))
            .or_else(|| {
                removed_matching_session
                    .as_ref()
                    .map(|s| s.browser.path.clone())
            })
            .or_else(|| detect_browser(custom_browser_path, None).ok().map(|d| d.path));

        // 优先执行温和终止（最多等待 2.5s）→ 超时精准强杀
        let killed = self
            .lock_manager
            .terminate_isolated_processes(
                profile_dir,
                expected_exe.as_deref(),
                Duration::from_millis(2500),
                Some(&self.logger),
            )
            .map_err(|e| {
                HumanizedError::new(
                    "TERMINATE_ISOLATED_FAILED",
                    "关闭当前隔离浏览器实例超时 → 请检查系统权限或重试",
                    e,
                    Some(&self.logger),
                )
            })?;

        if let Some(mut sess) = removed_matching_session {
            sess.sandbox.terminate_all();
            self.logger.info(
                LogKind::Launch,
                format!(
                    "已关闭当前隔离浏览器会话 (代理: {}，原因: {})",
                    sess.proxy_name, reason
                ),
            );
            drop(sess);
            self.emit_state(BrowserLifecycleState::Exited);
            self.emit_state(BrowserLifecycleState::Idle);
        }

        let _ = ProcessLockManager::cleanup_lock_files(profile_dir);
        Ok(killed)
    }

    /// 强制终止安全浏览器整个隔离进程树并立即释放 Forwarder 引用（供安全熔断或用户点击「关闭安全浏览器」调用）
    pub fn force_kill(&self, reason: &str) -> bool {
        let removed = {
            let mut guard = self.active.lock().unwrap_or_else(|p| p.into_inner());
            guard.take()
        };

        if let Some(mut sess) = removed {
            let dir_to_clean = sess.profile_dir.clone();
            sess.sandbox.terminate_all();
            let _ = ProcessLockManager::cleanup_lock_files(&dir_to_clean);
            self.logger.info(
                LogKind::Launch,
                format!(
                    "已强制终止安全浏览器隔离进程树并清理锁 (代理: {}，原因: {})",
                    sess.proxy_name, reason
                ),
            );
            drop(sess);
            self.emit_state(BrowserLifecycleState::Exited);
            self.emit_state(BrowserLifecycleState::Idle);
            true
        } else {
            false
        }
    }
}

fn is_real_brave_binary(path: &Path) -> bool {
    path.to_string_lossy().to_ascii_lowercase().contains("brave")
}
