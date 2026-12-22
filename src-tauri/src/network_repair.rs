//! 跨平台「一键修复断网」模块（Windows & macOS 双端适配）
//!
//! 职责：
//! 1. Windows：重置当前用户系统代理注册表（免管理员权限）→ WinInet `InternetSetOptionW` 立即刷新 → `ipconfig /flushdns`；
//! 2. macOS：遍历活跃网络服务关闭 Web/SecureWeb/SOCKS/AutoProxy 代理开关并刷新 DNS 缓存（如需提权调用标准系统授权弹窗）；
//! 3. 重置后立即绕过任何系统代理直连国内基础网络回测，并向用户给出明确报喜或排查指引。

use std::time::{Duration, Instant};

use serde::Serialize;

use crate::constants::DOMESTIC_CONNECTIVITY_ENDPOINTS;
use crate::logger::{LogKind, Logger};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkRepairResult {
    pub proxy_reset_ok: bool,
    pub dns_flushed: bool,
    pub connectivity_ok: bool,
    pub probe_target: Option<String>,
    pub probe_latency_ms: Option<u64>,
    pub watchdog_paused: bool,
    pub cancelled_by_user: bool,
    pub forwarder_port: Option<u16>,
    pub port_changed_warning: Option<String>,
    pub headline: String,
    pub message: String,
    pub troubleshoot_steps: Vec<String>,
    pub technical_detail: String,
}

struct OsResetOutcome {
    proxy_reset_ok: bool,
    dns_flushed: bool,
    cancelled_by_user: bool,
    details: Vec<String>,
}

#[cfg(windows)]
fn reset_system_network_os() -> OsResetOutcome {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::ptr;
    use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
    use windows_sys::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_SET_VALUE, REG_DWORD, REG_SZ,
    };
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

    let mut details: Vec<String> = Vec::new();
    let mut proxy_reset_ok = false;

    let subkey: Vec<u16> =
        OsStr::new(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
    let mut hkey: HKEY = ptr::null_mut();

    let open_rc = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_SET_VALUE,
            &mut hkey,
        )
    };

    if open_rc == 0 && !hkey.is_null() {
        let val_enable: Vec<u16> = OsStr::new("ProxyEnable")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let zero: u32 = 0;
        let rc_enable = unsafe {
            RegSetValueExW(
                hkey,
                val_enable.as_ptr(),
                0,
                REG_DWORD,
                &zero as *const u32 as *const u8,
                std::mem::size_of::<u32>() as u32,
            )
        };

        let val_server: Vec<u16> = OsStr::new("ProxyServer")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let empty_wide: [u16; 1] = [0];
        let rc_server = unsafe {
            RegSetValueExW(
                hkey,
                val_server.as_ptr(),
                0,
                REG_SZ,
                empty_wide.as_ptr() as *const u8,
                std::mem::size_of::<u16>() as u32,
            )
        };

        let val_pac: Vec<u16> = OsStr::new("AutoConfigURL")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let rc_pac = unsafe { RegDeleteValueW(hkey, val_pac.as_ptr()) };

        unsafe {
            RegCloseKey(hkey);
        }

        let pac_ok = rc_pac == 0 || rc_pac == ERROR_FILE_NOT_FOUND;
        proxy_reset_ok = rc_enable == 0 && rc_server == 0 && pac_ok;
        details.push(format!(
            "Registry Internet Settings: ProxyEnable_rc={}, ProxyServer_rc={}, AutoConfigURL_rc={}",
            rc_enable, rc_server, rc_pac
        ));

        let ok1 = unsafe {
            InternetSetOptionW(
                ptr::null_mut(),
                INTERNET_OPTION_SETTINGS_CHANGED,
                ptr::null(),
                0,
            )
        };
        let ok2 = unsafe {
            InternetSetOptionW(ptr::null_mut(), INTERNET_OPTION_REFRESH, ptr::null(), 0)
        };
        details.push(format!(
            "WinInet InternetSetOptionW: settings_changed={}, refresh={}",
            ok1, ok2
        ));
    } else {
        details.push(format!("RegOpenKeyExW failed with code {}", open_rc));
    }

    let dns_flushed = match Command::new("ipconfig")
        .arg("/flushdns")
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
    {
        Ok(out) => {
            let ok = out.status.success();
            details.push(format!("ipconfig /flushdns exit={}", out.status));
            ok
        }
        Err(err) => {
            details.push(format!("ipconfig /flushdns spawn error: {}", err));
            false
        }
    };

    OsResetOutcome {
        proxy_reset_ok,
        dns_flushed,
        cancelled_by_user: false,
        details,
    }
}

#[cfg(target_os = "macos")]
fn posix_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

#[cfg(target_os = "macos")]
fn applescript_escape(raw: &str) -> String {
    raw.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(target_os = "macos")]
fn reset_system_network_os() -> OsResetOutcome {
    use std::process::{Command, Stdio};

    let mut details: Vec<String> = Vec::new();
    let mut services: Vec<String> = Vec::new();

    if let Ok(out) = Command::new("/usr/sbin/networksetup")
        .arg("-listallnetworkservices")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    {
        if out.status.success() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for line in stdout.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty()
                    || trimmed.starts_with("An asterisk")
                    || trimmed.starts_with('*')
                {
                    continue;
                }
                services.push(trimmed.to_string());
            }
        }
    }

    details.push(format!("macOS active network services: {:?}", services));

    let mut need_admin = false;
    let mut unprivileged_ok = true;
    for svc in &services {
        for flag in [
            "-setwebproxystate",
            "-setsecurewebproxystate",
            "-setsocksfirewallproxystate",
            "-setautoproxystate",
            "-setproxyautodiscovery",
        ] {
            match Command::new("/usr/sbin/networksetup")
                .args([flag, svc.as_str(), "off"])
                .stdin(Stdio::null())
                .output()
            {
                Ok(out) => {
                    if !out.status.success() {
                        unprivileged_ok = false;
                        need_admin = true;
                    }
                }
                Err(_) => {
                    unprivileged_ok = false;
                    need_admin = true;
                }
            }
        }
    }

    let dscache_ok = Command::new("/usr/bin/dscacheutil")
        .arg("-flushcache")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    let mdns_unpriv_ok = Command::new("/usr/bin/killall")
        .args(["-HUP", "mDNSResponder"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    if !mdns_unpriv_ok {
        need_admin = true;
    }

    let mut proxy_reset_ok = unprivileged_ok;
    let mut dns_flushed = dscache_ok && mdns_unpriv_ok;
    let mut cancelled_by_user = false;

    if need_admin {
        let mut cmds: Vec<String> = Vec::new();
        for svc in &services {
            let q_svc = posix_single_quote(svc);
            cmds.push(format!("/usr/sbin/networksetup -setwebproxystate {} off || true", q_svc));
            cmds.push(format!("/usr/sbin/networksetup -setsecurewebproxystate {} off || true", q_svc));
            cmds.push(format!("/usr/sbin/networksetup -setsocksfirewallproxystate {} off || true", q_svc));
            cmds.push(format!("/usr/sbin/networksetup -setautoproxystate {} off || true", q_svc));
            cmds.push(format!("/usr/sbin/networksetup -setproxyautodiscovery {} off || true", q_svc));
        }
        cmds.push("/usr/bin/dscacheutil -flushcache || true".to_string());
        cmds.push("/usr/bin/killall -HUP mDNSResponder || true".to_string());
        let shell_script = cmds.join("; ");
        let apple_script = format!(
            "do shell script \"{}\" with administrator privileges",
            applescript_escape(&shell_script)
        );

        match Command::new("/usr/bin/osascript")
            .arg("-e")
            .arg(&apple_script)
            .stdin(Stdio::null())
            .output()
        {
            Ok(out) => {
                if out.status.success() {
                    proxy_reset_ok = true;
                    dns_flushed = true;
                    details.push("macOS privileged networksetup & DNS flush succeeded".to_string());
                } else {
                    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    if stderr.contains("User canceled") || stderr.contains("-128") {
                        cancelled_by_user = true;
                    }
                    details.push(format!("macOS osascript admin reset failed: {}", stderr));
                }
            }
            Err(err) => {
                details.push(format!("macOS osascript spawn failed: {}", err));
            }
        }
    } else {
        details.push("macOS unprivileged networksetup & DNS flush succeeded".to_string());
    }

    OsResetOutcome {
        proxy_reset_ok,
        dns_flushed,
        cancelled_by_user,
        details,
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn reset_system_network_os() -> OsResetOutcome {
    OsResetOutcome {
        proxy_reset_ok: true,
        dns_flushed: true,
        cancelled_by_user: false,
        details: vec!["Linux/Unix environment: no global system proxy modified".to_string()],
    }
}

/// 绕过任何代理直连探测国内基础网络连通性
async fn probe_domestic_connectivity() -> (bool, Option<String>, Option<u64>, Vec<String>) {
    let mut probe_logs: Vec<String> = Vec::new();
    let client = match reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::limited(3))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            probe_logs.push(format!("Build domestic probe client failed: {}", e));
            return (false, None, None, probe_logs);
        }
    };

    for &url in DOMESTIC_CONNECTIVITY_ENDPOINTS {
        let start = Instant::now();
        match client.get(url).send().await {
            Ok(resp) => {
                let ms = start.elapsed().as_millis() as u64;
                let status = resp.status().as_u16();
                probe_logs.push(format!("Probe {} -> HTTP {} ({}ms)", url, status, ms));
                return (true, Some(url.to_string()), Some(ms), probe_logs);
            }
            Err(err) => {
                probe_logs.push(format!("Probe {} failed: {}", url, err));
            }
        }
    }

    (false, None, None, probe_logs)
}

/// 执行「一键修复断网」全流程（系统重置 + 国内连通性回测）
pub async fn execute_network_repair(
    watchdog_paused: bool,
    logger: &Logger,
) -> NetworkRepairResult {
    let os_outcome = tokio::task::spawn_blocking(reset_system_network_os)
        .await
        .unwrap_or_else(|e| OsResetOutcome {
            proxy_reset_ok: false,
            dns_flushed: false,
            cancelled_by_user: false,
            details: vec![format!("Network reset blocking task panicked: {}", e)],
        });

    let (connectivity_ok, probe_target, probe_latency_ms, mut probe_logs) =
        probe_domestic_connectivity().await;

    let mut all_details = os_outcome.details;
    all_details.append(&mut probe_logs);
    let technical_detail = all_details.join("\n");

    if os_outcome.cancelled_by_user {
        logger.warn(
            LogKind::App,
            "用户取消了 macOS 系统授权弹窗，一键修复断网未完成提权步骤",
        );
        return NetworkRepairResult {
            proxy_reset_ok: os_outcome.proxy_reset_ok,
            dns_flushed: os_outcome.dns_flushed,
            connectivity_ok,
            probe_target,
            probe_latency_ms,
            watchdog_paused,
            cancelled_by_user: true,
            forwarder_port: None,
            port_changed_warning: None,
            headline: "已取消系统授权，部分网络重置未完成".to_string(),
            message: if connectivity_ok {
                "当前国内基础网络可访问，但若仍有其他代理软件未关闭，请重新点击「一键修复断网」并输入开机密码完成全部清理。".to_string()
            } else {
                "您取消了系统密码授权。请重新点击「一键修复断网」并输入一次 macOS 开机密码，以彻底关闭遗留的系统代理。".to_string()
            },
            troubleshoot_steps: vec![
                "重新点击「一键修复断网」，在 macOS 弹窗中输入一次开机密码完成放行".to_string(),
                "检查系统顶部菜单栏或 Clash/Surge 等软件是否仍开启了 TUN 虚拟网卡".to_string(),
            ],
            technical_detail,
        };
    }

    if connectivity_ok {
        logger.info(
            LogKind::App,
            format!(
                "一键修复断网成功: proxy_reset={}, dns_flushed={}, probe={:?} ({:?}ms)",
                os_outcome.proxy_reset_ok, os_outcome.dns_flushed, probe_target, probe_latency_ms
            ),
        );
        NetworkRepairResult {
            proxy_reset_ok: os_outcome.proxy_reset_ok,
            dns_flushed: os_outcome.dns_flushed,
            connectivity_ok: true,
            probe_target,
            probe_latency_ms,
            watchdog_paused,
            cancelled_by_user: false,
            forwarder_port: None,
            port_changed_warning: None,
            headline: "网络已恢复正常！".to_string(),
            message: "网络已恢复正常！系统代理已重置，微信与国内网页现在可正常打开。（如需使用 Claude，随时点击下方启动按钮即可）".to_string(),
            troubleshoot_steps: Vec::new(),
            technical_detail,
        }
    } else {
        logger.warn(
            LogKind::App,
            format!("一键修复断网完成系统重置，但国内连通性回测仍失败:\n{}", technical_detail),
        );
        NetworkRepairResult {
            proxy_reset_ok: os_outcome.proxy_reset_ok,
            dns_flushed: os_outcome.dns_flushed,
            connectivity_ok: false,
            probe_target,
            probe_latency_ms,
            watchdog_paused,
            cancelled_by_user: false,
            forwarder_port: None,
            port_changed_warning: None,
            headline: "系统代理已重置，但国内网络仍未连通".to_string(),
            message: "已关闭系统代理并刷新 DNS，但检测到本机直连国内网页依然不通，请按以下指引排查：".to_string(),
            troubleshoot_steps: vec![
                "检查电脑 Wi-Fi / 网线连接是否正常，路由器或光猫是否掉线".to_string(),
                "检查电脑上是否开启了 Clash / Surge / V2rayN / Shadowrocket 等工具的「TUN 虚拟网卡模式」或第三方 VPN（TUN 模式需在对应软件中手动关闭）".to_string(),
                "尝试断开并重新连接 Wi-Fi（或切换手机热点测试），确认基础宽带恢复正常".to_string(),
            ],
            technical_detail,
        }
    }
}
