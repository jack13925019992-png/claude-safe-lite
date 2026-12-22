//! 系统托盘状态管理、高频快捷菜单与跨平台告警通知模块（TrayManager）
//!
//! 升级亮点（二期体验与防封升级）：
//! 1. macOS 菜单栏采用纯内存抗锯齿单色 Template 盾牌图标（`icon_as_template(true)`），原生自适应系统深浅色菜单栏；
//! 2. Windows 托盘采用高清晰多态彩色盾牌图标（就绪绿 / 待命灰蓝 / 异常红）；
//! 3. 完整提供高频快捷菜单：状态只读行、`显示主窗口`、`启动安全浏览器`、`关闭安全浏览器`、`启动 Claude Code (CLI)`、`一键修复断网`、`退出客户端`；
//! 4. 退出协同：点击「退出客户端」时先检测是否有托管运行的隔离 Brave 实例，若有则温和确认后再优雅清理转发器与锁文件，绝不遗留僵尸锁。

use std::sync::Mutex;

use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, Wry};
use tauri_plugin_notification::NotificationExt;

use crate::commands::{EVENT_TRAY_ACTION, EVENT_TRAY_EXIT_REQUESTED};

const MENU_ID_STATUS: &str = "tray_status_header";
const MENU_ID_SHOW_MAIN: &str = "tray_show_main";
const MENU_ID_LAUNCH_BROWSER: &str = "tray_launch_browser";
const MENU_ID_CLOSE_BROWSER: &str = "tray_close_browser";
const MENU_ID_LAUNCH_CLI: &str = "tray_launch_cli";
const MENU_ID_REPAIR_NETWORK: &str = "tray_repair_network";
const MENU_ID_QUIT_APP: &str = "tray_quit_app";

/// 托盘视觉状态枚举
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayVisualState {
    Idle {
        forwarder_port: Option<u16>,
    },
    ProtectedRunning {
        safe_mode: bool,
        forwarder_port: Option<u16>,
    },
    TrippedLocked,
}

pub struct TrayManager {
    inner: Mutex<Option<TrayHandles>>,
}

struct TrayHandles {
    tray: TrayIcon<Wry>,
    status_item: MenuItem<Wry>,
    launch_browser_item: MenuItem<Wry>,
    close_browser_item: MenuItem<Wry>,
}

impl Default for TrayManager {
    fn default() -> Self {
        Self::new()
    }
}

impl TrayManager {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(None),
        }
    }

    /// 在应用 setup 阶段挂载系统托盘与菜单事件
    pub fn init(&self, app: &AppHandle) -> Result<(), String> {
        let status_item = MenuItem::with_id(
            app,
            MENU_ID_STATUS,
            "安全转发：初始化中...",
            false,
            None::<&str>,
        )
        .map_err(|e| e.to_string())?;
        let sep_top = PredefinedMenuItem::separator(app).map_err(|e| e.to_string())?;
        let show_item = MenuItem::with_id(app, MENU_ID_SHOW_MAIN, "显示主窗口", true, None::<&str>)
            .map_err(|e| e.to_string())?;
        let launch_browser_item = MenuItem::with_id(
            app,
            MENU_ID_LAUNCH_BROWSER,
            "启动安全浏览器",
            true,
            None::<&str>,
        )
        .map_err(|e| e.to_string())?;
        let close_browser_item = MenuItem::with_id(
            app,
            MENU_ID_CLOSE_BROWSER,
            "关闭安全浏览器",
            false,
            None::<&str>,
        )
        .map_err(|e| e.to_string())?;
        let launch_cli_item = MenuItem::with_id(
            app,
            MENU_ID_LAUNCH_CLI,
            "启动 Claude Code (CLI)",
            true,
            None::<&str>,
        )
        .map_err(|e| e.to_string())?;
        let repair_item = MenuItem::with_id(
            app,
            MENU_ID_REPAIR_NETWORK,
            "一键修复断网",
            true,
            None::<&str>,
        )
        .map_err(|e| e.to_string())?;
        let sep_bottom = PredefinedMenuItem::separator(app).map_err(|e| e.to_string())?;
        let quit_item =
            MenuItem::with_id(app, MENU_ID_QUIT_APP, "退出客户端", true, None::<&str>)
                .map_err(|e| e.to_string())?;

        let menu = Menu::with_items(
            app,
            &[
                &status_item,
                &sep_top,
                &show_item,
                &launch_browser_item,
                &close_browser_item,
                &launch_cli_item,
                &repair_item,
                &sep_bottom,
                &quit_item,
            ],
        )
        .map_err(|e| e.to_string())?;

        let initial_icon = build_platform_tray_icon(TrayVisualState::Idle {
            forwarder_port: None,
        });

        let mut builder = TrayIconBuilder::with_id("main-tray")
            .icon(initial_icon)
            .tooltip("Claude安全客户端 · 安全转发待命")
            .menu(&menu)
            .show_menu_on_left_click(cfg!(target_os = "macos"))
            .on_menu_event(|app_handle, event| match event.id().as_ref() {
                MENU_ID_SHOW_MAIN => {
                    focus_main_window(app_handle);
                }
                MENU_ID_LAUNCH_BROWSER => {
                    focus_main_window(app_handle);
                    let _ = app_handle.emit(EVENT_TRAY_ACTION, "launch-browser");
                }
                MENU_ID_CLOSE_BROWSER => {
                    if let Some(ctx) = app_handle.try_state::<crate::AppContext>() {
                        ctx.watchdog.stop_monitoring();
                        ctx.browser_launcher
                            .force_kill("用户通过系统托盘关闭安全浏览器");
                        ctx.refresh_tray_visual(app_handle);
                    }
                }
                MENU_ID_LAUNCH_CLI => {
                    let h = app_handle.clone();
                    tauri::async_runtime::spawn(async move {
                        let Some(ctx) = h.try_state::<crate::AppContext>() else {
                            return;
                        };
                        if !ctx.proxy_store.get_license_status().authorized
                            || ctx.watchdog.is_locked()
                        {
                            focus_main_window(&h);
                            let _ = h.emit(EVENT_TRAY_ACTION, "launch-cli");
                            return;
                        }
                        let Some(upstream) =
                            ctx.proxy_store.resolve_active_upstream().ok().flatten()
                        else {
                            focus_main_window(&h);
                            let _ = h.emit(EVENT_TRAY_ACTION, "launch-cli");
                            return;
                        };
                        let recent_workdir = ctx
                            .proxy_store
                            .list_recent_cli_workdirs()
                            .into_iter()
                            .find(|w| w.exists)
                            .map(|w| w.path);
                        match crate::tool_launcher::launch_claude_code_cli(
                            recent_workdir,
                            upstream,
                            &ctx.forwarder_mgr,
                            &ctx.logger,
                        )
                        .await
                        {
                            Ok(msg) => {
                                send_windows_notification(&h, "Claude Code (CLI) 已启动", &msg);
                            }
                            Err(_) => {
                                focus_main_window(&h);
                                let _ = h.emit(EVENT_TRAY_ACTION, "launch-cli");
                            }
                        }
                    });
                }
                MENU_ID_REPAIR_NETWORK => {
                    focus_main_window(app_handle);
                    let _ = app_handle.emit(EVENT_TRAY_ACTION, "repair-network");
                }
                MENU_ID_QUIT_APP => {
                    if let Some(ctx) = app_handle.try_state::<crate::AppContext>() {
                        // 退出与锁/转发协同：若有本客户端托管的隔离 Brave 运行中，先唤起温和确认框防误中断
                        if ctx.has_managed_isolated_browser_running() {
                            focus_main_window(app_handle);
                            let _ = app_handle.emit(EVENT_TRAY_EXIT_REQUESTED, true);
                            return;
                        }
                        ctx.graceful_shutdown_all();
                    }
                    app_handle.exit(0);
                }
                _ => {}
            })
            .on_tray_icon_event(|tray_icon, event| {
                if !cfg!(target_os = "macos") {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        focus_main_window(tray_icon.app_handle());
                    }
                }
            });

        #[cfg(target_os = "macos")]
        {
            builder = builder.icon_as_template(true);
        }

        let tray = builder.build(app).map_err(|e| e.to_string())?;

        if let Ok(mut g) = self.inner.lock() {
            *g = Some(TrayHandles {
                tray,
                status_item,
                launch_browser_item,
                close_browser_item,
            });
        }

        Ok(())
    }

    /// 同步刷新托盘图标、悬停提示文案、安全转发状态行与浏览器菜单可用状态
    pub fn update_visual(&self, state: TrayVisualState) {
        let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let Some(ref handles) = *guard else {
            return;
        };

        let icon = build_platform_tray_icon(state);
        let (status_text, tooltip, can_launch_browser, can_close_browser) = match state {
            TrayVisualState::Idle {
                forwarder_port: Some(port),
            } => (
                format!("安全转发：就绪 (127.0.0.1:{})", port),
                format!("Claude安全客户端 · 安全转发就绪 (127.0.0.1:{})", port),
                true,
                false,
            ),
            TrayVisualState::Idle {
                forwarder_port: None,
            } => (
                "安全转发：待命（按需启动）".to_string(),
                "Claude安全客户端 · 安全转发待命".to_string(),
                true,
                false,
            ),
            TrayVisualState::ProtectedRunning {
                safe_mode: true,
                forwarder_port,
            } => {
                let port_hint = forwarder_port
                    .map(|p| format!(" (127.0.0.1:{})", p))
                    .unwrap_or_default();
                (
                    format!("安全转发：保护运行中{}", port_hint),
                    format!("Claude安全客户端 · 安全保护运行中{}", port_hint),
                    false,
                    true,
                )
            }
            TrayVisualState::ProtectedRunning {
                safe_mode: false,
                forwarder_port,
            } => {
                let port_hint = forwarder_port
                    .map(|p| format!(" (127.0.0.1:{})", p))
                    .unwrap_or_default();
                (
                    format!("安全转发：运行中（安全模式已关）{}", port_hint),
                    format!("Claude安全客户端 · 浏览器运行中{}", port_hint),
                    false,
                    true,
                )
            }
            TrayVisualState::TrippedLocked => (
                "安全转发：异常（已触发安全熔断）".to_string(),
                "Claude安全客户端 · 【安全转发异常 - 已熔断锁定】".to_string(),
                false,
                false,
            ),
        };

        let _ = handles.tray.set_icon(Some(icon));
        #[cfg(target_os = "macos")]
        {
            let _ = handles.tray.set_icon_as_template(true);
        }
        let _ = handles.tray.set_tooltip(Some(tooltip));
        let _ = handles.status_item.set_text(status_text);
        let _ = handles.launch_browser_item.set_enabled(can_launch_browser);
        let _ = handles.close_browser_item.set_enabled(can_close_browser);
    }
}

/// 唤醒并置顶聚焦主窗口
pub fn focus_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

/// 发送跨平台系统原生告警通知（Windows WinRT Toast 自动注册 AUMID + macOS Notification Center 兜底）
pub fn send_windows_notification(app: &AppHandle, title: &str, body: &str) {
    if app
        .notification()
        .builder()
        .title(title)
        .body(body)
        .show()
        .is_ok()
    {
        return;
    }

    #[cfg(windows)]
    {
        crate::autostart::ensure_windows_notification_aumid(
            "com.claudesafelite.app",
            "Claude安全客户端",
        );
        let _ = app.notification().builder().title(title).body(body).show();
    }

    #[cfg(target_os = "macos")]
    {
        let esc_title = title.replace('\\', "\\\\").replace('"', "\\\"");
        let esc_body = body.replace('\\', "\\\\").replace('"', "\\\"");
        let script = format!(
            "display notification \"{}\" with title \"{}\"",
            esc_body, esc_title
        );
        let _ = std::process::Command::new("/usr/bin/osascript")
            .args(["-e", &script])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }
}

/// 按平台生成自适应托盘图标：
/// - macOS：单色纯黑 Alpha 抗锯齿 Template 盾牌图标（由系统按深浅菜单栏自动反色）
/// - Windows / 其他：高清晰彩色状态盾牌图标
fn build_platform_tray_icon(state: TrayVisualState) -> Image<'static> {
    #[cfg(target_os = "macos")]
    {
        match state {
            TrayVisualState::TrippedLocked => generate_macos_template_shield_icon(true, false),
            TrayVisualState::ProtectedRunning { .. } => {
                generate_macos_template_shield_icon(false, true)
            }
            TrayVisualState::Idle { forwarder_port } => {
                generate_macos_template_shield_icon(false, forwarder_port.is_some())
            }
        }
    }

    #[cfg(not(target_os = "macos"))]
    {
        match state {
            TrayVisualState::Idle {
                forwarder_port: Some(_),
            } => generate_color_shield_rgba_icon(48, 209, 88),
            TrayVisualState::Idle {
                forwarder_port: None,
            } => generate_color_shield_rgba_icon(120, 134, 152),
            TrayVisualState::ProtectedRunning { safe_mode: true, .. } => {
                generate_color_shield_rgba_icon(46, 160, 67)
            }
            TrayVisualState::ProtectedRunning {
                safe_mode: false, ..
            } => generate_color_shield_rgba_icon(10, 132, 255),
            TrayVisualState::TrippedLocked => generate_color_shield_rgba_icon(255, 69, 58),
        }
    }
}

/// macOS 专用 36x36 (@2x 18pt) 单色 Template 盾牌图标（纯黑 RGB=0,0,0，仅通过 Alpha 通道勾勒清晰矢量质感）
#[cfg(target_os = "macos")]
fn generate_macos_template_shield_icon(alert_badge: bool, active_dot: bool) -> Image<'static> {
    const SIZE: usize = 36;
    let mut rgba = vec![0u8; SIZE * SIZE * 4];
    let cx = 17.5f32;

    for y in 0..SIZE {
        for x in 0..SIZE {
            let fx = x as f32;
            let fy = y as f32;
            let dx = (fx - cx).abs();

            // 构造苹果风格盾牌轮廓 SDF 近似（顶部圆润平肩 + 下半段优雅收尖）
            let in_y = (4.0..=31.0).contains(&fy);
            let half_w = if fy < 16.0 {
                11.2
            } else {
                let t = ((fy - 16.0) / 15.0).clamp(0.0, 1.0);
                11.2 * (1.0 - t * t * 0.94)
            };

            let mut alpha = 0u8;
            if in_y && dx <= half_w {
                let edge_dist = (half_w - dx)
                    .min(fy - 4.0)
                    .min(31.0 - fy);
                // 盾牌边框描边 2.6px
                if edge_dist <= 2.7 {
                    alpha = 240;
                } else if active_dot && !alert_badge {
                    // 就绪/运行中：盾牌中心实心对勾/圆点微标
                    let d_center = ((fx - cx).powi(2) + (fy - 16.8).powi(2)).sqrt();
                    if d_center <= 3.8 {
                        alpha = 235;
                    }
                } else if alert_badge {
                    // 异常熔断：盾牌中心绘制醒目感叹号
                    let in_stem = dx <= 1.5 && (10.0..=19.0).contains(&fy);
                    let in_dot = ((fx - cx).powi(2) + (fy - 23.0).powi(2)).sqrt() <= 1.8;
                    if in_stem || in_dot {
                        alpha = 250;
                    }
                }
            }

            let idx = (y * SIZE + x) * 4;
            rgba[idx] = 0;
            rgba[idx + 1] = 0;
            rgba[idx + 2] = 0;
            rgba[idx + 3] = alpha;
        }
    }

    Image::new_owned(rgba, SIZE as u32, SIZE as u32)
}

/// Windows / 通用平台 32x32 抗锯齿彩色双层圆环状态图标（零外部图片文件 IO 依赖）
#[cfg(not(target_os = "macos"))]
fn generate_color_shield_rgba_icon(r: u8, g: u8, b: u8) -> Image<'static> {
    const SIZE: usize = 32;
    let mut rgba = vec![0u8; SIZE * SIZE * 4];
    let center = 15.5f32;

    for y in 0..SIZE {
        for x in 0..SIZE {
            let dx = x as f32 - center;
            let dy = y as f32 - center;
            let dist = (dx * dx + dy * dy).sqrt();
            let idx = (y * SIZE + x) * 4;

            if dist <= 8.5 {
                rgba[idx] = r;
                rgba[idx + 1] = g;
                rgba[idx + 2] = b;
                rgba[idx + 3] = 255;
            } else if dist <= 13.8 {
                rgba[idx] = 18;
                rgba[idx + 1] = 26;
                rgba[idx + 2] = 38;
                rgba[idx + 3] = 245;
            } else if dist <= 15.0 {
                rgba[idx] = r;
                rgba[idx + 1] = g;
                rgba[idx + 2] = b;
                rgba[idx + 3] = 190;
            }
        }
    }

    Image::new_owned(rgba, SIZE as u32, SIZE as u32)
}
