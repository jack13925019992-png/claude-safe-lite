pub mod autostart;
pub mod browser_launcher;
pub mod checker;
pub mod commands;
pub mod constants;
pub mod crypto;
pub mod diagnostics;
pub mod forwarder;
pub mod human_errors;
pub mod license;
pub mod logger;
pub mod network_repair;
pub mod process_lock;
pub mod proxy_store;
pub mod socks5;
pub mod tool_launcher;
pub mod tray;
pub mod updater;
pub mod watchdog;
#[cfg(all(target_os = "windows", target_env = "gnu"))]
pub mod wv2_embedded;

use std::sync::{Arc, Mutex};
use tauri::{
    AppHandle, DragDropEvent, Emitter, LogicalSize, Manager, Theme, WebviewWindow, WindowEvent,
};

use crate::autostart::parse_silent_launch_flag;
use crate::browser_launcher::BrowserLauncher;
use crate::checker::Checker;
use crate::commands::{
    CliDragDropPayload, EVENT_BROWSER_STATE, EVENT_CIRCUIT_BREAKER_STATE, EVENT_CLI_DRAG_DROP,
    EVENT_CLI_DRAG_HOVER, EVENT_CLI_DRAG_LEAVE, EVENT_FORWARDER_STATE, EVENT_LICENSE_STATE,
    EVENT_SYSTEM_THEME_CHANGED, EVENT_UPDATE_AVAILABLE, EVENT_WATCHDOG_ALERT,
    EVENT_WINDOW_CLOSE_REQUESTED,
};
use crate::constants::UPDATE_CHECK_DELAY_SECS;
use crate::forwarder::{ForwarderLease, ForwarderManager, ForwarderStateSnapshot, LeaseOwner};
use crate::license::{heartbeat_check_cloud, HeartbeatOutcome};
use crate::logger::{LogKind, Logger};
use crate::process_lock::ProcessLockManager;
use crate::proxy_store::{
    resolve_cli_workdir_candidate, resolve_default_app_data_dir, ProxyStore, ResolvedTheme,
    ThemeMode,
};
use crate::tray::{focus_main_window, send_windows_notification, TrayManager, TrayVisualState};
use crate::updater::{check_latest_release, UpdateCheckOutcome};
use crate::watchdog::Watchdog;

/// 全局防重入操作互斥状态机（In-flight Guard）：
/// 防止用户双击「启动浏览器」或并发点击「启动 + 一键净化 / 修复断网 / 切换代理」导致自锁竞态。
pub struct OperationCoordinator {
    in_flight: Mutex<Option<String>>,
}

impl Default for OperationCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl OperationCoordinator {
    pub fn new() -> Self {
        Self {
            in_flight: Mutex::new(None),
        }
    }

    /// 尝试抢占全局互斥操作权；若已有其他高危/关键操作进行中，立即返回冲突的当前操作名称。
    pub fn try_acquire(self: &Arc<Self>, op_label: impl Into<String>) -> Result<OperationGuard, String> {
        let label = op_label.into();
        let mut guard = self.in_flight.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(ref current) = *guard {
            return Err(current.clone());
        }
        *guard = Some(label.clone());
        Ok(OperationGuard {
            coordinator: self.clone(),
            _label: label,
        })
    }

    pub fn current_operation(&self) -> Option<String> {
        self.in_flight
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

pub struct OperationGuard {
    coordinator: Arc<OperationCoordinator>,
    _label: String,
}

impl Drop for OperationGuard {
    fn drop(&mut self) {
        if let Ok(mut g) = self.coordinator.in_flight.lock() {
            *g = None;
        }
    }
}

/// 应用全局共享上下文
pub struct AppContext {
    pub logger: Arc<Logger>,
    pub proxy_store: Arc<ProxyStore>,
    pub forwarder_mgr: Arc<ForwarderManager>,
    pub checker: Arc<Checker>,
    pub browser_launcher: Arc<BrowserLauncher>,
    pub watchdog: Arc<Watchdog>,
    pub tray_mgr: Arc<TrayManager>,
    pub op_coordinator: Arc<OperationCoordinator>,
    pub background_lease: Mutex<Option<ForwarderLease>>,
    pub last_error_code: Mutex<Option<String>>,
    pub latest_update: Mutex<Option<UpdateCheckOutcome>>,
    pub started_silently: bool,
}

impl AppContext {
    pub fn record_error_code(&self, code: impl Into<String>) {
        let code_str = code.into();
        if !code_str.trim().is_empty() {
            if let Ok(mut g) = self.last_error_code.lock() {
                *g = Some(code_str);
            }
        }
    }

    pub fn clear_error_code(&self) {
        if let Ok(mut g) = self.last_error_code.lock() {
            *g = None;
        }
    }

    pub fn last_error_code(&self) -> Option<String> {
        self.last_error_code
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
    /// 根据当前熔断态、浏览器运行态与后台转发器状态刷新系统托盘图标与菜单可用性
    pub fn refresh_tray_visual(&self, _app: &AppHandle) {
        let forwarder_port = self.forwarder_mgr.active_port();
        let visual = if self.watchdog.is_locked() {
            TrayVisualState::TrippedLocked
        } else if self.browser_launcher.is_running() {
            let safe_mode = self.proxy_store.get_settings().safe_mode_enabled;
            TrayVisualState::ProtectedRunning {
                safe_mode,
                forwarder_port,
            }
        } else {
            TrayVisualState::Idle { forwarder_port }
        };
        self.tray_mgr.update_visual(visual);
    }

    /// 检查当前是否存在由本客户端托管运行的隔离 Brave 实例（内存会话或当前激活隔离目录经双重核验的存活进程）
    pub fn has_managed_isolated_browser_running(&self) -> bool {
        if self.browser_launcher.is_running() {
            return true;
        }
        if let Some(proxy_id) = self.proxy_store.active_proxy_id() {
            let env_id = self.proxy_store.active_browser_env_id();
            let profile_dir = self.proxy_store.profile_dir_for_env(&proxy_id, &env_id);
            let custom_path = self.proxy_store.get_settings().custom_browser_path;
            let expected_exe = custom_path
                .as_deref()
                .and_then(|p| crate::browser_launcher::resolve_browser_executable_path(std::path::Path::new(p)));
            if ProcessLockManager::has_verified_active_process(
                &profile_dir,
                expected_exe.as_deref(),
            ) {
                return true;
            }
        }
        false
    }

    pub fn latest_update(&self) -> Option<UpdateCheckOutcome> {
        self.latest_update
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub fn set_latest_update(&self, outcome: UpdateCheckOutcome) {
        if let Ok(mut g) = self.latest_update.lock() {
            *g = Some(outcome);
        }
    }

    /// 释放后台常驻转发器租约（供切换激活节点、修改/删除节点或退出授权前调用）
    pub fn drop_background_forwarder(&self) {
        let old = self
            .background_lease
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        if let Some(lease) = old {
            lease.release();
        }
    }

    /// 确保当前已授权且激活的代理保持本地常驻转发器（优先监听 127.0.0.1:12223，支持系统托盘后台持续运行）
    pub async fn sync_background_forwarder(&self) {
        if self.watchdog.is_locked() || !self.proxy_store.get_license_status().authorized {
            self.drop_background_forwarder();
            return;
        }

        let Some(upstream) = self.proxy_store.resolve_active_upstream().ok().flatten() else {
            self.drop_background_forwarder();
            return;
        };

        // 若已有同代理节点的常驻租约且转发器仍在运行，直接复用
        let already_matched = {
            let guard = self
                .background_lease
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            guard
                .as_ref()
                .map(|l| l.core().proxy_id == upstream.id)
                .unwrap_or(false)
                && matches!(
                    self.forwarder_mgr.snapshot(),
                    ForwarderStateSnapshot::Running { .. }
                )
        };
        if already_matched {
            return;
        }

        self.drop_background_forwarder();
        if let Ok(lease) = self
            .forwarder_mgr
            .acquire_lease(upstream, LeaseOwner::BackgroundDaemon)
            .await
        {
            let mut guard = self
                .background_lease
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            *guard = Some(lease);
        }
    }

    /// 安全彻底退出前清理：释放后台常驻租约 → 停止巡检 → 优雅终止安全浏览器进程树并清理全部残锁 → 停止本地转发器全部连接
    pub fn graceful_shutdown_all(&self) {
        self.drop_background_forwarder();
        self.watchdog.stop_monitoring();
        self.browser_launcher.force_kill("应用正在安全退出");
        // 兜底精准清理当前活跃隔离目录的失活残锁，绝不遗留僵尸锁
        let _ = self
            .browser_launcher
            .lock_manager()
            .sweep_all_stale_locks(&self.proxy_store.sandbox_dir(), Some(&self.logger));
        self.forwarder_mgr.shutdown_all();
        self.logger.info(LogKind::App, "Claude Safe Lite v2 已清理全部资源并安全退出");
    }
}

/// 主窗口期望尺寸与最小尺寸（按屏幕可用工作区动态封顶，绝不撑爆小屏）
pub const WINDOW_DEFAULT_WIDTH: f64 = 960.0;
pub const WINDOW_DEFAULT_HEIGHT: f64 = 700.0;
pub const WINDOW_MIN_WIDTH: f64 = 860.0;
pub const WINDOW_MIN_HEIGHT: f64 = 580.0;
/// 窗口初始高度严格不超过当前显示器可用工作区高度的 84%（落于 82%~85% 安全区间）
pub const WINDOW_MAX_HEIGHT_WORKAREA_RATIO: f64 = 0.84;
pub const WINDOW_MAX_WIDTH_WORKAREA_RATIO: f64 = 0.92;

/// 计算经当前显示器可用工作区约束后的主窗口初始尺寸与最小尺寸
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ConstrainedWindowSize {
    pub width: f64,
    pub height: f64,
    pub min_width: f64,
    pub min_height: f64,
}

/// 根据显示器可用工作区（逻辑像素）计算安全的窗口尺寸：
/// - 初始高度严格封顶在可用工作区高度的 84% 以内，且不超过默认值（700px），防止在 MacBook 或高缩放 Windows 屏上过高顶出边缘；
/// - 最小尺寸同步向下收敛，确保 `min_height <= height`、`min_width <= width`。
pub fn compute_constrained_window_size(
    work_area_logical_width: f64,
    work_area_logical_height: f64,
) -> ConstrainedWindowSize {
    let safe_max_w = if work_area_logical_width > 320.0 {
        (work_area_logical_width * WINDOW_MAX_WIDTH_WORKAREA_RATIO).floor()
    } else {
        WINDOW_DEFAULT_WIDTH
    };
    let safe_max_h = if work_area_logical_height > 320.0 {
        (work_area_logical_height * WINDOW_MAX_HEIGHT_WORKAREA_RATIO).floor()
    } else {
        WINDOW_DEFAULT_HEIGHT
    };

    let width = WINDOW_DEFAULT_WIDTH.min(safe_max_w).max(680.0_f64.min(safe_max_w));
    let height = WINDOW_DEFAULT_HEIGHT.min(safe_max_h).max(480.0_f64.min(safe_max_h));
    let min_width = WINDOW_MIN_WIDTH.min(width);
    let min_height = WINDOW_MIN_HEIGHT.min(height);

    ConstrainedWindowSize {
        width,
        height,
        min_width,
        min_height,
    }
}

/// 启动阶段按当前显示器可用工作区动态收敛主窗口高度与最小尺寸并居中
pub fn constrain_main_window_to_work_area(window: &WebviewWindow) {
    let monitor = window
        .current_monitor()
        .ok()
        .flatten()
        .or_else(|| window.primary_monitor().ok().flatten());

    let Some(monitor) = monitor else {
        return;
    };

    let scale = monitor.scale_factor().max(1.0);
    let work_area = monitor.work_area();
    let logical_w = work_area.size.width as f64 / scale;
    let logical_h = work_area.size.height as f64 / scale;

    let constrained = compute_constrained_window_size(logical_w, logical_h);
    let _ = window.set_min_size(Some(LogicalSize::new(
        constrained.min_width,
        constrained.min_height,
    )));
    let _ = window.set_size(LogicalSize::new(constrained.width, constrained.height));
    let _ = window.center();
}

/// 同步主窗口原生标题栏外观与初始底色（防止浅色模式顶黑脑门及启动瞬间白屏闪烁）
/// 注意：只更新外观与背景色，严禁销毁/重建/隐藏/最小化窗口，严禁修改窗口尺寸与焦点状态。
pub fn apply_window_theme(window: &WebviewWindow, mode: ThemeMode) -> ResolvedTheme {
    let target_tauri_theme = match mode {
        ThemeMode::System => None,
        ThemeMode::Light => Some(Theme::Light),
        ThemeMode::Dark => Some(Theme::Dark),
    };
    let _ = window.set_theme(target_tauri_theme);

    let system_is_dark = matches!(window.theme(), Ok(Theme::Dark));
    let resolved = mode.resolve_effective(system_is_dark);

    let bg = match resolved {
        ResolvedTheme::Dark => tauri::window::Color(11, 13, 17, 255),
        ResolvedTheme::Light => tauri::window::Color(245, 245, 247, 255),
    };
    let _ = window.set_background_color(Some(bg));
    resolved
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app_data_dir = resolve_default_app_data_dir()
        .unwrap_or_else(|_| std::env::temp_dir().join("ClaudeSafeLiteFallback"));
    let logger =
        Arc::new(Logger::new(&app_data_dir).expect("初始化 ClaudeSafeLite 日志目录失败"));
    let proxy_store = Arc::new(
        ProxyStore::load_or_init(app_data_dir, logger.clone())
            .expect("初始化 ClaudeSafeLite 配置中心失败"),
    );
    let forwarder_mgr = ForwarderManager::new(logger.clone());
    let checker = Checker::new(forwarder_mgr.clone(), logger.clone());
    let browser_launcher = BrowserLauncher::new(logger.clone());
    let watchdog = Watchdog::new(
        forwarder_mgr.clone(),
        browser_launcher.clone(),
        checker.clone(),
        logger.clone(),
    );
    let tray_mgr = Arc::new(TrayManager::new());

    let launch_args: Vec<String> = std::env::args().collect();
    let started_silently = parse_silent_launch_flag(&launch_args);

    logger.info(
        LogKind::App,
        format!(
            "Claude Safe Lite v2 后端引擎启动完成 (静默自启模式={})",
            started_silently
        ),
    );

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            focus_main_window(app);
        }))
        .plugin(tauri_plugin_notification::init())
        .manage(AppContext {
            logger,
            proxy_store,
            forwarder_mgr,
            checker,
            browser_launcher,
            watchdog,
            tray_mgr,
            op_coordinator: Arc::new(OperationCoordinator::new()),
            background_lease: Mutex::new(None),
            last_error_code: Mutex::new(None),
            latest_update: Mutex::new(None),
            started_silently,
        })
        .setup(|app| {
            let handle = app.handle().clone();
            let ctx = app.state::<AppContext>();

            #[cfg(windows)]
            crate::autostart::ensure_windows_notification_aumid(
                "com.claudesafelite.app",
                "Claude安全客户端",
            );

            // 若配置中开启了开机自启，仅在正式发行环境静默对齐可执行文件路径（带开发环境防污染保护）
            let initial_settings = ctx.proxy_store.get_settings();
            crate::autostart::sync_system_autostart_on_boot(initial_settings.auto_start_enabled);

            // 0. 窗口首次展示前同步对齐原生标题栏外观、背景色与屏幕可用工作区尺寸封顶（零白屏闪烁 Zero FOUC）
            if let Some(main_win) = app.get_webview_window("main") {
                constrain_main_window_to_work_area(&main_win);
                let _ = apply_window_theme(&main_win, initial_settings.theme_mode);
                if !ctx.started_silently {
                    let _ = main_win.show();
                } else {
                    ctx.logger.info(
                        LogKind::App,
                        "检测到开机静默自启标记，已跳过主窗口弹出并驻留系统托盘",
                    );
                }
            }

            // 1. 初始化系统托盘
            if let Err(err) = ctx.tray_mgr.init(&handle) {
                ctx.logger
                    .warn(LogKind::App, format!("初始化系统托盘失败: {}", err));
            }
            ctx.refresh_tray_visual(&handle);

            // 2. 绑定状态推送事件到前端 WebView
            {
                let h = handle.clone();
                ctx.forwarder_mgr.set_state_listener(move |snap| {
                    let _ = h.emit(EVENT_FORWARDER_STATE, snap);
                    if let Some(c) = h.try_state::<AppContext>() {
                        c.refresh_tray_visual(&h);
                    }
                });
            }
            {
                let h = handle.clone();
                ctx.browser_launcher.set_state_listener(move |st| {
                    let _ = h.emit(EVENT_BROWSER_STATE, st);
                });
            }
            {
                // 安全浏览器自然退出时：刷新系统托盘状态；若后台转发器未开启安全模式则停止巡检，否则维持后台巡检守护
                let h = handle.clone();
                ctx.browser_launcher.set_natural_exit_hook(move || {
                    if let Some(c) = h.try_state::<AppContext>() {
                        if !c.proxy_store.get_settings().safe_mode_enabled
                            || !matches!(
                                c.forwarder_mgr.snapshot(),
                                ForwarderStateSnapshot::Running { .. }
                            )
                        {
                            c.watchdog.stop_monitoring();
                        }
                        c.refresh_tray_visual(&h);
                    }
                });
            }
            {
                let h = handle.clone();
                ctx.watchdog.set_state_listener(move |snap| {
                    let _ = h.emit(EVENT_CIRCUIT_BREAKER_STATE, snap);
                });
            }
            {
                // 触发安全熔断时：推送系统原生通知气泡 + 前端弹窗事件 + 切换托盘告警红标
                let h = handle.clone();
                ctx.watchdog.set_alert_listener(move |alert| {
                    send_windows_notification(
                        &h,
                        &alert.notification_title,
                        &alert.notification_body,
                    );
                    let _ = h.emit(EVENT_WATCHDOG_ALERT, &alert);
                    if let Some(c) = h.try_state::<AppContext>() {
                        c.drop_background_forwarder();
                        c.refresh_tray_visual(&h);
                    }
                });
            }
            {
                // 后台巡检检测到非熔断类异常（如 Claude 站点不可访问）时发送系统原生通知提醒用户
                let h = handle.clone();
                ctx.watchdog.set_warning_listener(move |title, body| {
                    send_windows_notification(&h, &title, &body);
                });
            }

            // 3. 启动后自动拉起激活代理的 127.0.0.1:12223 本地常驻转发器，并静默向云端复验一次授权状态
            {
                let h = handle.clone();
                tauri::async_runtime::spawn(async move {
                    if let Some(c) = h.try_state::<AppContext>() {
                        c.sync_background_forwarder().await;
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    let Some(c) = h.try_state::<AppContext>() else {
                        return;
                    };
                    let Some(stored) = c.proxy_store.get_stored_license_payload() else {
                        return;
                    };
                    let temp_lease = match c.proxy_store.resolve_active_upstream().ok().flatten() {
                        Some(up) => c
                            .forwarder_mgr
                            .acquire_lease(up, LeaseOwner::CheckOrWatchdog)
                            .await
                            .ok(),
                        None => None,
                    };
                    let port = temp_lease.as_ref().map(|l| l.port());
                    let outcome = heartbeat_check_cloud(&stored, port).await;
                    drop(temp_lease);

                    match outcome {
                        HeartbeatOutcome::Valid(refreshed) => {
                            if let Ok(view) = c.proxy_store.save_verified_license(&refreshed) {
                                let _ = h.emit(EVENT_LICENSE_STATE, view);
                            }
                        }
                        HeartbeatOutcome::RevokedOrInvalid(reason) => {
                            c.drop_background_forwarder();
                            c.watchdog.stop_monitoring();
                            c.browser_launcher
                                .force_kill("云端授权已被吊销或失效，自动关闭安全浏览器");
                            c.refresh_tray_visual(&h);
                            if let Ok(view) = c.proxy_store.clear_license_with_reason(Some(reason))
                            {
                                let _ = h.emit(EVENT_LICENSE_STATE, view);
                            }
                        }
                        HeartbeatOutcome::TransientNetworkError => {}
                    }
                });
            }

            // 4. 启动 5 秒后异步静默检查轻量版本更新（断网/超时/限流 100% 静默吞错，绝不打扰启动）
            {
                let h = handle.clone();
                tauri::async_runtime::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(UPDATE_CHECK_DELAY_SECS)).await;
                    let Some(c) = h.try_state::<AppContext>() else {
                        return;
                    };
                    let port = c.forwarder_mgr.active_port();
                    let outcome = check_latest_release(port).await;
                    c.set_latest_update(outcome.clone());
                    if matches!(outcome, UpdateCheckOutcome::UpdateAvailable { .. }) {
                        let _ = h.emit(EVENT_UPDATE_AVAILABLE, &outcome);
                    }
                });
            }

            Ok(())
        })
        .on_window_event(|window, event| {
            if window.label() != "main" {
                return;
            }
            match event {
                WindowEvent::CloseRequested { api, .. } => {
                    let app_handle = window.app_handle();
                    if let Some(ctx) = app_handle.try_state::<AppContext>() {
                        let settings = ctx.proxy_store.get_settings();
                        let authorized = ctx.proxy_store.get_license_status().authorized;
                        if authorized && settings.close_to_tray {
                            // 默认行为：隐藏到托盘/菜单栏，持续维持本地转发与每 45s 安全巡检
                            api.prevent_close();
                            let _ = window.hide();
                        } else if ctx.has_managed_isolated_browser_running() {
                            // 未开启最小化到托盘但隔离浏览器运行中：弹出温和确认窗防误断网
                            api.prevent_close();
                            let _ = app_handle.emit(EVENT_WINDOW_CLOSE_REQUESTED, true);
                        } else {
                            ctx.graceful_shutdown_all();
                        }
                    }
                }
                WindowEvent::ThemeChanged(theme) => {
                    let is_dark = matches!(theme, Theme::Dark);
                    let app_handle = window.app_handle();
                    if let Some(ctx) = app_handle.try_state::<AppContext>() {
                        // 仅在「跟随系统」模式下才同步系统主题变更，防止手动锁定浅/深色时反向污染前端 systemIsDark 状态
                        if ctx.proxy_store.get_settings().theme_mode == ThemeMode::System {
                            let bg = if is_dark {
                                tauri::window::Color(11, 13, 17, 255)
                            } else {
                                tauri::window::Color(245, 245, 247, 255)
                            };
                            let _ = window.set_background_color(Some(bg));
                            let _ = app_handle.emit(
                                EVENT_SYSTEM_THEME_CHANGED,
                                if is_dark { "dark" } else { "light" },
                            );
                        }
                    }
                }
                WindowEvent::DragDrop(drag_event) => {
                    let app_handle = window.app_handle();
                    match drag_event {
                        DragDropEvent::Enter { .. } | DragDropEvent::Over { .. } => {
                            let _ = app_handle.emit(EVENT_CLI_DRAG_HOVER, true);
                        }
                        DragDropEvent::Leave => {
                            let _ = app_handle.emit(EVENT_CLI_DRAG_LEAVE, true);
                        }
                        DragDropEvent::Drop { paths, .. } => {
                            let _ = app_handle.emit(EVENT_CLI_DRAG_LEAVE, true);
                            if let Some(first_path) = paths.first() {
                                let was_file = first_path.is_file();
                                if let Some(resolved_dir) = resolve_cli_workdir_candidate(first_path)
                                {
                                    let _ = app_handle.emit(
                                        EVENT_CLI_DRAG_DROP,
                                        CliDragDropPayload {
                                            resolved_dir,
                                            was_file,
                                        },
                                    );
                                }
                            }
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_app_state,
            commands::activate_license,
            commands::deactivate_license,
            commands::update_settings,
            commands::set_browser_path,
            commands::list_proxies,
            commands::save_proxy,
            commands::duplicate_proxy,
            commands::delete_proxy,
            commands::set_active_proxy,
            commands::parse_proxy_text,
            commands::test_proxy_connection,
            commands::run_checks,
            commands::cancel_checks,
            commands::launch_browser,
            commands::close_browser,
            commands::focus_isolated_browser,
            commands::restart_isolated_browser,
            commands::create_browser_env,
            commands::set_active_browser_env,
            commands::get_diagnostic_report,
            commands::launch_claude_code,
            commands::launch_claude_desktop,
            commands::list_recent_cli_workdirs,
            commands::remove_recent_cli_workdir,
            commands::prune_missing_cli_workdirs,
            commands::check_app_update,
            commands::read_log,
            commands::export_log,
            commands::clear_log,
            commands::reset_env,
            commands::purify_environment,
            commands::repair_network,
            commands::check_brave_status,
            commands::get_brave_download_info,
            commands::pick_brave_path,
            commands::open_external,
            commands::hide_to_tray,
            commands::confirm_exit_app,
        ])
        .build(tauri::generate_context!())
        .expect("构建 Claude Safe Lite v2 应用失败")
        .run(|app_handle, event| {
            #[cfg(target_os = "macos")]
            if let tauri::RunEvent::Reopen {
                has_visible_windows: false,
                ..
            } = event
            {
                focus_main_window(app_handle);
            }
            let _ = (app_handle, event);
        });
}
