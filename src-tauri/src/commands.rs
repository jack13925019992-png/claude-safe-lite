//! Tauri 前后端命令契约实现（严格对齐需求文档 8.2 & 4.4）

use std::time::Duration;

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};

use crate::browser_launcher::{
    check_brave_status as detect_brave_status, detect_browser,
    get_brave_download_info as resolve_brave_download_info, map_country_to_iana_timezone,
    resolve_browser_executable_path, BraveDetectionStatus, BraveDownloadInfo,
    BrowserLifecycleState, DetectedBrowser,
};
use crate::checker::{CheckItemResult, CheckReport};
use crate::constants::PREFLIGHT_CHECK_TIMEOUT_SECS;
use crate::forwarder::{ForwarderStateSnapshot, LeaseOwner};
use crate::human_errors::HumanizedError;
use crate::license::LicenseStatusView;
use crate::logger::{LogKind, LogLevel};
use crate::network_repair::{execute_network_repair, NetworkRepairResult};
use crate::process_lock::{CountrySwitchDecision, CountrySwitchPrompt, ProcessLockManager};
use crate::proxy_store::{
    AppSettings, BrowserProfileEnv, ParsedProxyDraft, ProxyView, RecentWorkdirItem, SaveProxyInput,
    StoreError,
};
use crate::tool_launcher::{
    execute_purify_environment, execute_reset_environment, launch_claude_code_cli,
    launch_claude_desktop_app, open_external_https_url, show_pick_brave_dialog,
    show_save_log_dialog, PurifyEnvOptions, PurifySummary, ResetEnvOptions, ResetSummary,
};
use crate::updater::{check_latest_release, UpdateCheckOutcome};
use crate::watchdog::CircuitBreakerSnapshot;
use crate::{apply_window_theme, AppContext};

pub const EVENT_CHECK_PROGRESS: &str = "check-progress";
pub const EVENT_BROWSER_STATE: &str = "browser-state";
pub const EVENT_FORWARDER_STATE: &str = "forwarder-state";
pub const EVENT_CIRCUIT_BREAKER_STATE: &str = "circuit-breaker-state";
pub const EVENT_WATCHDOG_ALERT: &str = "watchdog-alert";
pub const EVENT_WINDOW_CLOSE_REQUESTED: &str = "window-close-requested";
pub const EVENT_LICENSE_STATE: &str = "license-state";
pub const EVENT_SYSTEM_THEME_CHANGED: &str = "system-theme-changed";
pub const EVENT_UPDATE_AVAILABLE: &str = "update-available";
pub const EVENT_TRAY_ACTION: &str = "tray-action";
pub const EVENT_TRAY_EXIT_REQUESTED: &str = "tray-exit-requested";
pub const EVENT_CLI_DRAG_HOVER: &str = "cli-drag-hover";
pub const EVENT_CLI_DRAG_LEAVE: &str = "cli-drag-leave";
pub const EVENT_CLI_DRAG_DROP: &str = "cli-drag-drop";

/// 原生文件夹拖拽事件载荷
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CliDragDropPayload {
    pub resolved_dir: String,
    pub was_file: bool,
}

/// 首屏聚合全局状态响应
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppFullStateResponse {
    pub app_version: String,
    pub platform: String,
    pub license: LicenseStatusView,
    pub proxies: Vec<ProxyView>,
    pub active_proxy_id: Option<String>,
    pub settings: AppSettings,
    pub system_is_dark: bool,
    pub started_silently: bool,
    pub has_initial_purified: bool,
    pub brave_status: BraveDetectionStatus,
    pub browser_envs: Vec<BrowserProfileEnv>,
    pub active_browser_env_id: String,
    pub recent_cli_workdirs: Vec<RecentWorkdirItem>,
    pub latest_update: Option<UpdateCheckOutcome>,
    pub browser_state: BrowserLifecycleState,
    pub running_proxy_id: Option<String>,
    pub running_browser_env_id: Option<String>,
    pub forwarder_state: ForwarderStateSnapshot,
    pub circuit_breaker: CircuitBreakerSnapshot,
    pub latest_report: Option<CheckReport>,
    pub recovered_from_backup: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserEnvStateResponse {
    pub browser_envs: Vec<BrowserProfileEnv>,
    pub active_browser_env_id: String,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivateLicenseInput {
    pub name: String,
    pub phone: String,
    pub license_code: String,
    pub proxy_input: Option<SaveProxyInput>,
}

/// 代理列表响应
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyListResponse {
    pub proxies: Vec<ProxyView>,
    pub active_proxy_id: Option<String>,
}

/// 「启动安全浏览器」返回的多态结构（精准承载阻断、Brave 缺失引导、非关键项黄灯二次确认与启动成功）
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "outcome", rename_all = "camelCase")]
pub enum LaunchBrowserResponse {
    #[serde(rename_all = "camelCase")]
    Launched {
        browser: DetectedBrowser,
        forwarder_port: u16,
        recovered_existing: bool,
        env_notice: Option<String>,
    },
    #[serde(rename_all = "camelCase")]
    NeedsWarningConfirm {
        warnings: Vec<CheckItemResult>,
        report: CheckReport,
    },
    #[serde(rename_all = "camelCase")]
    NeedsCountrySwitchConfirm {
        prompt: CountrySwitchPrompt,
        report: Option<CheckReport>,
    },
    #[serde(rename_all = "camelCase")]
    BraveMissing {
        download_info: BraveDownloadInfo,
    },
    #[serde(rename_all = "camelCase")]
    Blocked {
        reason: HumanizedError,
        report: Option<CheckReport>,
    },
}

fn acquire_op_guard(
    ctx: &AppContext,
    op_name: &str,
) -> Result<crate::OperationGuard, HumanizedError> {
    ctx.op_coordinator.try_acquire(op_name).map_err(|busy| {
        HumanizedError::new(
            "OPERATION_IN_PROGRESS",
            format!("正在执行「{}」，请等待当前操作完成后再试", busy),
            format!("Rejected concurrent '{}' while '{}' is in-flight", op_name, busy),
            Some(&ctx.logger),
        )
    })
}

fn map_store_err(err: StoreError, ctx: &AppContext) -> HumanizedError {
    match err {
        StoreError::Validation(msg) | StoreError::ParseError(msg) => {
            HumanizedError::new("VALIDATION_ERROR", msg, "Input validation rejected", Some(&ctx.logger))
        }
        StoreError::License(le) => HumanizedError::new(
            "LICENSE_INVALID",
            le.to_string(),
            "Ed25519 license verification rejected",
            Some(&ctx.logger),
        ),
        StoreError::Unauthorized => HumanizedError::new(
            "LICENSE_UNAUTHORIZED",
            "软件尚未通过授权验证或授权已过期 → 请先在授权访问界面输入有效授权码",
            "ensure_authorized rejected call",
            Some(&ctx.logger),
        ),
        StoreError::ProxyNotFound => HumanizedError::new(
            "PROXY_NOT_FOUND",
            "未找到指定的代理配置，可能已被删除",
            "Proxy ID not found",
            Some(&ctx.logger),
        ),
        StoreError::Crypto(ce) => HumanizedError::new(
            "DPAPI_CRYPTO_ERROR",
            if cfg!(windows) {
                "系统凭据加密服务 (Windows DPAPI) 调用失败，为保障安全已拒绝明文保存"
            } else {
                "本机安全凭据加密服务调用失败（可能跨设备拷贝了配置），为保障安全已拒绝明文保存"
            },
            ce.to_string(),
            Some(&ctx.logger),
        ),
        other => HumanizedError::new(
            "STORE_IO_ERROR",
            "读写配置文件失败 → 请检查磁盘权限或杀毒软件拦截",
            other.to_string(),
            Some(&ctx.logger),
        ),
    }
}

#[tauri::command]
pub fn get_app_state(app: AppHandle, ctx: State<'_, AppContext>) -> AppFullStateResponse {
    let license = ctx.proxy_store.get_license_status();
    let (proxies, active_proxy_id) = ctx.proxy_store.list_proxies();
    let settings = ctx.proxy_store.get_settings();
    let has_initial_purified = ctx.proxy_store.has_initial_purified();
    let brave_status = detect_brave_status(settings.custom_browser_path.as_deref());
    let (browser_envs, active_browser_env_id) = ctx.proxy_store.list_browser_envs();
    let recent_cli_workdirs = ctx.proxy_store.list_recent_cli_workdirs();
    let latest_update = ctx.latest_update();
    let system_is_dark = app
        .get_webview_window("main")
        .and_then(|w| w.theme().ok())
        .map(|t| matches!(t, tauri::Theme::Dark))
        .unwrap_or(true);
    let browser_state = if ctx.browser_launcher.is_running() {
        BrowserLifecycleState::Running
    } else {
        BrowserLifecycleState::Idle
    };

    AppFullStateResponse {
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        platform: std::env::consts::OS.to_string(),
        license,
        proxies,
        active_proxy_id,
        settings,
        system_is_dark,
        started_silently: ctx.started_silently,
        has_initial_purified,
        brave_status,
        browser_envs,
        active_browser_env_id,
        recent_cli_workdirs,
        latest_update,
        browser_state,
        running_proxy_id: ctx.browser_launcher.running_proxy_id(),
        running_browser_env_id: ctx.browser_launcher.running_env_id(),
        forwarder_state: ctx.forwarder_mgr.snapshot(),
        circuit_breaker: ctx.watchdog.snapshot(),
        latest_report: ctx.checker.latest_report(),
        recovered_from_backup: ctx.proxy_store.take_recovered_notice(),
    }
}

#[tauri::command]
pub async fn activate_license(
    input: ActivateLicenseInput,
    ctx: State<'_, AppContext>,
) -> Result<LicenseStatusView, HumanizedError> {
    // 1. 若登录页填写了代理或本机已有激活代理，准备可选的本地转发器端口供云端核销双通道穿透
    let transient_upstream = if let Some(ref proxy_in) = input.proxy_input {
        Some(
            ctx.proxy_store
                .resolve_transient_upstream(proxy_in)
                .map_err(|e| map_store_err(e, &ctx))?,
        )
    } else {
        ctx.proxy_store.resolve_active_upstream().ok().flatten()
    };

    let temp_lease = match transient_upstream {
        Some(up) => ctx
            .forwarder_mgr
            .acquire_lease(up, LeaseOwner::CheckOrWatchdog)
            .await
            .ok(),
        None => None,
    };
    let fallback_port = temp_lease.as_ref().map(|l| l.port());

    // 2. 向云端发起一机一码核销与 Ed25519 响应签名验证
    let verified_payload = crate::license::activate_with_cloud(
        &input.name,
        &input.phone,
        &input.license_code,
        fallback_port,
    )
    .await
    .map_err(|e| map_store_err(StoreError::License(e), &ctx))?;

    drop(temp_lease);

    // 3. 授权核验通过后，若登录页一并填写了 SOCKS5 代理配置，加密保存并设为激活代理
    if let Some(proxy_in) = input.proxy_input {
        let saved_proxy = ctx
            .proxy_store
            .save_proxy(proxy_in)
            .map_err(|e| map_store_err(e, &ctx))?;
        let _ = ctx
            .proxy_store
            .set_active_proxy(&saved_proxy.id)
            .map_err(|e| map_store_err(e, &ctx))?;
        ctx.logger.info(
            LogKind::App,
            format!("授权登录页已同步保存并激活代理配置: {}", saved_proxy.name),
        );
    }

    // 4. DPAPI 加密持久化本机授权凭证
    let view = ctx
        .proxy_store
        .save_verified_license(&verified_payload)
        .map_err(|e| map_store_err(e, &ctx))?;

    ctx.sync_background_forwarder().await;

    ctx.logger.info(
        LogKind::App,
        format!(
            "云端一机一码授权激活成功: 用户={} | 设备码={} | 到期={}",
            view.holder_name.as_deref().unwrap_or(""),
            view.machine_code,
            view.expires_at.as_deref().unwrap_or("永久有效")
        ),
    );
    Ok(view)
}

#[tauri::command]
pub fn deactivate_license(
    app: AppHandle,
    ctx: State<'_, AppContext>,
) -> Result<LicenseStatusView, HumanizedError> {
    ctx.drop_background_forwarder();
    ctx.watchdog.stop_monitoring();
    if ctx.browser_launcher.is_running() {
        ctx.browser_launcher.force_kill("切换软件授权，自动关闭安全浏览器");
    }
    ctx.refresh_tray_visual(&app);

    let view = ctx
        .proxy_store
        .clear_license_with_reason(None)
        .map_err(|e| map_store_err(e, &ctx))?;
    ctx.logger.info(LogKind::App, "用户已退出当前软件授权登录态");
    Ok(view)
}

#[tauri::command]
pub fn update_settings(
    settings: AppSettings,
    app: AppHandle,
    ctx: State<'_, AppContext>,
) -> Result<AppSettings, HumanizedError> {
    let prev = ctx.proxy_store.get_settings();
    if prev.auto_start_enabled != settings.auto_start_enabled {
        crate::autostart::apply_system_autostart(settings.auto_start_enabled).map_err(|err| {
            HumanizedError::new(
                "AUTOSTART_ERROR",
                "设置开机自动启动失败 → 请检查安全软件是否拦截了当前用户启动项写入",
                err,
                Some(&ctx.logger),
            )
        })?;
        ctx.logger.info(
            LogKind::App,
            format!(
                "已{}开机自动启动",
                if settings.auto_start_enabled {
                    "开启"
                } else {
                    "关闭"
                }
            ),
        );
    }

    let saved = ctx
        .proxy_store
        .update_settings(settings)
        .map_err(|e| map_store_err(e, &ctx))?;

    let theme_changed = prev.theme_mode != saved.theme_mode;
    let watchdog_cfg_changed = prev.safe_mode_enabled != saved.safe_mode_enabled
        || prev.watchdog_interval_sec != saved.watchdog_interval_sec;
    let only_theme_changed = theme_changed
        && !watchdog_cfg_changed
        && prev.auto_start_enabled == saved.auto_start_enabled
        && prev.close_to_tray == saved.close_to_tray
        && prev.custom_browser_path == saved.custom_browser_path;

    // 仅在主题真实变化时同步原生标题栏外观（严禁隐藏/重建/改变窗口尺寸或触发失焦）
    if theme_changed {
        if let Some(main_win) = app.get_webview_window("main") {
            let _ = apply_window_theme(&main_win, saved.theme_mode);
        }
    }

    // 纯切换外观主题时零打扰后台 Watchdog 与系统托盘，杜绝触发任何重绘抖动、焦点丢失或多余检测
    if only_theme_changed {
        return Ok(saved);
    }

    // 仅在安全模式开关或巡检周期发生变更，或开启安全模式但尚未启动巡检时同步 Watchdog
    if saved.safe_mode_enabled {
        if watchdog_cfg_changed || !ctx.watchdog.snapshot().monitoring_active {
            if let ForwarderStateSnapshot::Running { port, .. } = ctx.forwarder_mgr.snapshot() {
                if let Some(rep) = ctx.checker.latest_report() {
                    if rep.critical_all_green() {
                        if let Some(ip) = rep.exit_ip {
                            ctx.watchdog.start_monitoring(
                                port,
                                ip,
                                rep.country_code,
                                Duration::from_secs(saved.watchdog_interval_sec),
                            );
                        }
                    }
                }
            }
        }
    } else if watchdog_cfg_changed {
        ctx.watchdog.stop_monitoring();
    }

    ctx.refresh_tray_visual(&app);
    Ok(saved)
}

#[tauri::command]
pub fn set_browser_path(
    path: Option<String>,
    app: AppHandle,
    ctx: State<'_, AppContext>,
) -> Result<AppSettings, HumanizedError> {
    let mut current = ctx.proxy_store.get_settings();
    current.custom_browser_path = path;
    update_settings(current, app, ctx)
}

#[tauri::command]
pub fn list_proxies(ctx: State<'_, AppContext>) -> ProxyListResponse {
    let (proxies, active_proxy_id) = ctx.proxy_store.list_proxies();
    ProxyListResponse {
        proxies,
        active_proxy_id,
    }
}

#[tauri::command]
pub async fn save_proxy(
    input: SaveProxyInput,
    ctx: State<'_, AppContext>,
) -> Result<ProxyView, HumanizedError> {
    // 若正在编辑当前安全浏览器运行中的代理，拦截防止运行态连接参数不一致
    if let (Some(ref editing_id), Some(ref running_id)) =
        (&input.id, ctx.browser_launcher.running_proxy_id())
    {
        if editing_id == running_id {
            return Err(HumanizedError::new(
                "PROXY_IN_USE",
                "该代理配置的安全浏览器正在运行中 → 请先关闭安全浏览器后再修改此配置",
                "Cannot mutate currently running browser's proxy config",
                Some(&ctx.logger),
            ));
        }
    }

    let (_, prev_active) = ctx.proxy_store.list_proxies();
    let editing_active = input.id.is_some() && input.id == prev_active;
    if editing_active {
        ctx.watchdog.stop_monitoring();
        ctx.drop_background_forwarder();
    }

    let view = ctx
        .proxy_store
        .save_proxy(input)
        .map_err(|e| map_store_err(e, &ctx))?;
    ctx.sync_background_forwarder().await;
    ctx.logger
        .info(LogKind::App, format!("已保存代理配置: {}", view.name));
    Ok(view)
}

#[tauri::command]
pub fn duplicate_proxy(id: String, ctx: State<'_, AppContext>) -> Result<ProxyView, HumanizedError> {
    let view = ctx
        .proxy_store
        .duplicate_proxy(&id)
        .map_err(|e| map_store_err(e, &ctx))?;
    ctx.logger
        .info(LogKind::App, format!("已复制代理配置: {}", view.name));
    Ok(view)
}

#[tauri::command]
pub async fn delete_proxy(
    id: String,
    ctx: State<'_, AppContext>,
) -> Result<Option<String>, HumanizedError> {
    if ctx.browser_launcher.running_proxy_id().as_deref() == Some(id.as_str()) {
        return Err(HumanizedError::new(
            "PROXY_IN_USE",
            "该代理配置的安全浏览器正在运行 → 请先关闭安全浏览器后再删除",
            "Cannot delete active browser proxy",
            Some(&ctx.logger),
        ));
    }

    let (_, prev_active) = ctx.proxy_store.list_proxies();
    if prev_active.as_deref() == Some(id.as_str()) {
        ctx.watchdog.stop_monitoring();
        ctx.drop_background_forwarder();
    }

    let next_active = ctx
        .proxy_store
        .delete_proxy(&id)
        .map_err(|e| map_store_err(e, &ctx))?;
    ctx.sync_background_forwarder().await;
    ctx.logger
        .info(LogKind::App, format!("已删除代理配置 ID={}", id));
    Ok(next_active)
}

#[tauri::command]
pub async fn set_active_proxy(
    id: String,
    ctx: State<'_, AppContext>,
) -> Result<ProxyView, HumanizedError> {
    let _op_guard = acquire_op_guard(&ctx, "切换代理配置")?;
    if let Some(running_id) = ctx.browser_launcher.running_proxy_id() {
        if running_id != id {
            return Err(HumanizedError::new(
                "BROWSER_RUNNING_SWITCH_BLOCKED",
                "安全浏览器正在运行中 → 请先关闭安全浏览器后再切换激活代理（防止代理环境错乱）",
                format!("Running proxy={} cannot switch to {}", running_id, id),
                Some(&ctx.logger),
            ));
        }
    }

    ctx.watchdog.stop_monitoring();
    ctx.drop_background_forwarder();

    let view = ctx
        .proxy_store
        .set_active_proxy(&id)
        .map_err(|e| map_store_err(e, &ctx))?;
    ctx.sync_background_forwarder().await;
    ctx.logger
        .info(LogKind::App, format!("已切换当前激活代理为: {}", view.name));
    Ok(view)
}

#[tauri::command]
pub fn parse_proxy_text(
    raw: String,
    ctx: State<'_, AppContext>,
) -> Result<ParsedProxyDraft, HumanizedError> {
    crate::proxy_store::parse_proxy_text(&raw).map_err(|e| map_store_err(e, &ctx))
}

#[tauri::command]
pub async fn test_proxy_connection(
    input: SaveProxyInput,
    ctx: State<'_, AppContext>,
) -> Result<CheckItemResult, HumanizedError> {
    let upstream = ctx
        .proxy_store
        .resolve_transient_upstream(&input)
        .map_err(|e| map_store_err(e, &ctx))?;
    ctx.checker.test_single_connection(upstream).await
}

#[tauri::command]
pub async fn run_checks(
    app: AppHandle,
    ctx: State<'_, AppContext>,
) -> Result<CheckReport, HumanizedError> {
    let _op_guard = acquire_op_guard(&ctx, "五项安全检测")?;
    ctx.proxy_store
        .ensure_authorized()
        .map_err(|e| map_store_err(e, &ctx))?;

    let upstream = ctx
        .proxy_store
        .resolve_active_upstream()
        .map_err(|e| map_store_err(e, &ctx))?
        .ok_or_else(|| {
            HumanizedError::new(
                "NO_ACTIVE_PROXY",
                "请先添加并保存真实代理配置",
                "activeProxyId is None",
                Some(&ctx.logger),
            )
        })?;

    let app_for_emit = app.clone();
    let report = match ctx
        .checker
        .run_all_checks(upstream, move |progress| {
            let _ = app_for_emit.emit(EVENT_CHECK_PROGRESS, progress);
        })
        .await
    {
        Ok(rep) => rep,
        Err(err) => {
            ctx.record_error_code(&err.code);
            return Err(err);
        }
    };

    if let Some(bad_item) = report
        .items
        .iter()
        .find(|i| i.status == crate::checker::LightStatus::Red)
        .and_then(|i| i.error.as_ref())
    {
        ctx.record_error_code(&bad_item.code);
    } else if report.critical_all_green() {
        ctx.clear_error_code();
    }

    // 熔断态下：若关键项（01、02、04）全绿且无明确泄露，自动解除熔断锁定！
    if ctx.watchdog.try_unlock_after_recheck(&report) {
        ctx.refresh_tray_visual(&app);
    }

    ctx.sync_background_forwarder().await;

    // 检测关键项全绿且开启安全模式时，自动挂载后台定期安全巡检（即使隐藏到系统托盘未开内置浏览器也能实时告警）
    let settings = ctx.proxy_store.get_settings();
    if settings.safe_mode_enabled && !ctx.watchdog.is_locked() && report.critical_all_green() {
        if let ForwarderStateSnapshot::Running { port, .. } = ctx.forwarder_mgr.snapshot() {
            if let Some(ref ip) = report.exit_ip {
                ctx.watchdog.start_monitoring(
                    port,
                    ip.clone(),
                    report.country_code.clone(),
                    Duration::from_secs(settings.watchdog_interval_sec),
                );
            }
        }
    }

    Ok(report)
}

#[tauri::command]
pub fn cancel_checks(ctx: State<'_, AppContext>) {
    ctx.checker.cancel_current();
}

async fn launch_browser_core(
    force: bool,
    allow_warnings: Option<bool>,
    allow_country_switch: Option<bool>,
    allow_auto_focus_existing: bool,
    app: &AppHandle,
    ctx: &AppContext,
) -> Result<LaunchBrowserResponse, HumanizedError> {
    ctx.proxy_store
        .ensure_authorized()
        .map_err(|e| map_store_err(e, ctx))?;

    // 0. 首次强制净化门禁（新装空白用户必须先完成一次净化，老用户已自动无感置为 true）
    if !ctx.proxy_store.has_initial_purified() {
        let err = HumanizedError::new(
            "INITIAL_PURIFY_REQUIRED",
            "新装客户端首次启动前请先点击「第一步：一键净化环境（首次必做）」以清理残余痕迹并写入隐私防泄露配置",
            "has_initial_purified == false",
            Some(&ctx.logger),
        );
        ctx.record_error_code(&err.code);
        return Ok(LaunchBrowserResponse::Blocked {
            reason: err,
            report: None,
        });
    }

    // 1. 熔断锁定态硬性拦截（严禁通过 force 强制启动绕过！需求 4.4 & 5.1）
    if ctx.watchdog.is_locked() {
        ctx.record_error_code("LOCKED_BY_CIRCUIT_BREAKER");
        return Err(HumanizedError::new(
            "LOCKED_BY_CIRCUIT_BREAKER",
            "安全熔断已触发，请先点击【重新检测】通过后再启动",
            "Circuit breaker is in Tripped/Locked state; force bypass is strictly forbidden",
            Some(&ctx.logger),
        ));
    }

    let settings = ctx.proxy_store.get_settings();

    // 2. Brave 浏览器前置静默探测（缺失时直接弹出引导框，已安装则零打扰丝滑继续）
    if let Err(browser_err) = detect_browser(settings.custom_browser_path.as_deref(), None) {
        ctx.record_error_code(&browser_err.code);
        if browser_err.code == "BRAVE_NOT_FOUND" {
            return Ok(LaunchBrowserResponse::BraveMissing {
                download_info: resolve_brave_download_info(),
            });
        }
        return Ok(LaunchBrowserResponse::Blocked {
            reason: browser_err,
            report: None,
        });
    }

    let upstream = ctx
        .proxy_store
        .resolve_active_upstream()
        .map_err(|e| map_store_err(e, ctx))?
        .ok_or_else(|| {
            ctx.record_error_code("NO_ACTIVE_PROXY");
            HumanizedError::new(
                "NO_ACTIVE_PROXY",
                "请先添加并保存真实代理配置",
                "No active proxy configured",
                Some(&ctx.logger),
            )
        })?;
    let mut baseline_ip: Option<String> = None;
    let mut baseline_country: Option<String> = None;
    let mut baseline_country_display: Option<String> = None;
    let mut preflight_report_opt: Option<CheckReport> = None;

    if !force {
        // 检查是否刚刚通过了预检且用户点击了黄灯风险确认弹窗或防串号跨地区确认弹窗
        let reusable_report = if allow_warnings == Some(true) || allow_country_switch == Some(true)
        {
            ctx.checker
                .latest_report()
                .filter(|r| r.proxy_id == upstream.id && r.critical_all_green())
        } else {
            None
        };

        let report = if let Some(existing_rep) = reusable_report {
            existing_rep
        } else {
            // 执行启动前预检（总超时上限 15 秒，需求 4.4）
            let app_emit = app.clone();
            let check_fut = ctx.checker.run_all_checks(upstream.clone(), move |p| {
                let _ = app_emit.emit(EVENT_CHECK_PROGRESS, p);
            });

            match tokio::time::timeout(
                Duration::from_secs(PREFLIGHT_CHECK_TIMEOUT_SECS),
                check_fut,
            )
            .await
            {
                Ok(Ok(rep)) => rep,
                Ok(Err(err)) => return Err(err),
                Err(_) => {
                    ctx.checker.cancel_current();
                    return Err(HumanizedError::new(
                        "PREFLIGHT_TIMEOUT",
                        "启动前安全预检超过 15 秒超时 → 网络或代理节点过于缓慢，请稍后重试或更换节点",
                        "Preflight 5-step check exceeded 15s cap",
                        Some(&ctx.logger),
                    ));
                }
            }
        };

        // 关键项（01、02、04）存在红灯/未通过 → 阻止启动
        if !report.critical_all_green() {
            let first_bad = report
                .items
                .iter()
                .find(|i| i.critical && i.status != crate::checker::LightStatus::Green);
            let reason = first_bad
                .and_then(|i| i.error.clone())
                .unwrap_or_else(|| {
                    HumanizedError::new(
                        "CRITICAL_CHECK_FAILED",
                        "关键安全检测项未通过，已阻止启动安全浏览器 → 请根据红灯提示修复代理或更换节点",
                        "One or more critical checks (01/02/04) failed",
                        Some(&ctx.logger),
                    )
                });
            return Ok(LaunchBrowserResponse::Blocked {
                reason,
                report: Some(report),
            });
        }

        // 关键项全绿，但非关键项（03、05）有黄灯或红灯且尚未经用户确认 → 弹出风险确认框
        let warnings: Vec<CheckItemResult> = report
            .non_critical_warnings()
            .into_iter()
            .cloned()
            .collect();
        if !warnings.is_empty() && allow_warnings != Some(true) {
            return Ok(LaunchBrowserResponse::NeedsWarningConfirm { warnings, report });
        }

        baseline_ip = report.exit_ip.clone();
        baseline_country = report.country_code.clone();
        baseline_country_display = report.country_display.clone();
        preflight_report_opt = Some(report);
    } else {
        // 强制启动记录写入 launch.log（需求 4.4 第 174 行）
        ctx.logger.log(
            LogKind::Launch,
            LogLevel::Warn,
            &format!(
                "【用户选择忽略检测，强制启动安全浏览器】代理配置: {}",
                upstream.name
            ),
        );
        if let Some(prev) = ctx.checker.latest_report() {
            if prev.proxy_id == upstream.id {
                baseline_ip = prev.exit_ip;
                baseline_country = prev.country_code;
                baseline_country_display = prev.country_display;
            }
        }
    }

    // 申请共享 Forwarder 租约前，先执行「隔离环境 × 出口国家」防串号拦截比对
    let (envs, active_env_id) = ctx.proxy_store.list_browser_envs();
    let active_env_name = envs
        .iter()
        .find(|e| e.id == active_env_id)
        .map(|e| e.name.clone())
        .unwrap_or_else(|| "默认环境".to_string());
    let profile_dir = ctx
        .proxy_store
        .profile_dir_for_env(&upstream.id, &active_env_id);

    if allow_country_switch != Some(true) {
        let target_tz = map_country_to_iana_timezone(baseline_country.as_deref());
        if let CountrySwitchDecision::RequireConfirm(prompt) =
            ProcessLockManager::evaluate_country_switch(
                &profile_dir,
                &active_env_name,
                baseline_country.as_deref(),
                baseline_country_display.as_deref(),
                target_tz,
                "en-US",
            )
        {
            ctx.logger.warn(
                LogKind::Launch,
                format!(
                    "[COUNTRY_SWITCH_GUARD] 检测到隔离环境「{}」出口国家变更 ({} -> {})，已拦截等待用户防串号确认",
                    prompt.env_name, prompt.previous_country_code, prompt.current_country_code
                ),
            );
            return Ok(LaunchBrowserResponse::NeedsCountrySwitchConfirm {
                prompt,
                report: preflight_report_opt,
            });
        }
    }

    let lease = ctx
        .forwarder_mgr
        .acquire_lease(upstream.clone(), LeaseOwner::SafeBrowser)
        .await?;
    let forwarder_port = lease.port();
    let proxy_key = format!("{}@{}:{}", upstream.id, upstream.host, upstream.port);

    let launch_res = ctx.browser_launcher.launch_isolated_detailed(
        upstream.id.clone(),
        proxy_key,
        upstream.name.clone(),
        active_env_id,
        active_env_name,
        profile_dir,
        settings.custom_browser_path.as_deref(),
        baseline_country.as_deref(),
        lease,
        allow_auto_focus_existing,
    )?;

    // 若开启安全模式则启动 Watchdog 后台双引擎巡检
    if settings.safe_mode_enabled {
        let interval = Duration::from_secs(settings.watchdog_interval_sec);
        if let Some(ip) = baseline_ip {
            ctx.watchdog
                .start_monitoring(forwarder_port, ip, baseline_country, interval);
        } else {
            // 强制启动且尚无缓存基线 IP 时：立即后台通过转发器采样基线并开启守护（若连不上同样按防泄露规则熔断！）
            let wd = ctx.watchdog.clone();
            let checker = ctx.checker.clone();
            let up_clone = upstream.clone();
            let app_bg = app.clone();
            tokio::spawn(async move {
                if let Ok(rep) = checker.run_all_checks(up_clone, move |p| {
                    let _ = app_bg.emit(EVENT_CHECK_PROGRESS, p);
                }).await {
                    if let Some(ip) = rep.exit_ip {
                        wd.start_monitoring(forwarder_port, ip, rep.country_code, interval);
                    } else {
                        wd.execute_atomic_trip(
                            crate::watchdog::TripKind::ProxyDisconnected,
                            "强制启动后无法通过代理建立有效安全基线，已触发防直连保护",
                        );
                    }
                }
            });
        }
    }

    ctx.refresh_tray_visual(app);

    Ok(LaunchBrowserResponse::Launched {
        browser: launch_res.browser,
        forwarder_port,
        recovered_existing: launch_res.recovered_existing,
        env_notice: launch_res.env_notice,
    })
}

#[tauri::command]
pub async fn launch_browser(
    force: bool,
    allow_warnings: Option<bool>,
    allow_country_switch: Option<bool>,
    app: AppHandle,
    ctx: State<'_, AppContext>,
) -> Result<LaunchBrowserResponse, HumanizedError> {
    let _op_guard = acquire_op_guard(&ctx, "启动安全浏览器")?;
    launch_browser_core(
        force,
        allow_warnings,
        allow_country_switch,
        true,
        &app,
        &ctx,
    )
    .await
}

#[tauri::command]
pub async fn focus_isolated_browser(
    ctx: State<'_, AppContext>,
) -> Result<String, HumanizedError> {
    let _op_guard = acquire_op_guard(&ctx, "唤起已有安全浏览器窗口")?;
    ctx.proxy_store
        .ensure_authorized()
        .map_err(|e| map_store_err(e, &ctx))?;

    let active_proxy_id = ctx.proxy_store.active_proxy_id().ok_or_else(|| {
        HumanizedError::new(
            "NO_ACTIVE_PROXY",
            "请先添加并保存真实代理配置",
            "No active proxy configured",
            Some(&ctx.logger),
        )
    })?;
    let active_env_id = ctx.proxy_store.active_browser_env_id();
    let profile_dir = ctx
        .proxy_store
        .profile_dir_for_env(&active_proxy_id, &active_env_id);
    let custom_path = ctx.proxy_store.get_settings().custom_browser_path;
    let launcher = ctx.browser_launcher.clone();

    tokio::task::spawn_blocking(move || {
        launcher.focus_isolated_profile(&profile_dir, custom_path.as_deref())
    })
    .await
    .map_err(|e| {
        HumanizedError::new(
            "FOCUS_TASK_PANIC",
            "唤起已有安全浏览器窗口异常中断",
            e.to_string(),
            Some(&ctx.logger),
        )
    })?
}

#[tauri::command]
pub async fn restart_isolated_browser(
    force: Option<bool>,
    allow_warnings: Option<bool>,
    allow_country_switch: Option<bool>,
    app: AppHandle,
    ctx: State<'_, AppContext>,
) -> Result<LaunchBrowserResponse, HumanizedError> {
    let _op_guard = acquire_op_guard(&ctx, "关闭此隔离实例并重启")?;
    ctx.proxy_store
        .ensure_authorized()
        .map_err(|e| map_store_err(e, &ctx))?;

    let active_proxy_id = ctx.proxy_store.active_proxy_id().ok_or_else(|| {
        HumanizedError::new(
            "NO_ACTIVE_PROXY",
            "请先添加并保存真实代理配置",
            "No active proxy configured",
            Some(&ctx.logger),
        )
    })?;
    let active_env_id = ctx.proxy_store.active_browser_env_id();
    let profile_dir = ctx
        .proxy_store
        .profile_dir_for_env(&active_proxy_id, &active_env_id);
    let custom_path = ctx.proxy_store.get_settings().custom_browser_path;
    let launcher = ctx.browser_launcher.clone();

    tokio::task::spawn_blocking(move || {
        launcher.terminate_isolated_profile(
            &profile_dir,
            custom_path.as_deref(),
            "用户点击「关闭此隔离实例并重启」",
        )
    })
    .await
    .map_err(|e| {
        HumanizedError::new(
            "RESTART_TASK_PANIC",
            "关闭当前隔离实例并重启异常中断",
            e.to_string(),
            Some(&ctx.logger),
        )
    })??;

    // 确认隔离进程彻底退出并清锁后，直接重新拉起安全浏览器
    launch_browser_core(
        force.unwrap_or(false),
        allow_warnings,
        allow_country_switch,
        false,
        &app,
        &ctx,
    )
    .await
}

#[tauri::command]
pub fn close_browser(app: AppHandle, ctx: State<'_, AppContext>) -> bool {
    let killed = ctx
        .browser_launcher
        .force_kill("用户手动点击关闭安全浏览器");
    if !ctx.proxy_store.get_settings().safe_mode_enabled
        || !matches!(
            ctx.forwarder_mgr.snapshot(),
            ForwarderStateSnapshot::Running { .. }
        )
    {
        ctx.watchdog.stop_monitoring();
    }
    ctx.refresh_tray_visual(&app);
    killed
}

#[tauri::command]
pub fn create_browser_env(
    name: String,
    ctx: State<'_, AppContext>,
) -> Result<BrowserEnvStateResponse, HumanizedError> {
    let _op_guard = acquire_op_guard(&ctx, "新建独立浏览器环境")?;
    if ctx.browser_launcher.is_running() {
        return Err(HumanizedError::new(
            "BROWSER_RUNNING_ENV_BLOCKED",
            "安全浏览器正在运行中 → 请先关闭当前安全浏览器后再新建并切换独立环境",
            "Cannot switch browser profile env while active session is running",
            Some(&ctx.logger),
        ));
    }

    let (browser_envs, active_browser_env_id) = ctx
        .proxy_store
        .create_browser_env(&name)
        .map_err(|e| map_store_err(e, &ctx))?;
    ctx.logger.info(
        LogKind::App,
        format!("已新建并切换至独立浏览器环境: {}", name.trim()),
    );
    Ok(BrowserEnvStateResponse {
        browser_envs,
        active_browser_env_id,
    })
}

#[tauri::command]
pub fn set_active_browser_env(
    env_id: String,
    ctx: State<'_, AppContext>,
) -> Result<BrowserEnvStateResponse, HumanizedError> {
    let _op_guard = acquire_op_guard(&ctx, "切换独立浏览器环境")?;
    if let Some(running_env) = ctx.browser_launcher.running_env_id() {
        if running_env != env_id {
            return Err(HumanizedError::new(
                "BROWSER_RUNNING_ENV_BLOCKED",
                "安全浏览器正在运行中 → 请先关闭当前安全浏览器后再切换其他独立账号环境",
                format!("Running env={} cannot switch to {}", running_env, env_id),
                Some(&ctx.logger),
            ));
        }
    }

    let (browser_envs, active_browser_env_id) = ctx
        .proxy_store
        .set_active_browser_env(&env_id)
        .map_err(|e| map_store_err(e, &ctx))?;
    Ok(BrowserEnvStateResponse {
        browser_envs,
        active_browser_env_id,
    })
}

#[tauri::command]
pub fn get_diagnostic_report(ctx: State<'_, AppContext>) -> String {
    crate::diagnostics::build_sanitized_diagnostic_report(&ctx)
}

#[tauri::command]
pub async fn launch_claude_code(
    workdir: Option<String>,
    ctx: State<'_, AppContext>,
) -> Result<String, HumanizedError> {
    ctx.proxy_store
        .ensure_authorized()
        .map_err(|e| map_store_err(e, &ctx))?;

    if ctx.watchdog.is_locked() {
        return Err(HumanizedError::new(
            "LOCKED_BY_CIRCUIT_BREAKER",
            "安全熔断已触发，请先点击【重新检测】通过解锁后再启动 Claude Code",
            "Circuit breaker locked",
            Some(&ctx.logger),
        ));
    }

    let upstream = ctx
        .proxy_store
        .resolve_active_upstream()
        .map_err(|e| map_store_err(e, &ctx))?
        .ok_or_else(|| {
            HumanizedError::new(
                "NO_ACTIVE_PROXY",
                "请先添加并保存真实代理配置",
                "No active proxy configured",
                Some(&ctx.logger),
            )
        })?;

    let normalized_workdir = workdir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());

    let msg = launch_claude_code_cli(
        normalized_workdir.clone(),
        upstream,
        &ctx.forwarder_mgr,
        &ctx.logger,
    )
    .await?;

    // 启动成功后持久化最近使用的工作目录（自动去重、置顶并限制上限 5 条）
    if let Some(ref dir) = normalized_workdir {
        let _ = ctx.proxy_store.record_recent_cli_workdir(dir);
    }

    Ok(msg)
}

#[tauri::command]
pub fn list_recent_cli_workdirs(ctx: State<'_, AppContext>) -> Vec<RecentWorkdirItem> {
    ctx.proxy_store.list_recent_cli_workdirs()
}

#[tauri::command]
pub fn remove_recent_cli_workdir(
    path: String,
    ctx: State<'_, AppContext>,
) -> Result<Vec<RecentWorkdirItem>, HumanizedError> {
    ctx.proxy_store
        .remove_recent_cli_workdir(&path)
        .map_err(|e| map_store_err(e, &ctx))
}

#[tauri::command]
pub fn prune_missing_cli_workdirs(
    ctx: State<'_, AppContext>,
) -> Result<Vec<RecentWorkdirItem>, HumanizedError> {
    ctx.proxy_store
        .prune_missing_cli_workdirs()
        .map_err(|e| map_store_err(e, &ctx))
}

#[tauri::command]
pub async fn check_app_update(
    app: AppHandle,
    ctx: State<'_, AppContext>,
) -> Result<UpdateCheckOutcome, HumanizedError> {
    let port = ctx.forwarder_mgr.active_port();
    let outcome = check_latest_release(port).await;
    ctx.set_latest_update(outcome.clone());
    if matches!(outcome, UpdateCheckOutcome::UpdateAvailable { .. }) {
        let _ = app.emit(EVENT_UPDATE_AVAILABLE, &outcome);
    }
    Ok(outcome)
}

#[tauri::command]
pub async fn launch_claude_desktop(ctx: State<'_, AppContext>) -> Result<String, HumanizedError> {
    ctx.proxy_store
        .ensure_authorized()
        .map_err(|e| map_store_err(e, &ctx))?;

    if ctx.watchdog.is_locked() {
        return Err(HumanizedError::new(
            "LOCKED_BY_CIRCUIT_BREAKER",
            "安全熔断已触发，请先点击【重新检测】通过解锁后再启动 Claude 桌面端",
            "Circuit breaker locked",
            Some(&ctx.logger),
        ));
    }

    let upstream = ctx
        .proxy_store
        .resolve_active_upstream()
        .map_err(|e| map_store_err(e, &ctx))?
        .ok_or_else(|| {
            HumanizedError::new(
                "NO_ACTIVE_PROXY",
                "请先添加并保存真实代理配置",
                "No active proxy configured",
                Some(&ctx.logger),
            )
        })?;

    launch_claude_desktop_app(upstream, &ctx.forwarder_mgr, &ctx.logger).await
}

#[tauri::command]
pub fn read_log(
    kind: LogKind,
    tail: Option<usize>,
    ctx: State<'_, AppContext>,
) -> Result<Vec<String>, HumanizedError> {
    ctx.logger.read_tail(kind, tail).map_err(|e| {
        HumanizedError::new(
            "READ_LOG_FAILED",
            "读取日志文件失败",
            e.to_string(),
            Some(&ctx.logger),
        )
    })
}

#[tauri::command]
pub async fn export_log(
    kind: LogKind,
    ctx: State<'_, AppContext>,
) -> Result<Option<String>, HumanizedError> {
    let default_name = format!(
        "claude-safe-lite-{}-{}",
        chrono::Local::now().format("%Y%m%d-%H%M%S"),
        kind.file_name()
    );
    let picked = tokio::task::spawn_blocking(move || show_save_log_dialog(&default_name))
        .await
        .ok()
        .flatten();

    let Some(dest_path) = picked else {
        return Ok(None);
    };

    ctx.logger.export_to(kind, &dest_path).map_err(|e| {
        HumanizedError::new(
            "EXPORT_LOG_FAILED",
            "导出日志文件失败 → 请检查保存路径是否有写入权限",
            e.to_string(),
            Some(&ctx.logger),
        )
    })?;

    Ok(Some(dest_path.to_string_lossy().to_string()))
}

#[tauri::command]
pub fn clear_log(kind: LogKind, ctx: State<'_, AppContext>) -> Result<(), HumanizedError> {
    ctx.logger.clear(kind).map_err(|e| {
        HumanizedError::new(
            "CLEAR_LOG_FAILED",
            "清空日志文件失败",
            e.to_string(),
            Some(&ctx.logger),
        )
    })
}

#[tauri::command]
pub fn reset_env(
    options: ResetEnvOptions,
    ctx: State<'_, AppContext>,
) -> Result<ResetSummary, HumanizedError> {
    if options.clear_proxies {
        ctx.watchdog.stop_monitoring();
        ctx.drop_background_forwarder();
    }
    execute_reset_environment(&options, &ctx.browser_launcher, &ctx.proxy_store, &ctx.logger)
}

#[tauri::command]
pub async fn purify_environment(
    options: PurifyEnvOptions,
    app: AppHandle,
    ctx: State<'_, AppContext>,
) -> Result<PurifySummary, HumanizedError> {
    let _op_guard = acquire_op_guard(&ctx, "一键净化环境")?;
    let browser_launcher = ctx.browser_launcher.clone();
    let proxy_store = ctx.proxy_store.clone();
    let logger = ctx.logger.clone();

    let res = tokio::task::spawn_blocking(move || {
        execute_purify_environment(&options, &browser_launcher, &proxy_store, &logger)
    })
    .await
    .map_err(|e| {
        HumanizedError::new(
            "PURIFY_TASK_PANIC",
            "一键净化执行异常中断",
            e.to_string(),
            Some(&ctx.logger),
        )
    })?;

    match res {
        Ok(summary) => {
            ctx.refresh_tray_visual(&app);
            Ok(summary)
        }
        Err(err) => {
            ctx.record_error_code(&err.code);
            Err(err)
        }
    }
}

#[tauri::command]
pub async fn repair_network(
    app: AppHandle,
    ctx: State<'_, AppContext>,
) -> Result<NetworkRepairResult, HumanizedError> {
    let _op_guard = acquire_op_guard(&ctx, "一键修复断网")?;
    // 1. 防止与安全模式 45 秒巡检打架：先暂停后台巡检与进行中的检测，但不破坏本地转发器服务
    let before_port = ctx.forwarder_mgr.active_port();
    let browser_was_running = ctx.browser_launcher.is_running();
    let watchdog_was_active = ctx.watchdog.snapshot().monitoring_active;
    ctx.checker.cancel_current();
    ctx.watchdog.stop_monitoring();

    let mut result = execute_network_repair(watchdog_was_active, &ctx.logger).await;

    // 2. 校验并维持本地转发器端口一致性（优先复用原端口，若端口变更则明确提示而非静默断联）
    ctx.sync_background_forwarder().await;
    let after_port = ctx.forwarder_mgr.active_port();
    result.forwarder_port = after_port;
    if let (Some(old_p), Some(new_p)) = (before_port, after_port) {
        if old_p != new_p {
            let warn = format!(
                "本地转发端口已从 127.0.0.1:{} 变更为 127.0.0.1:{}；为防止隔离浏览器/CLI/桌面端断联，请重启已打开的安全浏览器或终端。",
                old_p, new_p
            );
            ctx.logger.warn(LogKind::App, &warn);
            result.port_changed_warning = Some(warn);
        }
    } else if browser_was_running && after_port.is_none() {
        let warn = "检测到本地转发器当前处于停止状态；为保证 Fail-Closed 防直连安全，请重新检测后再重启安全浏览器。".to_string();
        ctx.logger.warn(LogKind::App, &warn);
        result.port_changed_warning = Some(warn);
    }

    result.technical_detail =
        crate::diagnostics::sanitize_diagnostic_for_banner(&result.technical_detail);

    if result.connectivity_ok {
        ctx.clear_error_code();
    } else {
        ctx.record_error_code("NETWORK_REPAIR_STILL_OFFLINE");
    }
    ctx.refresh_tray_visual(&app);
    Ok(result)
}

#[tauri::command]
pub fn check_brave_status(ctx: State<'_, AppContext>) -> BraveDetectionStatus {
    let settings = ctx.proxy_store.get_settings();
    detect_brave_status(settings.custom_browser_path.as_deref())
}

#[tauri::command]
pub fn get_brave_download_info() -> BraveDownloadInfo {
    resolve_brave_download_info()
}

#[tauri::command]
pub async fn pick_brave_path(
    app: AppHandle,
    ctx: State<'_, AppContext>,
) -> Result<Option<BraveDetectionStatus>, HumanizedError> {
    let picked = tokio::task::spawn_blocking(show_pick_brave_dialog)
        .await
        .ok()
        .flatten();

    let Some(raw_path) = picked else {
        return Ok(None);
    };

    if resolve_browser_executable_path(&raw_path).is_none() {
        let err = HumanizedError::new(
            "CUSTOM_BROWSER_INVALID",
            "所选文件不是有效的 Brave 浏览器可执行程序或 .app 应用包 → 请重新选择",
            format!("Picked invalid Brave path: {:?}", raw_path),
            Some(&ctx.logger),
        );
        ctx.record_error_code(&err.code);
        return Err(err);
    }

    let mut current = ctx.proxy_store.get_settings();
    current.custom_browser_path = Some(raw_path.to_string_lossy().to_string());
    let saved = ctx
        .proxy_store
        .update_settings(current)
        .map_err(|e| map_store_err(e, &ctx))?;

    ctx.logger.info(
        LogKind::App,
        format!(
            "用户已手动指定 Brave 浏览器路径: {}",
            saved.custom_browser_path.as_deref().unwrap_or("")
        ),
    );
    ctx.refresh_tray_visual(&app);
    Ok(Some(detect_brave_status(saved.custom_browser_path.as_deref())))
}

#[tauri::command]
pub fn open_external(url: String, ctx: State<'_, AppContext>) -> Result<(), HumanizedError> {
    open_external_https_url(&url, &ctx.logger)
}

#[tauri::command]
pub fn hide_to_tray(app: AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.hide();
    }
}

#[tauri::command]
pub fn confirm_exit_app(app: AppHandle, ctx: State<'_, AppContext>) {
    ctx.graceful_shutdown_all();
    app.exit(0);
}
