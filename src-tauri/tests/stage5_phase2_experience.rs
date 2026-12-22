//! 阶段 5 第二波体验与防封能力升级自动化测试套件（6 个核心必过用例）：
//! 用例 1：主题状态机（system / light / dark 切换、持久化读写、旧配置兼容与系统主题回调计算）
//! 用例 2：防串号国家检测（同 userDataDir 首次放行 → 同国放行 → SG->US 拦截 → 确认更新后再次放行）
//! 用例 3：CLI 最近目录管理（新增去重、置顶排序、上限 5 条裁剪、失效路径过滤与移除、文件拖入取父目录）
//! 用例 4：Brave 路径解析（默认探测回退、用户自定义路径优先、缺失结构化状态返回）
//! 用例 5：更新检查容错（Mock 断网 / 超时 / 非法 JSON / 有新版 / 已是最新 5 种场景 + SemVer 比较）
//! 用例 6：静默自启参数解析（--silent / --minimized 解析、双端启动项生成及开发环境防污染保护）

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;

use claude_safe_lite_lib::autostart::{
    build_macos_launch_agent_plist, build_windows_autostart_command, is_dev_executable_path,
    parse_silent_launch_flag, SILENT_LAUNCH_ARG,
};
use claude_safe_lite_lib::browser_launcher::{
    map_country_to_iana_timezone, resolve_brave_from_candidates, BrowserKind, BrowserLauncher,
};
use claude_safe_lite_lib::checker::Checker;
use claude_safe_lite_lib::forwarder::ForwarderManager;
use claude_safe_lite_lib::logger::Logger;
use claude_safe_lite_lib::process_lock::{CountrySwitchDecision, ProcessLockManager};
use claude_safe_lite_lib::proxy_store::{
    merge_recent_workdir_list, resolve_cli_workdir_candidate, AppSettings, ProxyStore,
    ResolvedTheme, ThemeMode,
};
use claude_safe_lite_lib::updater::{
    check_latest_release_from_url, is_newer_version, parse_github_release_response,
    UpdateCheckOutcome,
};
use claude_safe_lite_lib::watchdog::Watchdog;

fn temp_test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("csl_v2_stage5_{}_{}", tag, Uuid::new_v4()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn case1_theme_state_machine_and_persistence() {
    // 1. 验证 system / light / dark 在系统深浅色切换时的实时计算结果
    assert_eq!(ThemeMode::System.resolve_effective(true), ResolvedTheme::Dark);
    assert_eq!(ThemeMode::System.resolve_effective(false), ResolvedTheme::Light);
    assert_eq!(ThemeMode::Light.resolve_effective(true), ResolvedTheme::Light);
    assert_eq!(ThemeMode::Light.resolve_effective(false), ResolvedTheme::Light);
    assert_eq!(ThemeMode::Dark.resolve_effective(true), ResolvedTheme::Dark);
    assert_eq!(ThemeMode::Dark.resolve_effective(false), ResolvedTheme::Dark);

    // 2. 验证持久化读写及跨重启恢复
    let dir = temp_test_dir("case1_theme");
    let logger = Arc::new(Logger::new(&dir).unwrap());
    let store = ProxyStore::load_or_init(dir.clone(), logger.clone()).unwrap();

    // 默认配置应为 跟随系统 + 关闭最小化到托盘开启
    let init_settings = store.get_settings();
    assert_eq!(init_settings.theme_mode, ThemeMode::System);
    assert!(init_settings.close_to_tray);

    // 切换为浅色模式并持久化
    store
        .update_settings(AppSettings {
            theme_mode: ThemeMode::Light,
            close_to_tray: false,
            ..init_settings.clone()
        })
        .unwrap();

    // 模拟重启重新加载 config.json
    let reloaded = ProxyStore::load_or_init(dir.clone(), logger.clone()).unwrap();
    let loaded_settings = reloaded.get_settings();
    assert_eq!(loaded_settings.theme_mode, ThemeMode::Light);
    assert!(!loaded_settings.close_to_tray);

    // 切换为深色并验证
    reloaded
        .update_settings(AppSettings {
            theme_mode: ThemeMode::Dark,
            close_to_tray: true,
            ..loaded_settings
        })
        .unwrap();
    let reloaded2 = ProxyStore::load_or_init(dir.clone(), logger).unwrap();
    assert_eq!(reloaded2.get_settings().theme_mode, ThemeMode::Dark);
    assert!(reloaded2.get_settings().close_to_tray);

    // 3. 验证旧版 config.json（不含 themeMode / closeToTray 字段）反序列化向后兼容
    let legacy_json = r#"{
        "schemaVersion": 2,
        "activeProxyId": null,
        "settings": {
            "customBrowserPath": null,
            "safeModeEnabled": true,
            "watchdogIntervalSec": 45,
            "autoStartEnabled": false
        },
        "proxies": []
    }"#;
    let cfg_path = dir.join("config").join("config.json");
    fs::write(&cfg_path, legacy_json).unwrap();
    let legacy_logger = Arc::new(Logger::new(&dir).unwrap());
    let migrated = ProxyStore::load_or_init(dir.clone(), legacy_logger).unwrap();
    assert_eq!(migrated.get_settings().theme_mode, ThemeMode::System);
    assert!(migrated.get_settings().close_to_tray);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn case2_anti_account_mixup_country_switch_guard() {
    let dir = temp_test_dir("case2_country_guard");
    let logger = Arc::new(Logger::new(&dir).unwrap());
    let profile_dir = dir.join("sandbox").join("proxy_1__env_work");
    fs::create_dir_all(&profile_dir).unwrap();

    // 路径 1：首次启动（无元数据）→ 直接放行
    let d1 = ProcessLockManager::evaluate_country_switch(
        &profile_dir,
        "工作账号",
        Some("SG"),
        Some("新加坡 (SG)"),
        map_country_to_iana_timezone(Some("SG")),
        "en-US",
    );
    assert_eq!(d1, CountrySwitchDecision::Allow, "首次启动必须无感放行");

    // 模拟首次成功启动后写入环境国家绑定元数据
    let notice1 = ProcessLockManager::sync_env_binding_metadata(
        &profile_dir,
        "proxy_sg@1.2.3.4:1080",
        Some("SG"),
        map_country_to_iana_timezone(Some("SG")),
        "en-US",
        Some(&logger),
    );
    assert!(!notice1.changed);

    let saved_meta = ProcessLockManager::read_env_metadata(&profile_dir).expect("应持久化元数据");
    assert_eq!(saved_meta.last_country_code.as_deref(), Some("SG"));
    assert_eq!(saved_meta.last_region_name.as_deref(), Some("新加坡 (SG)"));

    // 路径 2：同国启动（sg 小写也应归一化）→ 直接放行
    let d2 = ProcessLockManager::evaluate_country_switch(
        &profile_dir,
        "工作账号",
        Some("sg"),
        Some("新加坡 (SG)"),
        map_country_to_iana_timezone(Some("SG")),
        "en-US",
    );
    assert_eq!(d2, CountrySwitchDecision::Allow, "同国家启动必须直接放行");

    // 路径 3：跨国切换 SG -> US → 必须触发防串号拦截确认
    let d3 = ProcessLockManager::evaluate_country_switch(
        &profile_dir,
        "工作账号",
        Some("US"),
        Some("美国 (US)"),
        map_country_to_iana_timezone(Some("US")),
        "en-US",
    );
    match d3 {
        CountrySwitchDecision::RequireConfirm(prompt) => {
            assert_eq!(prompt.env_name, "工作账号");
            assert_eq!(prompt.previous_country_code, "SG");
            assert_eq!(prompt.previous_region_name, "新加坡 (SG)");
            assert_eq!(prompt.current_country_code, "US");
            assert_eq!(prompt.current_region_name, "美国 (US)");
            assert_eq!(prompt.target_timezone, "America/New_York");
            assert_eq!(prompt.target_lang, "en-US");
        }
        other => panic!("SG -> US 必须触发 RequireConfirm 拦截，实际: {:?}", other),
    }

    // 路径 4：用户确认切换后重新对齐时区/语言并更新绑定国家 → 再次以 US 启动放行
    let notice2 = ProcessLockManager::sync_env_binding_metadata(
        &profile_dir,
        "proxy_us@5.6.7.8:1080",
        Some("US"),
        map_country_to_iana_timezone(Some("US")),
        "en-US",
        Some(&logger),
    );
    assert!(notice2.changed);

    let d4 = ProcessLockManager::evaluate_country_switch(
        &profile_dir,
        "工作账号",
        Some("US"),
        Some("美国 (US)"),
        map_country_to_iana_timezone(Some("US")),
        "en-US",
    );
    assert_eq!(
        d4,
        CountrySwitchDecision::Allow,
        "确认切换更新绑定国家后，再次同国启动必须放行"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn case3_cli_recent_workdirs_and_file_drop_parent() {
    let dir = temp_test_dir("case3_cli_dirs");
    let logger = Arc::new(Logger::new(&dir).unwrap());
    let store = ProxyStore::load_or_init(dir.clone(), logger).unwrap();

    // 准备 6 个真实目录 + 1 个子文件
    let mut dirs_vec = Vec::new();
    for i in 1..=6 {
        let sub = dir.join(format!("proj_{}", i));
        fs::create_dir_all(&sub).unwrap();
        dirs_vec.push(sub);
    }
    let sample_file = dirs_vec[2].join("README.md");
    fs::write(&sample_file, b"hello").unwrap();

    // 1. 验证拖入文件自动取父目录，拖入目录直接返回目录本身
    let from_file = resolve_cli_workdir_candidate(&sample_file).unwrap();
    assert_eq!(Path::new(&from_file), dirs_vec[2].as_path());
    let from_dir = resolve_cli_workdir_candidate(&dirs_vec[0]).unwrap();
    assert_eq!(Path::new(&from_dir), dirs_vec[0].as_path());

    // 2. 验证纯合并函数：置顶、去重、裁剪上限 5 条
    let mut list: Vec<String> = Vec::new();
    for d in &dirs_vec {
        list = merge_recent_workdir_list(&list, &d.to_string_lossy(), 5);
    }
    assert_eq!(list.len(), 5, "上限必须严格裁剪为 5 条");
    assert_eq!(list[0], dirs_vec[5].to_string_lossy());
    assert!(
        !list.contains(&dirs_vec[0].to_string_lossy().to_string()),
        "最旧的第 1 条目录应被淘汰"
    );

    // 3. 验证持久化写入、去重置顶与跨实例加载
    for d in &dirs_vec {
        store.record_recent_cli_workdir(&d.to_string_lossy()).unwrap();
    }
    // 再次使用 proj_2（原本已在列表中）→ 应置顶且总数仍为 5
    let after_reuse = store
        .record_recent_cli_workdir(&dirs_vec[1].to_string_lossy())
        .unwrap();
    assert_eq!(after_reuse.len(), 5);
    assert_eq!(after_reuse[0].path, dirs_vec[1].to_string_lossy());
    assert!(after_reuse.iter().all(|item| item.exists));

    // 4. 验证失效路径检测与过滤清理
    fs::remove_dir_all(&dirs_vec[4]).unwrap();
    let checked = store.list_recent_cli_workdirs();
    let dead_entry = checked
        .iter()
        .find(|i| i.path == dirs_vec[4].to_string_lossy())
        .expect("失效路径在清理前应仍可见以便标注提示");
    assert!(!dead_entry.exists, "已删除目录必须标注 exists=false");

    let pruned = store.prune_missing_cli_workdirs().unwrap();
    assert_eq!(pruned.len(), 4);
    assert!(pruned.iter().all(|i| i.exists));

    // 5. 验证单条移除
    let removed = store
        .remove_recent_cli_workdir(&dirs_vec[1].to_string_lossy())
        .unwrap();
    assert_eq!(removed.len(), 3);
    assert!(!removed.iter().any(|i| i.path == dirs_vec[1].to_string_lossy()));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn case4_brave_path_resolution_priority_and_fallback() {
    let dir = temp_test_dir("case4_brave_resolve");
    let custom_exe = dir.join("custom_brave_bin");
    let default_exe = dir.join("default_brave_bin");
    fs::write(&custom_exe, b"mock-custom").unwrap();
    fs::write(&default_exe, b"mock-default").unwrap();
    let missing_exe = dir.join("non_existent_brave");

    // 1. 自定义路径与默认路径均存在 → 自定义路径优先级更高
    let st_custom = resolve_brave_from_candidates(
        Some(&custom_exe.to_string_lossy()),
        std::slice::from_ref(&default_exe),
    );
    assert!(st_custom.installed);
    assert_eq!(st_custom.kind, Some(BrowserKind::Custom));
    assert_eq!(st_custom.source, "custom");
    assert_eq!(
        st_custom.path.as_deref(),
        Some(custom_exe.to_string_lossy().as_ref())
    );

    // 2. 自定义路径留空 → 默认候选探测命中
    let st_auto = resolve_brave_from_candidates(None, &[missing_exe.clone(), default_exe.clone()]);
    assert!(st_auto.installed);
    assert_eq!(st_auto.kind, Some(BrowserKind::Brave));
    assert_eq!(st_auto.source, "auto");
    assert_eq!(
        st_auto.path.as_deref(),
        Some(default_exe.to_string_lossy().as_ref())
    );

    // 3. 自定义路径失效但默认路径存在 → 自动回退至默认候选并带说明
    let st_fallback = resolve_brave_from_candidates(
        Some(&missing_exe.to_string_lossy()),
        std::slice::from_ref(&default_exe),
    );
    assert!(st_fallback.installed);
    assert_eq!(st_fallback.source, "auto");
    assert!(st_fallback.detail.is_some());

    // 4. 全部缺失 → 返回结构化缺失状态与官方下载直链信息
    let st_missing = resolve_brave_from_candidates(
        Some(&missing_exe.to_string_lossy()),
        std::slice::from_ref(&missing_exe),
    );
    assert!(!st_missing.installed);
    assert_eq!(st_missing.kind, None);
    assert_eq!(st_missing.source, "missing");
    assert!(st_missing.path.is_none());
    assert!(st_missing.detail.is_some());
    assert!(st_missing.download_info.download_url.starts_with("https://"));

    let _ = fs::remove_dir_all(&dir);
}

async fn spawn_mock_http_server(
    status_line: &'static str,
    body: String,
    delay: Duration,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            let resp = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status_line,
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    format!("http://{}/releases/latest", addr)
}

#[tokio::test]
async fn case5_update_checker_fault_tolerance_and_semver() {
    // 0. 校验 SemVer 语义化比较精度
    assert!(is_newer_version("2.1.0", "2.2.0"));
    assert!(is_newer_version("2.1.0", "v2.1.1"));
    assert!(is_newer_version("2.1.9", "2.1.10"));
    assert!(is_newer_version("2.1.0-beta.1", "2.1.0"));
    assert!(!is_newer_version("2.1.0", "2.1.0"));
    assert!(!is_newer_version("2.1.0", "2.0.9"));
    assert!(!is_newer_version("2.1.0", "2.1.0-rc.1"));

    // 场景 1：断网 / 不可达端口 → 100% 静默返回 Unavailable，不抛错
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = dead_listener.local_addr().unwrap().port();
    drop(dead_listener);
    let r_offline = check_latest_release_from_url(
        &format!("http://127.0.0.1:{}/releases/latest", closed_port),
        "2.1.0",
        None,
        Duration::from_millis(600),
    )
    .await;
    assert!(
        matches!(r_offline, UpdateCheckOutcome::Unavailable { .. }),
        "断网必须静默降级为 Unavailable，实际: {:?}",
        r_offline
    );

    // 场景 2：超时 → 100% 静默返回 Unavailable
    let slow_url = spawn_mock_http_server(
        "200 OK",
        r#"{"tag_name":"v2.5.0"}"#.to_string(),
        Duration::from_millis(700),
    )
    .await;
    let r_timeout = check_latest_release_from_url(
        &slow_url,
        "2.1.0",
        None,
        Duration::from_millis(180),
    )
    .await;
    assert!(
        matches!(r_timeout, UpdateCheckOutcome::Unavailable { .. }),
        "超时必须静默降级为 Unavailable，实际: {:?}",
        r_timeout
    );

    // 场景 3：非法 JSON → 100% 静默返回 Unavailable
    let bad_json_url =
        spawn_mock_http_server("200 OK", "<<<not-valid-json".to_string(), Duration::ZERO).await;
    let r_bad_json = check_latest_release_from_url(
        &bad_json_url,
        "2.1.0",
        None,
        Duration::from_secs(2),
    )
    .await;
    assert!(
        matches!(r_bad_json, UpdateCheckOutcome::Unavailable { .. }),
        "非法 JSON 必须静默返回 Unavailable，实际: {:?}",
        r_bad_json
    );
    assert!(matches!(
        parse_github_release_response("2.1.0", "{}"),
        UpdateCheckOutcome::Unavailable { .. }
    ));

    // 场景 4：有新版 → 正确解析语义版本与下载页
    let newer_url = spawn_mock_http_server(
        "200 OK",
        r#"{"tag_name":"v2.2.0","html_url":"https://github.com/jack13925019992-png/claude-safe-lite/releases/tag/v2.2.0","body":"第二阶段体验升级"}"#
            .to_string(),
        Duration::ZERO,
    )
    .await;
    let r_newer = check_latest_release_from_url(
        &newer_url,
        "2.1.0",
        None,
        Duration::from_secs(2),
    )
    .await;
    match r_newer {
        UpdateCheckOutcome::UpdateAvailable {
            current_version,
            latest_version,
            release_url,
            ..
        } => {
            assert_eq!(current_version, "2.1.0");
            assert_eq!(latest_version, "2.2.0");
            assert!(release_url.contains("/releases/tag/v2.2.0"));
        }
        other => panic!("有新版场景必须返回 UpdateAvailable，实际: {:?}", other),
    }

    // 场景 5：已是最新 → 返回 UpToDate
    let same_url = spawn_mock_http_server(
        "200 OK",
        r#"{"tag_name":"v2.1.0","html_url":"https://github.com/jack13925019992-png/claude-safe-lite/releases/tag/v2.1.0"}"#
            .to_string(),
        Duration::ZERO,
    )
    .await;
    let r_same = check_latest_release_from_url(
        &same_url,
        "2.1.0",
        None,
        Duration::from_secs(2),
    )
    .await;
    assert_eq!(
        r_same,
        UpdateCheckOutcome::UpToDate {
            current_version: "2.1.0".to_string(),
            latest_version: "2.1.0".to_string(),
        }
    );
}

#[test]
fn case6_silent_autostart_args_and_dev_guard() {
    // 1. 静默启动参数解析（支持 --silent / --minimized，不区分大小写）
    assert!(!parse_silent_launch_flag(&["claude-safe-lite"]));
    assert!(parse_silent_launch_flag(&[
        "claude-safe-lite",
        SILENT_LAUNCH_ARG
    ]));
    assert!(parse_silent_launch_flag(&[
        "claude-safe-lite",
        "--minimized"
    ]));
    assert!(parse_silent_launch_flag(&["app", "--SILENT"]));
    assert!(!parse_silent_launch_flag(&["app", "--other-flag"]));

    // 2. 双端开机自启命令均携带 `--silent` 且兼容空格路径
    let win_cmd =
        build_windows_autostart_command(Path::new(r"C:\Program Files\Claude Safe Lite\app.exe"));
    assert_eq!(
        win_cmd,
        r#""C:\Program Files\Claude Safe Lite\app.exe" --silent"#
    );

    let mac_plist = build_macos_launch_agent_plist(
        "com.claudesafelite.app",
        Path::new("/Applications/Claude Safe Lite.app/Contents/MacOS/claude-safe-lite"),
    );
    assert!(mac_plist.contains("<string>--silent</string>"));
    assert!(mac_plist.contains("/Applications/Claude Safe Lite.app/Contents/MacOS/claude-safe-lite"));

    // 3. 开发环境路径识别保护（拦截 target/debug，放行正式安装路径）
    assert!(is_dev_executable_path(Path::new(
        "/Users/jack/AI_Projects/claude-safe-lite/src-tauri/target/debug/claude-safe-lite"
    )));
    assert!(is_dev_executable_path(Path::new(
        r"D:\AI_Projects\claude-safe-lite\src-tauri\target\debug\claude-safe-lite.exe"
    )));
    assert!(!is_dev_executable_path(Path::new(
        "/Applications/Claude Safe Lite.app/Contents/MacOS/claude-safe-lite"
    )));
    assert!(!is_dev_executable_path(Path::new(
        r"C:\Program Files\Claude Safe Lite\claude-safe-lite.exe"
    )));
}

#[test]
fn case7_watchdog_start_monitoring_from_non_tokio_main_thread_never_panics() {
    // 复现并回归验证：在非 Tokio 运行时线程（如 Tauri 同步主线程命令 `update_settings`）中调用
    // `watchdog.start_monitoring(...)` 绝不能因 `no reactor running` 触发 panic / SIGABRT 闪退！
    assert!(
        tokio::runtime::Handle::try_current().is_err(),
        "本用例必须在裸非 Tokio 线程中执行以精准复现主线程调用现场"
    );

    let dir = temp_test_dir("case7_non_tokio_watchdog");
    let logger = Arc::new(Logger::new(&dir).unwrap());
    let forwarder_mgr = ForwarderManager::new(logger.clone());
    let checker = Checker::new(forwarder_mgr.clone(), logger.clone());
    let browser_launcher = BrowserLauncher::new(logger.clone());
    let watchdog = Watchdog::new(forwarder_mgr, browser_launcher, checker, logger);

    watchdog.start_monitoring(
        12223,
        "203.0.113.10".to_string(),
        Some("SG".to_string()),
        Duration::from_secs(45),
    );
    assert!(watchdog.snapshot().monitoring_active);

    watchdog.stop_monitoring();
    assert!(!watchdog.snapshot().monitoring_active);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn case8_window_size_constrained_to_work_area_across_screens() {
    use claude_safe_lite_lib::{
        compute_constrained_window_size, WINDOW_DEFAULT_HEIGHT, WINDOW_DEFAULT_WIDTH,
        WINDOW_MAX_HEIGHT_WORKAREA_RATIO,
    };

    // 覆盖 5 类典型双端屏幕可用工作区（逻辑像素）：
    // 1. 4K 外接屏 / 27寸 5K 缩放（2048x1100）
    // 2. 14"/15" MacBook Pro（1512x900）
    // 3. 13" MacBook Air（1440x820）
    // 4. Windows 1080p 150% 缩放（1280x680）
    // 5. 超矮副屏 / 720p 场景（1100x600）
    let cases = [
        ("4K/5K 大屏", 2048.0, 1100.0),
        ("14寸 MacBook", 1512.0, 900.0),
        ("13寸 MacBook Air", 1440.0, 820.0),
        ("Win 1080p 150%", 1280.0, 680.0),
        ("超矮屏 720p", 1100.0, 600.0),
    ];

    for (label, work_w, work_h) in cases {
        let sz = compute_constrained_window_size(work_w, work_h);
        let max_allowed_h = (work_h * WINDOW_MAX_HEIGHT_WORKAREA_RATIO).floor();

        assert!(
            sz.height <= max_allowed_h && sz.height <= work_h * 0.85,
            "[{}] 窗口高度 {} 超过屏幕可用高度 {} 的 85% 封顶线 (max={})",
            label,
            sz.height,
            work_h,
            max_allowed_h
        );
        assert!(
            sz.height <= WINDOW_DEFAULT_HEIGHT,
            "[{}] 窗口高度 {} 不得超出默认紧凑上限 {}",
            label,
            sz.height,
            WINDOW_DEFAULT_HEIGHT
        );
        assert!(
            sz.width <= WINDOW_DEFAULT_WIDTH && sz.width <= work_w,
            "[{}] 窗口宽度 {} 非法",
            label,
            sz.width
        );
        assert!(
            sz.min_height <= sz.height && sz.min_width <= sz.width,
            "[{}] 最小尺寸 ({}x{}) 不得超过初始尺寸 ({}x{})",
            label,
            sz.min_width,
            sz.min_height,
            sz.width,
            sz.height
        );
    }
}

#[test]
fn case9_rapid_10x_theme_cycling_stable_and_zero_side_effects() {
    let dir = temp_test_dir("case9_rapid_theme_10x");
    let logger = Arc::new(Logger::new(&dir).unwrap());
    let store = ProxyStore::load_or_init(dir.clone(), logger.clone()).unwrap();
    let forwarder_mgr = ForwarderManager::new(logger.clone());
    let checker = Checker::new(forwarder_mgr.clone(), logger.clone());
    let browser_launcher = BrowserLauncher::new(logger.clone());
    let watchdog = Watchdog::new(forwarder_mgr.clone(), browser_launcher, checker.clone(), logger);

    let baseline_watchdog = watchdog.snapshot();
    let baseline_forwarder = forwarder_mgr.snapshot();
    assert!(checker.latest_report().is_none());

    let cycle = [ThemeMode::System, ThemeMode::Light, ThemeMode::Dark];
    let mut current = store.get_settings();
    assert_eq!(current.theme_mode, ThemeMode::System);

    // 连续 10 次外观切换：验证状态准确递增落盘且对代理/巡检/转发器零副作用
    for step in 1..=10usize {
        let next_mode = cycle[step % cycle.len()];
        current = store
            .update_settings(AppSettings {
                theme_mode: next_mode,
                ..current
            })
            .unwrap();
        assert_eq!(current.theme_mode, next_mode);
        assert_eq!(store.get_settings().theme_mode, next_mode);
    }

    // 10 次循环（0->1->2->0...->1）后最终停在 Light
    assert_eq!(store.get_settings().theme_mode, ThemeMode::Light);
    assert_eq!(watchdog.snapshot(), baseline_watchdog, "切换外观绝不可扰动 Watchdog");
    assert_eq!(
        forwarder_mgr.snapshot(),
        baseline_forwarder,
        "切换外观绝不可扰动本地转发器"
    );
    assert!(
        checker.latest_report().is_none(),
        "切换外观绝不可触发代理重新检测"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn case10_no_blur_hide_and_theme_api_safety_contract() {
    // 静态安全红线校验：确保主窗口永不绑定失焦即隐藏，且 apply_window_theme 绝不隐藏/最小化/改尺寸
    let lib_src = include_str!("../src/lib.rs");
    assert!(
        !lib_src.contains("WindowEvent::Focused"),
        "严禁对主窗口绑定失焦(Focused/blur)自动隐藏逻辑"
    );

    let fn_start = lib_src
        .find("pub fn apply_window_theme(")
        .expect("应存在 apply_window_theme 函数");
    let fn_tail = &lib_src[fn_start..];
    let fn_end = fn_tail
        .find("\n#[cfg_attr(")
        .unwrap_or(fn_tail.len());
    let theme_fn_body = &fn_tail[..fn_end];

    for forbidden in [".hide(", ".minimize(", ".close(", ".destroy(", ".set_size("] {
        assert!(
            !theme_fn_body.contains(forbidden),
            "apply_window_theme 严禁调用 {} 导致窗口跳走或尺寸漂移",
            forbidden
        );
    }

    assert!(
        matches!(std::env::consts::OS, "macos" | "windows" | "linux"),
        "后端应能稳定输出当前运行平台标识"
    );
}
