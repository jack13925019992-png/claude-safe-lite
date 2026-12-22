//! 阶段 4 稳定性与防风控加固自动化测试套件（6 个核心必过用例）：
//! 用例 1：死 PID 残锁自愈（不存在的 PID + 假 SingletonLock → 自动回收并放行）
//! 用例 2：PID 复用防护（锁 PID 指向无关存活进程 → 判定残锁且绝不杀无关进程）
//! 用例 3：强杀崩溃恢复（对隔离测试进程 SIGKILL / 强终止后立即重开 → 0 报错自愈）
//! 用例 4：精准强杀隔离性（隔离进程 + 无关普通进程共存 → 仅隔离进程退出，无关进程存活）
//! 用例 5：并发双击防重入与 CLI 代理环境变量完整性校验
//! 用例 6：统一诊断日志脱敏（URL 账密 / 卡密 / Token / 用户目录路径 100% 掩码）

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use uuid::Uuid;

use claude_safe_lite_lib::browser_launcher::{
    ensure_brave_privacy_preferences, BrowserLauncher,
};
use claude_safe_lite_lib::diagnostics::{
    sanitize_diagnostic, sanitize_diagnostic_for_banner, sanitize_local_paths,
};
use claude_safe_lite_lib::forwarder::{ForwarderManager, LeaseOwner};
use claude_safe_lite_lib::human_errors::HumanizedError;
use claude_safe_lite_lib::logger::{LogKind, Logger};
use claude_safe_lite_lib::process_lock::{
    is_pid_alive, LockInspectOutcome, ProcessLockManager, ProfileLockMetadata,
    PROFILE_LOCK_FILE_NAME,
};
use claude_safe_lite_lib::proxy_store::ResolvedUpstreamProxy;
use claude_safe_lite_lib::tool_launcher::build_cli_proxy_env_pairs;
use claude_safe_lite_lib::OperationCoordinator;

fn temp_test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("csl_v2_stage4_{}_{}", tag, Uuid::new_v4()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// 生成跨平台模拟隔离 Brave 可执行脚本（接收所有 CLI 参数并休眠 30s，命令行完整保留 `--user-data-dir=...`）
fn create_mock_isolated_brave_script(dir: &Path, name: &str) -> PathBuf {
    #[cfg(windows)]
    {
        let p = dir.join(format!("{}_brave.cmd", name));
        fs::write(&p, "@ping.exe -n 30 127.0.0.1 >nul\r\n").unwrap();
        p
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join(format!("{}_brave.sh", name));
        fs::write(&p, "#!/bin/sh\nsleep 30\n").unwrap();
        let mut perms = fs::metadata(&p).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&p, perms).unwrap();
        p
    }
}

/// 在隔离目录下写入假的 Chromium 锁文件（Unix 含悬空符号链接 `SingletonLock` + `SingletonSocket` + `SingletonCookie`）
fn plant_fake_chromium_lock(profile_dir: &Path, pid: u32) {
    fs::create_dir_all(profile_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let _ = fs::remove_file(profile_dir.join("SingletonLock"));
        let _ = symlink(
            format!("mock-host-{}", pid),
            profile_dir.join("SingletonLock"),
        );
        fs::write(profile_dir.join("SingletonSocket"), b"stale-socket").unwrap();
        fs::write(profile_dir.join("SingletonCookie"), b"stale-cookie").unwrap();
    }
    #[cfg(windows)]
    {
        let _ = pid;
        fs::write(profile_dir.join("lockfile"), b"stale-win-lock").unwrap();
    }
}

fn dummy_upstream() -> ResolvedUpstreamProxy {
    ResolvedUpstreamProxy {
        id: "proxy-stage4".to_string(),
        name: "SOCKS5 (101.193.89.172)".to_string(),
        host: "127.0.0.1".to_string(),
        port: 1080,
        auth: None,
    }
}

#[tokio::test]
async fn case1_stale_dead_pid_lock_auto_recovery() {
    let dir = temp_test_dir("case1_dead_pid");
    let logger = Arc::new(Logger::new(&dir).unwrap());
    let forwarder_mgr = ForwarderManager::new(logger.clone());
    let launcher = BrowserLauncher::new(logger.clone());

    let profile_dir = dir.join("sandbox").join("proxy-dead-pid");
    let mock_brave = create_mock_isolated_brave_script(&dir, "mock1");
    fs::create_dir_all(&profile_dir).unwrap();

    // 写入不存在的死 PID 锁文件 + 假 Chromium SingletonLock / SingletonSocket / SingletonCookie
    let dead_pid = 999_991u32;
    assert!(!is_pid_alive(dead_pid), "测试用死 PID 不应存活");
    ProcessLockManager::write_lock_metadata(
        &profile_dir,
        &ProfileLockMetadata {
            pid: dead_pid,
            user_data_dir: profile_dir.to_string_lossy().to_string(),
            profile_name: "默认环境".to_string(),
            proxy_id: "proxy-stage4".to_string(),
            executable_path: mock_brave.to_string_lossy().to_string(),
            created_at: "2026-12-22 10:00:00".to_string(),
            forwarder_port: Some(12223),
        },
    )
    .unwrap();
    plant_fake_chromium_lock(&profile_dir, dead_pid);

    let lease = forwarder_mgr
        .acquire_lease(dummy_upstream(), LeaseOwner::SafeBrowser)
        .await
        .unwrap();

    // 启动逻辑必须自动识别 Stale Lock、清理残锁并无感放行启动
    let launch_res = launcher
        .launch_isolated_detailed(
            "proxy-stage4".to_string(),
            "proxy-stage4@101.193.89.172:1080".to_string(),
            "SOCKS5 (101.193.89.172)".to_string(),
            "default".to_string(),
            "默认环境".to_string(),
            profile_dir.clone(),
            Some(&mock_brave.to_string_lossy()),
            Some("US"),
            lease,
            true,
        )
        .expect("死 PID 残锁必须自动自愈并成功启动，严禁报 PROFILE_LOCKED");

    assert!(!launch_res.recovered_existing);
    assert!(launcher.is_running());

    // 校验已写入新的锁元数据且 PID 为真实新启动进程，且日志记录了 [LOCK_RECOVERED]
    let new_meta = ProcessLockManager::read_lock_metadata(&profile_dir).expect("应写入新锁元数据");
    assert_ne!(new_meta.pid, dead_pid);
    assert!(is_pid_alive(new_meta.pid));
    #[cfg(unix)]
    assert!(
        fs::symlink_metadata(profile_dir.join("SingletonLock")).is_err(),
        "旧假 SingletonLock 悬空符号链接必须已被自动清理"
    );

    let launch_logs = logger.read_tail(LogKind::Launch, Some(50)).unwrap().join("\n");
    assert!(
        launch_logs.contains("[LOCK_RECOVERED]"),
        "自愈过程必须记录 [LOCK_RECOVERED] 日志，实际日志:\n{}",
        launch_logs
    );

    launcher.force_kill("用例 1 结束清理");
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn case2_pid_reuse_protection_does_not_kill_unrelated_process() {
    let dir = temp_test_dir("case2_pid_reuse");
    let logger = Arc::new(Logger::new(&dir).unwrap());
    let forwarder_mgr = ForwarderManager::new(logger.clone());
    let launcher = BrowserLauncher::new(logger.clone());

    // 启动一个真实存活但与目标 userDataDir 毫不相干的普通进程
    #[cfg(unix)]
    let mut unrelated = Command::new("/bin/sleep")
        .arg("30")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("启动无关对照进程失败");

    #[cfg(windows)]
    let mut unrelated = {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
        Command::new("ping.exe")
            .args(["-n", "30", "127.0.0.1"])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("启动无关对照进程失败")
    };

    let unrelated_pid = unrelated.id();
    assert!(is_pid_alive(unrelated_pid));

    let profile_dir = dir.join("sandbox").join("proxy-pid-reuse");
    let mock_brave = create_mock_isolated_brave_script(&dir, "mock2");
    fs::create_dir_all(&profile_dir).unwrap();

    // 人为制造 PID 复用现场：锁文件和 SingletonLock 指向该无关存活进程的 PID
    ProcessLockManager::write_lock_metadata(
        &profile_dir,
        &ProfileLockMetadata {
            pid: unrelated_pid,
            user_data_dir: profile_dir.to_string_lossy().to_string(),
            profile_name: "默认环境".to_string(),
            proxy_id: "proxy-stage4".to_string(),
            executable_path: mock_brave.to_string_lossy().to_string(),
            created_at: "2026-12-22 10:05:00".to_string(),
            forwarder_port: Some(12223),
        },
    )
    .unwrap();
    plant_fake_chromium_lock(&profile_dir, unrelated_pid);

    // 1. 检锁必须判定为 StaleRecovered（因该 PID 的命令行不含目标 userDataDir）
    let outcome = launcher.lock_manager().inspect_and_recover(
        &profile_dir,
        Some(&mock_brave),
        Some(&logger),
    );
    assert!(
        matches!(outcome, LockInspectOutcome::StaleRecovered { .. }),
        "PID 被无关进程复用时必须判定为残锁自愈，实际结果: {:?}",
        outcome
    );

    // 2. 铁律校验：无关进程必须完好存活！
    assert!(
        unrelated.try_wait().unwrap().is_none(),
        "严禁杀死被 PID 复用的无关进程！"
    );

    // 3. 再次正常启动隔离浏览器应一次成功，且无关进程继续存活
    let lease = forwarder_mgr
        .acquire_lease(dummy_upstream(), LeaseOwner::SafeBrowser)
        .await
        .unwrap();
    launcher
        .launch_isolated_detailed(
            "proxy-stage4".to_string(),
            "proxy-stage4@101.193.89.172:1080".to_string(),
            "SOCKS5 (101.193.89.172)".to_string(),
            "default".to_string(),
            "默认环境".to_string(),
            profile_dir.clone(),
            Some(&mock_brave.to_string_lossy()),
            Some("JP"),
            lease,
            true,
        )
        .expect("PID 复用残锁清理后必须正常放行启动");

    assert!(
        unrelated.try_wait().unwrap().is_none(),
        "启动流程绝不能影响无关进程！"
    );

    launcher.force_kill("用例 2 结束清理");
    let _ = unrelated.kill();
    let _ = unrelated.wait();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn case3_force_kill_crash_immediate_reopen_recovers_with_zero_error() {
    let dir = temp_test_dir("case3_crash_reopen");
    let logger = Arc::new(Logger::new(&dir).unwrap());
    let forwarder_mgr = ForwarderManager::new(logger.clone());
    let launcher = BrowserLauncher::new(logger.clone());

    let profile_dir = dir.join("sandbox").join("proxy-crash-test");
    let mock_brave = create_mock_isolated_brave_script(&dir, "mock3");

    let lease1 = forwarder_mgr
        .acquire_lease(dummy_upstream(), LeaseOwner::SafeBrowser)
        .await
        .unwrap();

    launcher
        .launch_isolated_detailed(
            "proxy-stage4".to_string(),
            "proxy-stage4@101.193.89.172:1080".to_string(),
            "SOCKS5 (101.193.89.172)".to_string(),
            "default".to_string(),
            "默认环境".to_string(),
            profile_dir.clone(),
            Some(&mock_brave.to_string_lossy()),
            Some("US"),
            lease1,
            true,
        )
        .expect("首次启动应成功");

    let first_meta =
        ProcessLockManager::read_lock_metadata(&profile_dir).expect("首次启动应写入锁文件");
    let crashed_pid = first_meta.pid;
    plant_fake_chromium_lock(&profile_dir, crashed_pid);

    // 模拟外部强杀崩溃（kill -9 / 强终止整棵崩溃进程树），不经过优雅退出
    #[cfg(unix)]
    unsafe {
        let _ = libc::kill(-(crashed_pid as i32), libc::SIGKILL);
        let _ = libc::kill(crashed_pid as i32, libc::SIGKILL);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, TerminateProcess, CREATE_NO_WINDOW, PROCESS_TERMINATE,
        };
        let _ = Command::new("taskkill.exe")
            .args(["/F", "/T", "/PID", &crashed_pid.to_string()])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let h = unsafe { OpenProcess(PROCESS_TERMINATE, 0, crashed_pid) };
        if !h.is_null() {
            unsafe {
                let _ = TerminateProcess(h, 9);
                CloseHandle(h);
            }
        }
    }

    // 短暂等待 OS 回收已强杀进程（无需等监控协程 1 秒轮询，直接立刻重开验证自愈！）
    tokio::time::sleep(Duration::from_millis(350)).await;

    let lease2 = forwarder_mgr
        .acquire_lease(dummy_upstream(), LeaseOwner::SafeBrowser)
        .await
        .unwrap();

    let reopen_res = launcher.launch_isolated_detailed(
        "proxy-stage4".to_string(),
        "proxy-stage4@101.193.89.172:1080".to_string(),
        "SOCKS5 (101.193.89.172)".to_string(),
        "default".to_string(),
        "默认环境".to_string(),
        profile_dir.clone(),
        Some(&mock_brave.to_string_lossy()),
        Some("US"),
        lease2,
        true,
    );

    assert!(
        reopen_res.is_ok(),
        "强杀崩溃后立即重开必须 0 报错自动恢复，实际结果: {:?}",
        reopen_res
    );

    let second_meta = ProcessLockManager::read_lock_metadata(&profile_dir).unwrap();
    assert_ne!(second_meta.pid, crashed_pid);
    assert!(is_pid_alive(second_meta.pid));

    launcher.force_kill("用例 3 结束清理");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn case4_precise_isolated_termination_preserves_unrelated_normal_process() {
    let dir = temp_test_dir("case4_precise_kill");
    let logger = Arc::new(Logger::new(&dir).unwrap());
    let launcher = BrowserLauncher::new(logger.clone());

    let profile_dir = dir.join("sandbox").join("proxy-isolated-only");
    let normal_profile_dir = dir.join("user-daily-brave-profile");
    fs::create_dir_all(&profile_dir).unwrap();
    fs::create_dir_all(&normal_profile_dir).unwrap();

    let mock_brave = create_mock_isolated_brave_script(&dir, "mock4");

    // 1. 启动一个带隔离 `--user-data-dir=<profile_dir>` 的模拟隔离 Brave 进程
    let mut iso_cmd = Command::new(&mock_brave);
    iso_cmd
        .arg(format!("--user-data-dir={}", profile_dir.to_string_lossy()))
        .arg("--no-first-run")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
        iso_cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut isolated_proc = iso_cmd.spawn().expect("启动模拟隔离进程失败");

    // 2. 启动一个模拟用户日常普通 Brave 进程（带不同目录，绝不可被误杀！）
    let mut norm_cmd = Command::new(&mock_brave);
    norm_cmd
        .arg(format!(
            "--user-data-dir={}",
            normal_profile_dir.to_string_lossy()
        ))
        .arg("--normal-daily-session")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
        norm_cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut normal_proc = norm_cmd.spawn().expect("启动模拟日常浏览器进程失败");

    std::thread::sleep(Duration::from_millis(350));
    assert!(is_pid_alive(isolated_proc.id()));
    assert!(is_pid_alive(normal_proc.id()));

    // 同时检验：在隔离进程存活时，ensure_brave_privacy_preferences 必须拒绝覆写防竞争损坏
    assert!(
        ensure_brave_privacy_preferences(&profile_dir).is_err(),
        "隔离进程存活期间必须禁止覆写 Preferences"
    );

    // 3. 触发精准终止（「关闭此隔离实例并重启」核心路径）
    let killed_count = launcher
        .terminate_isolated_profile(
            &profile_dir,
            Some(&mock_brave.to_string_lossy()),
            "测试精准关闭隔离实例",
        )
        .expect("精准终止隔离实例应当成功");

    assert!(killed_count >= 1, "至少应终止 1 个隔离进程");

    // 回收已退出子进程并验证状态
    std::thread::sleep(Duration::from_millis(120));
    assert!(
        isolated_proc.try_wait().unwrap().is_some(),
        "带目标隔离 --user-data-dir 的进程必须已退出"
    );
    assert!(
        normal_proc.try_wait().unwrap().is_none(),
        "无关的日常普通浏览器进程必须 100% 存活，绝不允许误杀！"
    );
    assert!(
        !profile_dir.join(PROFILE_LOCK_FILE_NAME).exists(),
        "终止后自定义锁文件必须已清理"
    );

    // 隔离进程退出后，Preferences 原子写入恢复正常
    ensure_brave_privacy_preferences(&profile_dir).expect("进程退出后应正常写入 Preferences");

    let _ = normal_proc.kill();
    let _ = normal_proc.wait();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn case5_concurrent_double_click_guard_and_cli_env_completeness() {
    let coord = Arc::new(OperationCoordinator::new());

    // 1. 模拟并发连续双击「启动安全浏览器」或「启动 + 一键净化」同时触发
    let guard1 = coord
        .try_acquire("启动安全浏览器")
        .expect("首次操作必须成功获取互斥锁");
    assert_eq!(coord.current_operation().as_deref(), Some("启动安全浏览器"));

    let dup_launch = coord.try_acquire("启动安全浏览器");
    assert_eq!(
        dup_launch.err().as_deref(),
        Some("启动安全浏览器"),
        "并发双击启动必须被防重入互斥锁安全拦截"
    );

    let concurrent_purify = coord.try_acquire("一键净化环境");
    assert_eq!(
        concurrent_purify.err().as_deref(),
        Some("启动安全浏览器"),
        "启动与净化并发触发必须被防重入互斥锁安全拦截"
    );

    // 跨任务并发压测：10 个并发任务抢锁，只能有 0 个在 guard1 持有期间成功
    let mut handles = Vec::new();
    for i in 0..10 {
        let c = coord.clone();
        handles.push(tokio::spawn(async move {
            c.try_acquire(format!("并发操作-{}", i)).is_ok()
        }));
    }
    for h in handles {
        assert!(!h.await.unwrap(), "互斥锁持有期间严禁并发重入");
    }

    // 释放首个操作守卫后，后续操作正常放行
    drop(guard1);
    assert!(coord.current_operation().is_none());
    let guard2 = coord
        .try_acquire("一键净化环境")
        .expect("首个操作结束后应正常放行后续操作");
    drop(guard2);

    // 2. 校验 Claude Code (CLI) 代理环境变量完整性（大小写全覆盖 + ::1 回环例外）
    let env_pairs = build_cli_proxy_env_pairs(12223);
    let get_val = |k: &str| {
        env_pairs
            .iter()
            .find(|(key, _)| *key == k)
            .map(|(_, v)| v.as_str())
    };
    assert_eq!(get_val("HTTP_PROXY"), Some("http://127.0.0.1:12223"));
    assert_eq!(get_val("HTTPS_PROXY"), Some("http://127.0.0.1:12223"));
    assert_eq!(get_val("http_proxy"), Some("http://127.0.0.1:12223"));
    assert_eq!(get_val("https_proxy"), Some("http://127.0.0.1:12223"));
    assert_eq!(get_val("ALL_PROXY"), Some("socks5h://127.0.0.1:12223"));
    assert_eq!(get_val("all_proxy"), Some("socks5h://127.0.0.1:12223"));
    assert_eq!(get_val("NO_PROXY"), Some("127.0.0.1,localhost,::1"));
    assert_eq!(get_val("no_proxy"), Some("127.0.0.1,localhost,::1"));
}

#[test]
fn case6_diagnostic_sanitization_masks_credentials_license_tokens_and_user_paths() {
    let dir = temp_test_dir("case6_sanitize");
    let logger = Arc::new(Logger::new(&dir).unwrap());
    logger.replace_credentials(vec![("admin".to_string(), Some("secret123".to_string()))]);

    let raw_payload = concat!(
        "代理连接失败: socks5://admin:secret123@1.2.3.4:1080 | ",
        "授权卡密: CL-ABCD-EFGH-IJKL-MNOP | ",
        "Authorization: Bearer sk-ant-api03-verysecret999888 | ",
        "mac路径: /Users/jack/Library/Application Support/ClaudeSafeLite/sandbox/p1 | ",
        "win路径: C:\\Users\\Alice\\AppData\\Roaming\\ClaudeSafeLite\\sandbox\\p1 | ",
        "本地转发: 127.0.0.1:12223"
    );

    // 1. 统一脱敏过滤器 sanitize_diagnostic()
    let sanitized = sanitize_diagnostic(
        raw_payload,
        Some(&logger),
        &["1.2.3.4".to_string()],
        &["CL-ABCD-EFGH-IJKL-MNOP".to_string()],
    );

    assert!(!sanitized.contains("secret123"), "严禁泄露代理密码: {}", sanitized);
    assert!(!sanitized.contains("admin:"), "严禁泄露代理明文账号: {}", sanitized);
    assert!(!sanitized.contains("1.2.3.4"), "严禁泄露公网代理 IP: {}", sanitized);
    assert!(
        !sanitized.contains("CL-ABCD-EFGH-IJKL-MNOP"),
        "严禁泄露完整卡密: {}",
        sanitized
    );
    assert!(
        !sanitized.contains("verysecret999888"),
        "严禁泄露 Bearer/API Token: {}",
        sanitized
    );
    assert!(
        !sanitized.contains("/Users/jack/"),
        "严禁泄露 macOS 真实用户名路径: {}",
        sanitized
    );
    assert!(
        !sanitized.contains("\\Users\\Alice\\"),
        "严禁泄露 Windows 真实用户名路径: {}",
        sanitized
    );
    assert!(
        sanitized.contains("127.0.0.1:12223"),
        "应保留本地回环转发端口便于排障: {}",
        sanitized
    );

    // 2. 界面技术细节横幅 HumanizedError（即使 logger = None 也必须自动脱敏）
    let err = HumanizedError::new("TEST_ERR", "测试报错", raw_payload, None);
    assert!(!err.technical_detail.contains("secret123"));
    assert!(!err.technical_detail.contains("CL-ABCD-EFGH-IJKL-MNOP"));
    assert!(!err.technical_detail.contains("verysecret999888"));
    assert!(!err.technical_detail.contains("/Users/jack/"));
    assert!(!err.technical_detail.contains("\\Users\\Alice\\"));

    // 3. 单独校验路径脱敏函数
    assert_eq!(
        sanitize_local_paths("C:\\Users\\Bob\\AppData\\Local\\Brave"),
        "C:\\Users\\<USER>\\AppData\\Local\\Brave"
    );
    let banner_clean = sanitize_diagnostic_for_banner(
        "proxy=socks5://root:MyPwd@9.8.7.6:1080 token=tok_999888 /home/charlie/.claude",
    );
    assert!(!banner_clean.contains("MyPwd"));
    assert!(!banner_clean.contains("tok_999888"));
    assert!(!banner_clean.contains("/home/charlie/"));

    // 4. 校验锁诊断快照脱敏输出
    let lock_mgr = ProcessLockManager::new();
    let snap = lock_mgr.diagnostic_snapshot(&dir.join("sandbox").join("p1"));
    assert_eq!(snap.matching_alive_pids.len(), 0);

    let _ = fs::remove_dir_all(&dir);
}
