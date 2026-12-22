# LESSONS.md — Claude安全客户端（CSL）稳定性、防风控与跨平台工程铁律

> 本文档记录项目真机排障中沉淀的系统级根因与不可违背的工程红线，后续所有迭代必须严格遵守，防止同类问题复发。

---

## 一、`[PROFILE_LOCKED]` 与「连接 0 却锁死」事故复盘（2026-12-22）

### 1. 事故现场
- macOS 真机点击「启动安全浏览器访问 Claude」反复报错：`[PROFILE_LOCKED] Profile lock active for proxy: SOCKS5 (101.193.89.172)`。
- 同一时刻底部状态栏显示：`本地转发 127.0.0.1:12223 · 连接 0`，表面无页面流量却被锁死无法启动。

### 2. 三重根因剖析
1. **锁模型过简 + 仅查 `kill(pid, 0)` 不验身份**：旧实现仅读取 Chromium 符号链接 `SingletonLock` 中的 `<pid>` 并调用 `libc::kill(pid, 0)`，既未核验该 PID 是否为僵尸态（`Z`），也未核验进程命令行是否确为 Brave 且精确携带当前 `--user-data-dir`，导致崩溃/强杀/重启后的 PID 复用触发永久假锁。
2. **无 Stale Lock 自动自愈 + 悬空符号链接陷阱**：Unix/macOS 下 `SingletonLock` 是指向 `<hostname>-<pid>` 的符号链接，进程退出后它成为悬空符号链接——`Path::exists()` 对悬空符号链接返回 `false`，若不用 `fs::symlink_metadata()` 判定，残锁永远删不掉。
3. **macOS 关闭窗口不退出 App 的驻留特性**：macOS 点击 Brave 窗口红叉仅关闭窗口，进程仍在 Dock 后台驻留（0 窗口、0 连接，故转发器显示 `连接 0`）。若客户端未提供无感唤起或语义化一键恢复入口，用户将被彻底卡死。

---

## 二、macOS 与 Windows 锁机制及 Brave 沙盒隔离差异

| 维度 | macOS / Unix | Windows |
| :--- | :--- | :--- |
| **Chromium 原生锁** | 符号链接 `SingletonLock`（`<host>-<pid>`）+ `SingletonSocket` + `SingletonCookie` | 独占文件句柄 `lockfile`（被占用时 `OpenOptions::share_mode(0)` 返回 `ERROR_SHARING_VIOLATION (32)`） |
| **进程树隔离沙箱** | `CommandExt::process_group(0)` 独立进程组（`PGID`） | `CREATE_SUSPENDED` + Win32 `Job Object`（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`） |
| **进程命令行核验** | `/bin/ps -ww -p <pid> -o args=` 与 `ps -ww -axo pid=,stat=,args=`（**必须加 `-ww` 防止长路径被截断**，并排除 `stat` 以 `Z` 开头的僵尸进程） | `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `GetExitCodeProcess`（`STILL_ACTIVE=259`）结合 `powershell.exe` + `CREATE_NO_WINDOW` 查 `Win32_Process.CommandLine` |
| **关闭窗口行为** | 点红叉仅关窗口，App 常驻 Dock 后台（需支持按 `userDataDir` 唤起/开新窗或精准重启） | 关最后一个窗口即退出进程（但后台扩展或崩溃仍可能残留孤儿进程） |
| **系统调用弹窗风险** | `osascript` 仅在明确需要提权/自动化时使用 | **所有子进程查询/控制必须附加 `CREATE_NO_WINDOW`，严禁闪现黑框 CMD 窗口** |
| **原子文件替换** | `fs::rename` 天然原子覆盖 | 目标文件已存在时 `fs::rename` 可能报错，需在 `atomic_write_file` 中兼容回退替换 |

---

## 三、不可违背的八大工程铁律

1. **锁必须严格绑定到 `userDataDir`**：
   - 自定义进程锁文件（`.csl-profile.lock`）与环境绑定元信息（`.csl-env-meta.json`）必须落在具体隔离目录 `userDataDir` 内，而非仅按代理 IP 或名称加锁。
   - 更换同一隔离环境的代理或出口地区时，自动重新对齐 `TZ` 时区与 `Preferences` 语言配置并提示防风控建议。

2. **双重身份核验 + Stale Lock 无感自愈**：
   - 严禁只看锁文件存在或只查 PID 存活；必须同时校验 **① PID 真实存活（非僵尸态）** 与 **② 进程命令行确为目标浏览器/隔离进程且路径边界精确匹配当前 `--user-data-dir`**（防止 `/sandbox/p1` 误匹配 `/sandbox/p1__env_2`）。
   - 未通过双重核验的残锁必须自动清理（自定义锁 + Chromium 全部 `Singleton*` / `lockfile`），记录 `[LOCK_RECOVERED]` 日志后直接无感放行，绝不向用户抛出假 `PROFILE_LOCKED`。

3. **严禁 `open -a` 复用日常浏览器实例**：
   - macOS 启动 Brave 必须直接 `Command::new(<Brave Browser.app/Contents/MacOS/Brave Browser>)` 独立二进制 `spawn`，显式注入 `--user-data-dir`、`--proxy-server`、`--disable-quic`、`--force-webrtc-ip-handling-policy=disable_non_proxied_udp`、`--host-resolver-rules` 与 `TZ` 环境变量，并在启动后核验独立进程身份。

4. **严禁宽泛杀进程（绝对红线）**：
   - 任何场景（熔断、一键净化、关闭并重启）下**绝对禁止**使用 `killall Brave`、`pkill Brave`、`taskkill /IM brave.exe` 等宽泛进程名强杀命令。
   - 必须仅针对命令行严格匹配当前 `userDataDir` 的精确 PID 执行 **温和终止（SIGTERM / CloseMainWindow，宽限 2.5s）→ 超时精准强杀**，确保 100% 不误杀用户日常 Brave 浏览器。

5. **`Preferences` 写入前必须确保无存活隔离进程**：
   - 写入 `Default/Preferences` 前必须通过 `ProcessLockManager::has_verified_active_process` 校验该 `userDataDir` 无存活实例，并使用临时文件 + `sync_all()` + 原子替换，防止与 Brave 退出刷盘竞争写坏 JSON。

6. **全局操作防重入 + 弱网/休眠巡检加固**：
   - 启动浏览器、一键净化、一键修复断网、五项检测、切换代理/环境等高危/状态变更操作必须由后端 `OperationCoordinator` 与前端忙碌态双保险防重入。
   - `Watchdog` 45s 巡检必须具备 Single-Flight 防重叠守卫、单轮探测硬超时、信号节流与休眠唤醒（墙钟跳变）防抖延迟，严禁合盖唤醒瞬间误熔断。

7. **本地转发器 Fail-Closed 与三端环境变量完整对齐**：
   - 本地转发器重启时优先复用上次成功绑定的端口（默认 `12223`）；若发生端口变更，必须在修复结果中明确提示已打开的浏览器/CLI/桌面端重启，杜绝静默断联或直连裸奔。
   - Claude Code (CLI) 与桌面端启动必须完整注入大小写 `HTTP_PROXY`/`HTTPS_PROXY`/`http_proxy`/`https_proxy`/`ALL_PROXY`/`all_proxy`，并显式设置 `NO_PROXY=127.0.0.1,localhost,::1` 与 `no_proxy=127.0.0.1,localhost,::1`。

8. **全链路统一脱敏与 UI 防重复拼接**：
   - 所有日志、界面报错技术细节（`HumanizedError`）和「复制诊断信息」必须统一经由 `sanitize_diagnostic` 过滤：剥离 `user:pass@` 代理账密、掩码卡密/授权码/Bearer/API Token，并将绝对路径中的本机真实用户名替换为 `~` 或 `<USER>`。
   - 顶部代理选择器统一走 `formatProxyOptionLabel()`，代理名已含主机 IP 时严禁重复拼接第二次 IP。
