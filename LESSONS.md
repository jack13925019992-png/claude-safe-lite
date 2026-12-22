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


---

## 四、第二阶段产品体验与防封能力升级避坑沉淀（2026-12-22）

### 1. 双端浅深色零白屏闪烁（Zero FOUC）与原生标题栏同步
- **窗口可见性门控 + 双端同步着色**：仅靠 React `useEffect` 在挂载后切换主题，必然在 WebView 初始化阶段闪现一帧白屏或错误色系。正确方案是三重同步：
  1. `tauri.conf.json` 主窗口默认配置 `"visible": false`；
  2. Rust `setup()` 同步读取 `config.json` 的 `themeMode`，先调用 `window.set_theme(Option<Theme>)` 同步 macOS 交通灯标题栏与 Windows 原生标题栏（`System` 传 `None` 跟随 OS），并同步调用 `window.set_background_color(...)` 将原生底层画布底色对齐 `#0b0d11`（深色）或 `#f5f5f7`（浅色），随后非静默模式下再 `window.show()`；
  3. `index.html` `<head>` 内嵌 0ms 同步脚本读取 `localStorage` 主题提示与 `matchMedia("(prefers-color-scheme: dark)")`，在首帧 CSS 解析前即写入 `data-theme` 与 `colorScheme`。
- **禁止粗暴反色与硬编码深色残留**：浅色模式必须维护独立语义化 Token（画布 `#f5f5f7`、纯白卡片 `#ffffff`、极浅语义底 + 高对比度深色语义文字，而非把深色文字直接变灰），并同时监听后端 `WindowEvent::ThemeChanged` 与前端 `matchMedia` 变更事件，实现「跟随系统」无需重启无感切换。

### 2. macOS 托盘 Template 图标、开机静默自启与退出口径防僵尸锁
- **macOS 菜单栏 Template 规范**：macOS 深浅菜单栏与壁纸着色动态变化，彩色小圆点在浅色或深色菜单栏易糊成一团。必须绘制纯黑 Alpha 通道矢量轮廓图（RGB=0,0,0）并显式开启 `icon_as_template(true)` / `set_icon_as_template(true)`，由系统自动反色；Windows 则维持高清晰彩色多态图标与明确 tooltip。
- **开机静默自启防开发态污染**：双端开机自启（Windows `HKCU\...\Run` 与 macOS `~/Library/LaunchAgents/*.plist`）统一注入 `--silent` 启动参数（解析同时兼容 `--minimized`），命中静默标记时跳过 `window.show()` 仅后台拉起本地转发与托盘常驻。同时必须在写入系统启动项前校验 `cfg!(debug_assertions)` 与 `target/debug` 路径，严防开发调试构建写入开发者本机启动项造成污染。
- **托盘退出与第一阶段锁模型协同**：点击托盘「退出客户端」严禁直接跳过检查或遗留残锁。必须通过 `has_managed_isolated_browser_running()`（内存托管会话 + `ProcessLockManager::has_verified_active_process` 双重校验）判断是否存在存活隔离 Brave：存活时唤起温和确认框防误中断转发，确认后统一经由 `graceful_shutdown_all()` 优雅终止进程树、调用 `sweep_all_stale_locks` 清锁并释放转发器，绝不产生僵尸锁。

### 3. WebView 原生路径拖拽（避免 `File.path` 沙箱限制）
- **切勿依赖前端浏览器 `ondrop`**：Tauri 2 WebView 出于安全策略不会向 JS `DataTransfer.files` 暴露真实本机绝对路径，且前端无法安全区分路径是文件还是文件夹。
- **Rust 原生 `WindowEvent::DragDrop` 方案**：在 `tauri.conf.json` 显式声明 `"dragDropEnabled": true`，于后端 `on_window_event` 拦截 `DragDropEvent::{Enter, Over, Drop, Leave}`，在 `Drop` 时直接利用 `std::path::Path::is_file()` 自动为文件提取 `parent()` 父目录，再将规范化后的绝对目录路径通过事件推送给前端填入，兼顾 Windows 与 macOS 双端路径语义。

### 4. 防串号国家绑定策略与轻量更新检查容错红线
- **隔离环境国家绑定必须落在 `userDataDir` 元数据且“启动前只读拦截、确认后原子回写”**：在 `<userDataDir>/.csl-env-meta.json` 持久化 `lastCountryCode` 与 `lastRegionName`（兼容读取旧字段 `boundRegion`）。启动安全浏览器前只读调用 `evaluate_country_switch` 比对当前出口国家：首次或同国无感放行，跨国（如 `SG -> US`）则拦截并返回 `NeedsCountrySwitchConfirm`；用户取消不写任何状态，用户确认后再重新对齐 `TZ` 时区与 `Preferences` 语言并原子更新绑定国家，杜绝误切换节点导致的串号风控。
- **更新检查 0 新增依赖与静默失败红线**：直接复用已有 `reqwest` 请求 GitHub Releases API（6 秒硬超时、启动延迟 5 秒异步执行），任何断网、超时、HTTP 403/429 限流或非法 JSON 必须 100% 降级为 `Unavailable` 静默吞掉，绝不阻塞启动或弹出报错打扰用户；Tauri 2 `async` 命令携带 `State<'_, T>` 时必须返回 `Result<T, E>` 以满足宏生命周期约束。

### 5. 同步 Tauri 命令在 macOS 主线程调用 `tokio::spawn` 引发 `SIGABRT` 闪退事故复盘（2026-12-22）
- **事故现场**：用户在检测全绿后于主界面切换浅/深色或保存设置（调用同步 `#[tauri::command] pub fn update_settings`）瞬间客户端直接 `Abort trap: 6 (SIGABRT)` 闪退并弹出系统崩溃框。
- **根因**：Tauri 同步命令执行在 WebKit/OS 主线程（`com.apple.main-thread`），该线程**未进入 Tokio Reactor 上下文**；`update_settings` 内部同步调用 `watchdog.start_monitoring()` → 其内部裸调 `tokio::spawn(...)` 立刻触发 `there is no reactor running` panic；又因 `Cargo.toml` 启用 `panic = "abort"`，panic 直接升级为 `SIGABRT` 崩溃。
- **铁律**：所有可能从同步命令或非 Tokio 线程调用的后台协程派发（`Watchdog::start_monitoring`、`BrowserLauncher::launch_isolated_detailed` 等），**严禁裸写 `tokio::spawn`**，必须统一改为 `if let Ok(h) = tokio::runtime::Handle::try_current() { h.spawn(fut); } else { tauri::async_runtime::spawn(fut); }`；并且 `update_settings` 仅在安全模式开关或巡检周期真实变更时才调整 Watchdog，切换主题零打扰后台巡检。

---

## 五、UI 视觉精修与窗口稳定性工程铁律（2026-12-22）

### 1. macOS 拖拽区必须彻底隔离交互按钮，防连点/双击触发窗口缩放与跳出
- **事故与根因**：顶部工具栏若未与拖拽区严格隔离，或高频点击「外观切换」按钮时无防连点队列、在后端无条件触发 `refresh_tray_visual` 与 `WindowEvent::ThemeChanged` 反向事件回流，极易引起 macOS 标题栏双击缩放/最小化、窗口短暂失焦跳动或 `systemIsDark` 被污染。
- **铁律**：
  1. 全局所有可交互控件（`button`、`select`、`input`、`textarea`、`a`、`label`、`[role="button"]`、顶部状态胶囊）与 `.header-bar` 必须强制声明 `-webkit-app-region: no-drag; app-region: no-drag;`，并对顶栏与高频切换按钮拦截 `onDoubleClick` 阻止冒泡；
  2. 纯外观主题切换必须走后端零副作用短路径：只调用 `window.set_theme` 与 `window.set_background_color`，**严禁**销毁/重建/隐藏/最小化/改尺寸，**严禁**触碰 `Watchdog`、托盘图标或重跑代理检测；
  3. `WindowEvent::ThemeChanged` 仅在当前配置为 `ThemeMode::System` 时才向外派发系统外观变更事件，防止手动锁定浅/深色时反向污染前端 `systemIsDark`；
  4. **严禁**对主窗口绑定任何 `Focused(false)` / `blur` 自动隐藏逻辑，窗口仅在用户主动点关闭或托盘切换时才隐藏。

### 2. 浅色模式必须严格遵循 Apple HIG，禁止粗暴反色、CSS 级联覆盖与原生 `<select>` 裸奔
- **事故与根因**：
  1. `.btn` 基础样式定义在 `.btn-hero` / `.btn-apple-accent` 之后且同为单类选择器 `(0,1,0)`，导致浅色下主 CTA 按钮被无情覆盖为浅灰底黑字（酷似禁用态）；
  2. 五项检测通过卡片使用灰底+粗绿框+暗绿字，顶部堆砌红橙蓝绿灰高饱和胶囊，严重违背苹果克制层次；
  3. `<select>` 未声明 `appearance: none; -webkit-appearance: none;`，在 macOS WKWebView 中直接裸奔丑陋的系统灰白渐变立体框。
- **铁律**：
  1. 浅色模式采用独立 Apple HIG 三层白灰语义 Token（画布 `#F5F5F7`、顶/底栏 `#FFFFFF` 毛玻璃 + `1px solid rgba(0,0,0,0.08)`、卡片 `#FFFFFF` + `1px solid rgba(0,0,0,0.06)` + `0 2px 10px rgba(0,0,0,0.04)`），严禁改动深色模式已有视觉 Token；
  2. 主 CTA 按钮必须采用高特异性 `.btn.btn-hero` / `.btn.btn-apple-accent`，浅色模式下保持纯正 Apple Blue `#007AFF` 白字实心视觉重心（hover `#0066D6` / active `#0055B3`）；
  3. 浅色五项检测通过卡片统一干净 `#FAFAFC` 底 + `1px solid rgba(0,0,0,0.07)` 边框 + `#34C759` 翠绿圆点 + `#1D1D1F` 炭黑主字 + `#86868B` 耗时次字，异常态才用柔和浅红 `#FFF2F2`；
  4. 全部 `<select>` 必须移除原生外观并配备纯白/主题背景、精细描边、自定义 SVG 箭头与苹果蓝聚焦环；
  5. 跨平台路径文案必须基于后端下发的真实运行平台 `platform` 动态渲染，严禁在 Windows 下硬编码穿帮显示 `/Applications/Claude.app`。

### 3. 窗口高度必须按当前显示器可用工作区自适应封顶，且杜绝卡片内死空白
- **铁律**：
  1. 启动展示主窗口前，必须读取当前显示器的 `work_area()` 逻辑高度，通过 `compute_constrained_window_size` 将窗口初始高度严格封顶在可用工作区高度的 **82%~85%**（默认 `700px`，上限比例 `0.84`），并同步收敛 `min_size` 确保 `min_height <= height`，绝不顶出 MacBook 或高缩放 Windows 屏幕边缘；
  2. 主内容区启用平滑纵向滚动，底部双卡片严禁使用 `flex: 1` + `justify-content: space-between` 硬拉出大片空白洞，无历史目录时完全折叠不占位。
