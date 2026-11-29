# Claude Safe Lite（Windows & macOS 双平台安全客户端）

**Claude安全客户端（Claude Safe Lite）** 是一款支持 **Windows 10/11 (x64)** 与 **macOS (Apple Silicon M1~M4 / Intel 通用)** 的独立环境隔离、防风控对齐与 SOCKS5 安全代理链路守护桌面工具。

---

## 一、客户端下载与版本选型指引

请直接前往本仓库右侧或点击 **[👉 最新版 Releases 下载页面](https://github.com/jack13925019992-png/claude-safe-lite/releases/latest)** 下载对应操作系统的安装包：

| 操作系统 | 下载文件名称 | 适用人群与使用说明 |
| :--- | :--- | :--- |
| **Windows 10 / 11 (推荐安装版)** | `Claude-Safe-Lite_v*_Windows_x64_Setup.exe` | **推荐大多数用户**：双击按向导一键安装，自动创建桌面与开始菜单快捷方式 |
| **Windows 10 / 11 (免安装绿色版)** | `Claude-Safe-Lite_v*_Windows_x64_Portable.exe` | **单文件便携版**：无需安装、零外部 DLL 依赖，放入任意文件夹双击直接运行 |
| **Windows 10 / 11 (MSI 安装包)** | `Claude-Safe-Lite_v*_Windows_x64_Installer.msi` | Windows 标准 MSI 部署安装包 |
| **macOS (M 芯片 & Intel 通用)** | `Claude-Safe-Lite_v*_macOS_Universal.dmg` | **双架构二合一**：同时原生支持 Apple Silicon (M1/M2/M3/M4) 与 Intel Mac |

---

## 二、v2.1.0 核心安全特性与功能亮点

1. **一键净化环境 + 首次必做引导 + 老用户无感迁移**：
   - **数据物理分层**：严格分离「永久配置区（`config/`，存放激活授权、代理节点、设置、首次净化标记）」与「一次性隔离沙盒区（`sandbox/`，存放各节点独立隔离浏览器数据）」。执行净化时**绝不删除永久配置区**，**绝不触碰**任何日常浏览器（Chrome / Edge / Safari / 系统自带 Brave）配置目录。
   - **老用户无感迁移**：v2.0.0 老版本升级启动时自动迁移配置与历史沙盒并静默标记 `has_initial_purified = true`，不拦截日常使用；全新安装用户首次必做一次净化，完成后永久解锁启动按钮。
   - **防锁死分级清理**：清理前仅精准结束本软件拉起的沙盒 Brave 与官方 Claude 桌面端进程，等待文件锁释放后删除；默认清理当前节点沙盒与官方桌面端残余，可选清理全部节点沙盒或仅清理 Claude CLI 登录认证缓存（**严禁删除用户自定义规则与 `CLAUDE.md`**）。
2. **一键修复断网 + 防巡检冲突**：
   - 位于中部「代理环境五项安全检测」区「重新检测」左侧；当五项检测出现红灯阻断时自动高亮呼吸提醒。
   - 执行前安全暂停 45 秒后台巡检（避免 45 秒后改乱系统状态），同时保留本软件本地转发器服务不破坏；
   - **Windows（免管理员）** 重置用户级系统代理注册表 + WinInet `InternetSetOptionW` 立即生效 + `ipconfig /flushdns`；**macOS** 枚举活跃网络服务关闭 Web/SecureWeb/SOCKS/AutoProxy 代理开关并刷新 DNS 缓存（如需提权会弹出系统标准开机密码框）；
   - 重置完成后绕过代理直连回测国内基础网络连通性，连通即弹窗报喜微信与国内网页已恢复。
3. **Brave 强隔离锁死 + 零报毒半自动下载引导**：
   - 彻底移除 Chrome 降级逻辑，**强制仅使用 Brave 安全隔离浏览器**。
   - 已安装 Brave 时全程零打扰丝滑启动；未检测到时拦截启动并弹出引导框，自动识别操作系统与 CPU 架构（Windows x64/ARM64、macOS Apple Silicon/Intel）提供官方原版直链下载（不做静默下载安装，保证零报毒），装好后点击「装好了，重新检测」无需重启客户端直接放行。
   - 每次初始化与净化后自动写入 `Default/Preferences`：**全局永久禁止地理位置权限**（`geolocation=2`，静默拒绝不弹窗）、锁定 WebRTC 仅走代理通道（`disable_non_proxied_udp`）、屏蔽默认浏览器提示横幅，并配合 `--disable-quic`、`--host-resolver-rules` 与 `--test-type` 实现全链路防泄露。
4. **防封护栏与 Apple Dark Mode 全局视觉重塑**：
   - **内嵌「防封须知」弹窗**：随时查阅三大防封铁律（邮件验证优先用 6 位验证码或右键复制链接粘贴到本客户端 Brave 地址栏；删除日常浏览器 Claude 书签；换号/被封前务必先点一键净化并更换干净独立 IP）。
   - **高危强制启动二次确认** + **底部状态栏一键复制 `***` 脱敏诊断信息**（自动汇总系统架构、客户端版本、Brave 状态、五项检测结果与最近错误码，严格脱敏代理密码与完整授权码）。
   - 按照 macOS Dark Mode 三层深色材质（`#0B0D11` → `#14171F` → `#1C202B`）、8px 栅格与语义微着色图标体系全面重塑。
5. **出口时区/语言自动对齐、多账号环境隔离、托盘常驻与开机自启**：
   - 依据出口 IP 国家自动对齐 `TZ` 时区与 `en-US` 语言；支持右上角一键新建并切换多账号独立沙盒环境；关闭窗口隐藏驻留系统托盘保持 `127.0.0.1:12223` 转发，支持免管理员弹窗开机自启及 45 秒后台巡检泄露熔断。

---

## 三、快速安装与首次使用指引（Windows & macOS）

### 💻 Windows 用户安装与使用说明

```text
💻 Claude安全客户端（Windows 版）安装与启动说明

1. 前往 Releases 下载安装包（推荐下载 Setup.exe 安装版，或下载 Portable.exe 免安装绿色版直接双击运行）。

2. 首次打开解除微软安全提示（仅第一次运行需要）：
   若弹出蓝色窗口提示“Windows 已保护你的电脑（Microsoft Defender SmartScreen 已阻止启动未识别的应用）”：
   ① 点击弹窗文字下方的【更多信息】（带下划线的小字）；
   ② 点击窗口右下角新出现的【仍要运行】按钮，即可正常安装并进入软件。

3. 登录与首次必做净化：
   ① 依次填写您的【姓名 + 手机号 + 授权码】以及 SOCKS5 代理信息，点击【校验并进入客户端】；
   ② 新装用户首次启动前，点击左下角【第一步：一键净化环境（首次必做）】清理残余痕迹并锁定 Brave 隐私策略；
   ③ 待五盏安全检测灯通过后，点击【启动安全浏览器访问 Claude】即可（若未安装 Brave 将自动弹出官方原版引导）。
   ④ 如遇到微信断连或国内网页打不开，点击中部【一键修复断网】即可免管理员密码快速恢复。
```

### 🍎 macOS 用户安装与使用说明（M 系列芯片与 Intel 通用）

```text
🍎 Claude安全客户端（Mac 版 · M芯片与Intel通用）安装与启动说明

1. 双击下载的 .dmg 安装包，在弹出的窗口中将【Claude Safe Lite】图标拖拽到右侧【Applications（应用程序）】文件夹内。

2. 首次打开解除苹果系统拦截（仅第一次打开需要，之后直接双击秒开）：
   ① 打开【应用程序】文件夹，双击 Claude Safe Lite，若弹出“无法验证开发者”提示，先点击【完成】或【取消】关闭弹窗；
   ② 打开苹果电脑【系统设置】→ 左侧点击【隐私与安全性】；
   ③ 拉到页面最底部，找到“已阻止使用 Claude Safe Lite”，点击右侧【仍要打开】，输入电脑开机密码或指纹即可放行。

   （注：如遇个别系统直接提示“软件已损坏，无法打开”，请打开电脑自带的【终端 / Terminal】，复制粘贴以下一整行命令按回车，输入开机密码后回车即可一键永久解除：
   sudo xattr -rd com.apple.quarantine "/Applications/Claude Safe Lite.app" ）

3. 使用与系统授权说明：
   ① 进入软件后填写授权与 SOCKS5 代理信息；新装用户请先完成【第一步：一键净化环境（首次必做）】；
   ② 若系统尚未安装 Brave，点击启动后会弹出官方架构直链下载引导，装好点【装好了，重新检测】免重启直接放行；
   ③ 若点击中部【一键修复断网】，macOS 可能会弹出标准系统授权窗口，输入一次 Mac 开机密码即可关闭全部系统级代理并刷新 DNS 缓存。
```

---

## 四、开发者维护与云端自动打包说明

本项目已配置 GitHub Actions 双端自动构建流水线（[`.github/workflows/release.yml`](.github/workflows/release.yml)），支持在推送 `v*` 版本标签或网页端手动触发 `Run workflow` 时自动编译 Windows + macOS 安装包并发布/更新至 GitHub Releases：

1. **推送代码更新到主分支**：
   ```powershell
   git add .
   git commit -m "feat: 更新客户端功能与说明文档"
   git push origin main
   ```
2. **打标签触发云端双端自动打包发布新版本**：
   ```powershell
   git tag -a v2.1.0 -m "Claude Safe Lite v2.1.0"
   git push origin v2.1.0
   ```

更多版本发布记录请参阅 [`docs/`](docs/) 目录。
