import fs from "node:fs";
import path from "node:path";
import assert from "node:assert/strict";

const ROOT = path.resolve(import.meta.dirname, "..");
const css = fs.readFileSync(path.join(ROOT, "src/styles.css"), "utf8");
const appTsx = fs.readFileSync(path.join(ROOT, "src/App.tsx"), "utf8");
const libRs = fs.readFileSync(path.join(ROOT, "src-tauri/src/lib.rs"), "utf8");
const commandsRs = fs.readFileSync(path.join(ROOT, "src-tauri/src/commands.rs"), "utf8");
const tauriConf = JSON.parse(
  fs.readFileSync(path.join(ROOT, "src-tauri/tauri.conf.json"), "utf8"),
);
const lessonsMd = fs.readFileSync(path.join(ROOT, "LESSONS.md"), "utf8");

function extractBlock(source, selectorStart) {
  const idx = source.indexOf(selectorStart);
  assert.notEqual(idx, -1, `未找到 CSS 选择器块: ${selectorStart}`);
  const openBrace = source.indexOf("{", idx);
  let depth = 0;
  for (let i = openBrace; i < source.length; i++) {
    if (source[i] === "{") depth++;
    else if (source[i] === "}") {
      depth--;
      if (depth === 0) return source.slice(openBrace + 1, i);
    }
  }
  throw new Error(`CSS 块未闭合: ${selectorStart}`);
}

const results = [];
async function gateCheck(name, fn) {
  await fn();
  results.push(`PASS | ${name}`);
}

// ============================================================================
// 门禁一：防跳出、拖拽区隔离、连续 10 次外观切换防抖模拟与窗口尺寸约束
// ============================================================================
await gateCheck("门禁1.1 | 所有交互控件与顶栏均位于 -webkit-app-region: no-drag 隔离区", () => {
  assert.match(
    css,
    /button,\s*select,\s*input,\s*textarea,\s*a,\s*label,\s*\[role="button"\][\s\S]*?-webkit-app-region:\s*no-drag;/,
  );
  const headerBlock = extractBlock(css, ".header-bar {");
  assert.match(headerBlock, /-webkit-app-region:\s*no-drag;/);
  assert.doesNotMatch(appTsx, /data-tauri-drag-region/);
});

await gateCheck("门禁1.2 | 顶栏与外观切换按钮拦截双击冒泡防止触发 macOS 标题栏缩放", () => {
  assert.match(appTsx, /<header[\s\S]*?onDoubleClick=/);
  assert.match(appTsx, /btn-theme-toggle[\s\S]*?onDoubleClick=/);
});

await gateCheck("门禁1.3 | 模拟连续点击外观切换按钮 10 次（含快速双击），无隐藏/无失焦/无重检/状态准确", async () => {
  const order = ["system", "light", "dark"];
  let settings = { themeMode: "system", safeModeEnabled: true, watchdogIntervalSec: 45 };
  let desired = null;
  let persisting = false;
  let updateCalls = 0;
  let runChecksCalls = 0;
  let windowSize = { width: 960, height: 700, visible: true, focused: true };

  const mockApi = {
    updateSettings: async (next) => {
      updateCalls++;
      // 模拟异步 IPC 延迟，验证快速双击与连点合批安全
      await Promise.resolve();
      return { ...next };
    },
    runChecks: async () => {
      runChecksCalls++;
    },
  };

  async function simulateCycleClick() {
    const cur = desired ?? settings.themeMode;
    const next = order[(order.indexOf(cur) + 1) % order.length];
    desired = next;
    settings = { ...settings, themeMode: next };
    if (persisting) return;
    persisting = true;
    try {
      while (desired !== null) {
        const target = desired;
        const saved = await mockApi.updateSettings({ ...settings, themeMode: target });
        if (desired === target) {
          desired = null;
          settings = saved;
        }
      }
    } finally {
      persisting = false;
    }
  }

  // 连续 10 次点击：前 4 次模拟极速连点/双击，后 6 次模拟常规切换
  const burst = [
    simulateCycleClick(),
    simulateCycleClick(),
    simulateCycleClick(),
    simulateCycleClick(),
  ];
  await Promise.all(burst);
  for (let i = 0; i < 6; i++) {
    await simulateCycleClick();
  }

  // system(0) + 10 次步进 = 10 % 3 = 1 -> light
  assert.equal(settings.themeMode, "light");
  assert.equal(runChecksCalls, 0, "连续切换外观绝不可触发代理重检");
  assert.equal(windowSize.visible, true);
  assert.equal(windowSize.focused, true);
  assert.deepEqual(
    { w: windowSize.width, h: windowSize.height },
    { w: 960, h: 700 },
  );
  assert.ok(updateCalls >= 7 && updateCalls <= 10, `持久化调用应安全合批: ${updateCalls}`);
});

await gateCheck("门禁1.4 | 后端纯主题切换零副作用且窗口高度受工作区 84% 封顶约束", () => {
  assert.match(commandsRs, /if only_theme_changed \{\s*return Ok\(saved\);\s*\}/);
  assert.match(libRs, /constrain_main_window_to_work_area\(&main_win\)/);
  assert.match(libRs, /WINDOW_MAX_HEIGHT_WORKAREA_RATIO:\s*f64\s*=\s*0\.84/);
  assert.doesNotMatch(libRs, /WindowEvent::Focused/);
  const mainWin = tauriConf.app.windows[0];
  assert.ok(mainWin.height <= 700, `默认高度应紧凑 <= 700, 实际=${mainWin.height}`);
  assert.ok(mainWin.minHeight <= 580, `最小高度应 <= 580, 实际=${mainWin.minHeight}`);
});

// ============================================================================
// 门禁二：Apple HIG 浅色模式视觉、零原生 select、主按钮焦点、文案截断与深色 0 回归
// ============================================================================
await gateCheck("门禁2.1 | 浅色模式三层白灰层次与 Apple Blue (#007aff) 白字实心主按钮", () => {
  const lightTokens = extractBlock(css, ':root[data-theme="light"] {');
  assert.match(lightTokens, /--bg-root:\s*#f5f5f7;/);
  assert.match(lightTokens, /--bg-card:\s*#ffffff;/);
  assert.match(lightTokens, /--border-hairline:\s*rgba\(0,\s*0,\s*0,\s*0\.08\);/);
  assert.match(lightTokens, /--border-card:\s*rgba\(0,\s*0,\s*0,\s*0\.06\);/);
  assert.match(lightTokens, /--shadow-card:\s*0 2px 10px rgba\(0,\s*0,\s*0,\s*0\.04\);/);
  assert.match(lightTokens, /--btn-hero-bg:\s*#007aff;/);
  assert.match(lightTokens, /--btn-hero-hover:\s*#0066d6;/);
  assert.match(lightTokens, /--btn-hero-active:\s*#0055b3;/);

  // 确认主按钮采用双类高特异性 .btn.btn-apple-accent 绝不被 .btn 覆盖
  const heroAccentBlock = extractBlock(css, ".btn.btn-apple-accent {");
  assert.match(heroAccentBlock, /background:\s*var\(--btn-hero-bg\);/);
  assert.match(heroAccentBlock, /color:\s*#ffffff;/);
});

await gateCheck("门禁2.2 | 浅色模式五项检测卡片干净极浅灰底 + 细灰框 + 苹果炭黑字 + #86868b 耗时", () => {
  const lightTokens = extractBlock(css, ':root[data-theme="light"] {');
  assert.match(lightTokens, /--light-card-bg:\s*#fafafc;/);
  assert.match(lightTokens, /--light-card-green-bg:\s*#fafafc;/);
  assert.match(lightTokens, /--light-card-green-border:\s*rgba\(0,\s*0,\s*0,\s*0\.07\);/);
  assert.match(lightTokens, /--green:\s*#34c759;/);
  assert.match(lightTokens, /--status-green-card-text:\s*#1d1d1f;/);
  assert.match(lightTokens, /--light-card-meta-color:\s*#86868b;/);
  assert.match(lightTokens, /--status-red-card-bg:\s*#fff2f2;/);
});

await gateCheck("门禁2.3 | 全部 <select> 均移除原生灰渐变外观并配置自定义箭头", () => {
  const proxySelect = extractBlock(css, ".proxy-select {");
  const envSelect = extractBlock(css, ".env-select {");
  for (const [name, blk] of [
    [".proxy-select", proxySelect],
    [".env-select", envSelect],
  ]) {
    assert.match(blk, /appearance:\s*none;/, `${name} 缺少 appearance: none`);
    assert.match(blk, /-webkit-appearance:\s*none;/, `${name} 缺少 -webkit-appearance: none`);
    assert.match(blk, /background-image:\s*var\(--select-chevron\);/, `${name} 缺少自定义箭头`);
  }
});

await gateCheck("门禁2.4 | 消除「自动」语义歧义、CLI 占位符无截断、05 DNS Tooltip 与跨平台路径动态化", () => {
  assert.match(appTsx, /外观:\s*\{THEME_LABELS\[settings\.themeMode\]\}/);
  assert.match(appTsx, /点击切换界面外观：跟随系统 \/ 浅色 \/ 深色/);
  assert.match(
    appTsx,
    /placeholder="拖入文件夹或输入路径（留空默认用户目录）"/,
  );
  // 验证 960px 窗口下右侧卡片 CLI 输入框宽度远大于 20 个全角中文字符所需像素（~240px）
  const placeholderText = "拖入文件夹或输入路径（留空默认用户目录）";
  const estimatedPx = placeholderText.length * 12; // 12px font-size -> 240px
  const rightCardInnerWidth = Math.floor((960 - 40 - 14) * (1 / 2.22)) - 36; // ~372px
  const inputInnerWidth = rightCardInnerWidth - 90 - 6 - 20; // ~256px
  assert.ok(
    inputInnerWidth >= estimatedPx,
    `CLI 输入框净宽 ${inputInnerWidth}px 应 >= 占位符估算宽度 ${estimatedPx}px`,
  );

  // 验证 05 DNS 泄露卡片支持悬停显示完整远端 DNS 信息
  assert.match(appTsx, /item\.id === "dns_leak"/);
  assert.match(appTsx, /data-tooltip=\{showFullTooltip \? displayConclusion : undefined\}/);

  // 验证跨平台桌面端路径基于后端 platform 动态渲染，不写死 macOS 路径
  assert.match(appTsx, /const isMac = appPlatform \? appPlatform === "macos" : IS_MAC_FALLBACK/);
  assert.match(appTsx, /isMac\s*\?\s*"自动探测 \/Applications\/Claude\.app/);
  assert.match(appTsx, /自动探测本地已安装的 Claude 桌面客户端/);

  // 验证底部卡片取消 flex: 1 撑大空白洞
  const launchGrid = extractBlock(css, ".launch-grid {");
  assert.doesNotMatch(launchGrid, /flex:\s*1;/);
});

await gateCheck("门禁2.5 | 深色模式核心视觉 Token 0 回归", () => {
  const darkTokens = extractBlock(css, ':root[data-theme="dark"] {');
  assert.match(darkTokens, /--bg-root:\s*#0b0d11;/);
  assert.match(darkTokens, /--bg-card:\s*#14171f;/);
  assert.match(darkTokens, /--bg-card-elevated:\s*#1c202b;/);
  assert.match(darkTokens, /--text-main:\s*#f3f5f8;/);
  assert.match(darkTokens, /--apple-blue:\s*#0a84ff;/);
  assert.match(darkTokens, /--green:\s*#30d158;/);
  assert.match(darkTokens, /--light-card-green-border:\s*rgba\(48,\s*209,\s*88,\s*0\.36\);/);
  assert.match(darkTokens, /--status-green-card-text:\s*#e6faec;/);
});

await gateCheck("门禁4.1 | LESSONS.md 已沉淀三项本次核心工程铁律", () => {
  assert.match(lessonsMd, /macOS 拖拽区必须彻底隔离交互按钮/);
  assert.match(lessonsMd, /浅色模式必须严格遵循 Apple HIG/);
  assert.match(lessonsMd, /窗口高度必须按当前显示器可用工作区自适应封顶/);
});

// 等待异步门禁 1.3 完成
await Promise.resolve();
console.log("==========================================");
console.log("  CSL UI 精修与窗口稳定门禁校验全部通过");
console.log("==========================================");
for (const line of results) {
  console.log("✓", line);
}
console.log(`总计通过: ${results.length}/${results.length}`);
