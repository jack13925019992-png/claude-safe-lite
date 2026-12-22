import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, events, normalizeError } from "./api";
import { ErrorBanner } from "./components/ErrorBanner";
import { formatProxyOptionLabel } from "./utils/proxyFormat";
import {
  applyDocumentTheme,
  detectSystemPrefersDark,
} from "./utils/theme";
import {
  AlertTriangleIcon,
  ArrowUpRightIcon,
  AutoThemeIcon,
  BookShieldIcon,
  CheckIcon,
  ChevronDownIcon,
  CopyIcon,
  DownloadIcon,
  FileTextIcon,
  FolderOpenIcon,
  GlobeShieldIcon,
  KeyIcon,
  MonitorIcon,
  MoonIcon,
  PowerIcon,
  RefreshIcon,
  ServerIcon,
  SettingsIcon,
  ShieldIcon,
  SparklesIcon,
  SunIcon,
  TerminalIcon,
  WifiWrenchIcon,
  XIcon,
} from "./components/Icons";
import { LicenseGateView } from "./components/LicenseGateView";
import {
  AntiBanGuideModal,
  BraveGuideModal,
  CountrySwitchModal,
  CreateBrowserEnvModal,
  LogViewerModal,
  NetworkRepairModal,
  ProxyManagerModal,
  PurifyEnvModal,
  RiskConfirmModal,
  SettingsModal,
  WatchdogAlertModal,
  WindowCloseProtectionModal,
} from "./components/Modals";
import type {
  AppSettings,
  BraveDetectionStatus,
  BraveDownloadInfo,
  BrowserLifecycleState,
  BrowserProfileEnv,
  CheckItemResult,
  CheckReport,
  CircuitBreakerSnapshot,
  CountrySwitchPrompt,
  ForwarderStateSnapshot,
  HumanizedError,
  LicenseStatusView,
  LightStatus,
  NetworkRepairResult,
  ProxyView,
  PurifySummary,
  RecentWorkdirItem,
  ThemeMode,
  UpdateCheckOutcome,
  WatchdogAlertPayload,
} from "./types";

const IS_MAC_FALLBACK =
  typeof navigator !== "undefined" &&
  /Mac|iPod|iPhone|iPad/i.test(navigator.userAgent);

const THEME_LABELS: Record<ThemeMode, string> = {
  system: "自动",
  light: "浅色",
  dark: "深色",
};

const THEME_FULL_LABELS: Record<ThemeMode, string> = {
  system: "跟随系统",
  light: "浅色",
  dark: "深色",
};

const DEFAULT_FIVE_ITEMS: CheckItemResult[] = [
  {
    index: 1,
    id: "proxy_connection",
    title: "代理连接",
    critical: true,
    status: "pending",
    summary: "待检测",
    error: null,
    latencyMs: null,
  },
  {
    index: 2,
    id: "exit_ip_country",
    title: "出口IP国家",
    critical: true,
    status: "pending",
    summary: "待检测",
    error: null,
    latencyMs: null,
  },
  {
    index: 3,
    id: "ip_risk_score",
    title: "IP风险评分",
    critical: false,
    status: "pending",
    summary: "待检测",
    error: null,
    latencyMs: null,
  },
  {
    index: 4,
    id: "claude_access",
    title: "Claude可访问",
    critical: true,
    status: "pending",
    summary: "待检测",
    error: null,
    latencyMs: null,
  },
  {
    index: 5,
    id: "dns_leak",
    title: "DNS泄露",
    critical: false,
    status: "pending",
    summary: "待检测",
    error: null,
    latencyMs: null,
  },
];

function statusLabelText(st: LightStatus): string {
  switch (st) {
    case "green":
      return "正常通过";
    case "yellow":
      return "风险提示";
    case "red":
      return "阻断失败";
    case "checking":
      return "检测中";
    case "pending":
    default:
      return "待检测";
  }
}

export default function App() {
  const [bootLoaded, setBootLoaded] = useState(false);
  const [license, setLicense] = useState<LicenseStatusView>({
    authorized: false,
    machineCode: "读取中...",
    holderName: null,
    holderPhone: null,
    isPermanent: false,
    expiresAt: null,
    daysRemaining: null,
    machineBound: false,
    expiredMessage: null,
  });
  const [appVersion, setAppVersion] = useState("2.2.0");
  const [appPlatform, setAppPlatform] = useState<string | null>(null);
  const isMac = appPlatform ? appPlatform === "macos" : IS_MAC_FALLBACK;
  const [proxies, setProxies] = useState<ProxyView[]>([]);
  const [activeProxyId, setActiveProxyId] = useState<string | null>(null);
  const [settings, setSettings] = useState<AppSettings>({
    customBrowserPath: null,
    safeModeEnabled: true,
    watchdogIntervalSec: 45,
    autoStartEnabled: false,
    themeMode: "system",
    closeToTray: true,
  });
  const [previewThemeMode, setPreviewThemeMode] = useState<ThemeMode | null>(
    null,
  );
  const [systemIsDark, setSystemIsDark] = useState<boolean>(() =>
    detectSystemPrefersDark(),
  );
  const [hasInitialPurified, setHasInitialPurified] = useState<boolean>(true);
  const [braveStatus, setBraveStatus] = useState<BraveDetectionStatus | null>(
    null,
  );
  const [braveInlineBusy, setBraveInlineBusy] = useState<
    "pick" | "recheck" | null
  >(null);
  const [browserEnvs, setBrowserEnvs] = useState<BrowserProfileEnv[]>([
    { id: "default", name: "默认环境" },
  ]);
  const [activeBrowserEnvId, setActiveBrowserEnvId] =
    useState<string>("default");
  const [recentCliWorkdirs, setRecentCliWorkdirs] = useState<
    RecentWorkdirItem[]
  >([]);
  const [showRecentDirs, setShowRecentDirs] = useState(false);
  const [isCliDragging, setIsCliDragging] = useState(false);
  const [latestUpdate, setLatestUpdate] = useState<UpdateCheckOutcome | null>(
    null,
  );
  const [browserState, setBrowserState] =
    useState<BrowserLifecycleState>("idle");
  const [runningProxyId, setRunningProxyId] = useState<string | null>(null);
  const [forwarderState, setForwarderState] = useState<ForwarderStateSnapshot>({
    status: "stopped",
  });
  const [circuitBreaker, setCircuitBreaker] = useState<CircuitBreakerSnapshot>({
    locked: false,
    reason: null,
    tripKind: null,
    triggeredAt: null,
    lastCheckAt: null,
    monitoringActive: false,
  });

  const [report, setReport] = useState<CheckReport | null>(null);
  const [checking, setChecking] = useState(false);
  const [launchingBrowser, setLaunchingBrowser] = useState(false);
  const [switchingContext, setSwitchingContext] = useState(false);
  const [profileLockBusy, setProfileLockBusy] = useState<
    "focus" | "restart" | null
  >(null);
  const [topError, setTopError] = useState<HumanizedError | null>(null);
  const [envChangeNotice, setEnvChangeNotice] = useState<string | null>(null);
  const [toastMessage, setToastMessage] = useState<string | null>(null);
  const [backupRecoveredNotice, setBackupRecoveredNotice] = useState(false);
  const [diagCopied, setDiagCopied] = useState(false);

  // CLI 工作目录可选输入
  const [cliWorkdir, setCliWorkdir] = useState("");
  const [toolBusy, setToolBusy] = useState<"cli" | "desktop" | null>(null);

  // 弹窗状态
  const [proxyModalMode, setProxyModalMode] = useState<
    "closed" | "list" | "create"
  >("closed");
  const [showLogModal, setShowLogModal] = useState(false);
  const [showPurifyModal, setShowPurifyModal] = useState(false);
  const [showRepairModal, setShowRepairModal] = useState(false);
  const [showAntiBanModal, setShowAntiBanModal] = useState(false);
  const [braveGuideInfo, setBraveGuideInfo] =
    useState<BraveDownloadInfo | null>(null);
  const [showSettingsModal, setShowSettingsModal] = useState(false);
  const [showCreateEnvModal, setShowCreateEnvModal] = useState(false);
  const [closeProtectSource, setCloseProtectSource] = useState<
    "window_close" | "tray_exit" | null
  >(null);
  const [activeWatchdogAlert, setActiveWatchdogAlert] =
    useState<WatchdogAlertPayload | null>(null);
  const [riskModalState, setRiskModalState] = useState<{
    mode: "non_critical_warn" | "force_bypass";
    warnings: CheckItemResult[];
  } | null>(null);
  const [countrySwitchState, setCountrySwitchState] = useState<{
    prompt: CountrySwitchPrompt;
    force: boolean;
    allowWarnings?: boolean;
  } | null>(null);

  // 底部巡检秒数计时显示
  const [lastCheckEpochMs, setLastCheckEpochMs] = useState<number | null>(null);
  const [nowEpochMs, setNowEpochMs] = useState<number>(() => Date.now());
  const didBootRef = useRef(false);
  const settingsRef = useRef<AppSettings>(settings);
  const themeDesiredRef = useRef<ThemeMode | null>(null);
  const themePersistingRef = useRef(false);

  useEffect(() => {
    settingsRef.current = settings;
  }, [settings]);

  const showToast = useCallback((msg: string) => {
    setToastMessage(msg);
    setTimeout(() => {
      setToastMessage((cur) => (cur === msg ? null : cur));
    }, 3800);
  }, []);

  const triggerChecks = useCallback(async () => {
    setChecking(true);
    setTopError(null);
    try {
      const rep = await api.runChecks();
      setReport(rep);
    } catch (err) {
      const norm = normalizeError(err);
      if (norm.code !== "CHECK_CANCELLED") {
        setTopError(norm);
      }
    } finally {
      setChecking(false);
    }
  }, []);

  const refreshFullState = useCallback(async () => {
    const st = await api.getAppState();
    setAppVersion(st.appVersion || "2.1.0");
    if (st.platform) {
      setAppPlatform(st.platform);
    }
    setLicense(st.license);
    setProxies(st.proxies);
    setActiveProxyId(st.activeProxyId);
    setSettings(st.settings);
    setSystemIsDark(st.systemIsDark);
    setHasInitialPurified(st.hasInitialPurified);
    setBraveStatus(st.braveStatus);
    setBrowserEnvs(st.browserEnvs);
    setActiveBrowserEnvId(st.activeBrowserEnvId);
    setRecentCliWorkdirs(st.recentCliWorkdirs ?? []);
    if (st.latestUpdate) {
      setLatestUpdate(st.latestUpdate);
    }
    setBrowserState(st.browserState);
    setRunningProxyId(st.runningProxyId);
    setForwarderState(st.forwarderState);
    setCircuitBreaker(st.circuitBreaker);
    if (st.latestReport) {
      setReport(st.latestReport);
    }
    if (st.recoveredFromBackup) {
      setBackupRecoveredNotice(true);
    }
    return st;
  }, []);

  // 实时同步外观主题（跟随系统 / 浅色 / 深色）与系统深浅切换监听
  useEffect(() => {
    const activeMode = previewThemeMode ?? settings.themeMode;
    applyDocumentTheme(activeMode, systemIsDark);
  }, [previewThemeMode, settings.themeMode, systemIsDark]);

  useEffect(() => {
    if (typeof window === "undefined" || !window.matchMedia) return;
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const onMediaChange = (e: MediaQueryListEvent) => {
      setSystemIsDark(e.matches);
    };
    mq.addEventListener("change", onMediaChange);
    return () => mq.removeEventListener("change", onMediaChange);
  }, []);

  // 初始化订阅后端实时事件与首屏状态加载
  useEffect(() => {
    const unlisteners: Array<() => void> = [];

    const setup = async () => {
      unlisteners.push(
        await events.onCheckProgress((rep) => {
          setReport(rep);
          setChecking(rep.isRunning);
        }),
      );
      unlisteners.push(
        await events.onBrowserState((st) => {
          setBrowserState(st);
          if (st === "idle" || st === "exited") {
            setRunningProxyId(null);
          } else if (st === "running") {
            void api.getAppState().then((full) => {
              setRunningProxyId(full.runningProxyId);
            });
          }
        }),
      );
      unlisteners.push(
        await events.onForwarderState((snap) => {
          setForwarderState(snap);
        }),
      );
      unlisteners.push(
        await events.onCircuitBreakerState((cb) => {
          setCircuitBreaker(cb);
          if (cb.lastCheckAt) {
            setLastCheckEpochMs(Date.now());
          }
        }),
      );
      unlisteners.push(
        await events.onWatchdogAlert((alert) => {
          setActiveWatchdogAlert(alert);
        }),
      );
      unlisteners.push(
        await events.onWindowCloseRequested(() => {
          setCloseProtectSource("window_close");
        }),
      );
      unlisteners.push(
        await events.onTrayExitRequested(() => {
          setCloseProtectSource("tray_exit");
        }),
      );
      unlisteners.push(
        await events.onLicenseState((lic) => {
          setLicense(lic);
        }),
      );
      unlisteners.push(
        await events.onSystemThemeChanged((theme) => {
          setSystemIsDark(theme === "dark");
        }),
      );
      unlisteners.push(
        await events.onUpdateAvailable((outcome) => {
          setLatestUpdate(outcome);
        }),
      );
      unlisteners.push(
        await events.onCliDragHover(() => {
          setIsCliDragging(true);
        }),
      );
      unlisteners.push(
        await events.onCliDragLeave(() => {
          setIsCliDragging(false);
        }),
      );
      unlisteners.push(
        await events.onCliDragDrop((payload) => {
          setIsCliDragging(false);
          setCliWorkdir(payload.resolvedDir);
          setShowRecentDirs(false);
          showToast(
            payload.wasFile
              ? "已自动提取拖入文件的父目录作为 CLI 工作目录"
              : "已填入拖入的文件夹作为 CLI 工作目录",
          );
        }),
      );
      unlisteners.push(
        await events.onTrayAction((action) => {
          if (action === "repair-network") {
            setShowRepairModal(true);
          } else if (action === "launch-browser") {
            trayActionLaunchRef.current?.("browser");
          } else if (action === "launch-cli") {
            trayActionLaunchRef.current?.("cli");
          }
        }),
      );

      const initialState = await refreshFullState();
      setBootLoaded(true);
      if (
        !didBootRef.current &&
        initialState.license.authorized &&
        initialState.activeProxyId &&
        initialState.proxies.length > 0
      ) {
        didBootRef.current = true;
        void triggerChecks();
      } else {
        didBootRef.current = true;
      }
    };

    void setup();

    const timer = window.setInterval(() => {
      setNowEpochMs(Date.now());
    }, 1000);

    return () => {
      window.clearInterval(timer);
      unlisteners.forEach((fn) => fn());
    };
  }, [refreshFullState, triggerChecks, showToast]);

  const trayActionLaunchRef = useRef<((kind: "browser" | "cli") => void) | null>(
    null,
  );

  const activeProxy = useMemo(
    () => proxies.find((p) => p.id === activeProxyId) ?? null,
    [proxies, activeProxyId],
  );

  // 当前激活代理匹配的检测报告
  const matchedReport = useMemo(() => {
    if (!report || !activeProxyId) return null;
    return report.proxyId === activeProxyId ? report : null;
  }, [report, activeProxyId]);

  const displayItems = matchedReport?.items ?? DEFAULT_FIVE_ITEMS;

  // 是否已知当前激活代理的关键项（01、02、04）存在红灯失败
  const hasKnownCriticalRed = useMemo(() => {
    if (!matchedReport || matchedReport.isRunning) return false;
    return matchedReport.items.some(
      (item) => item.critical && item.status === "red",
    );
  }, [matchedReport]);

  // 任一项失败变红（含非关键项红灯或熔断锁定），驱动「一键修复断网」智能动态高亮
  const hasAnyFailureRed = useMemo(() => {
    if (circuitBreaker.locked) return true;
    if (!matchedReport || matchedReport.isRunning) return false;
    return matchedReport.items.some((item) => item.status === "red");
  }, [matchedReport, circuitBreaker.locked]);

  // 收集当前报告中出现错误/警告的检测项，集中在五盏灯下方展示友好报错与折叠详情
  const itemIssues = useMemo(
    () =>
      displayItems.filter(
        (i) => (i.status === "red" || i.status === "yellow") && i.error,
      ),
    [displayItems],
  );

  const openBraveGuideModal = async () => {
    if (braveStatus?.downloadInfo) {
      setBraveGuideInfo(braveStatus.downloadInfo);
      return;
    }
    try {
      const info = await api.getBraveDownloadInfo();
      setBraveGuideInfo(info);
    } catch {
      setBraveGuideInfo({
        osLabel: isMac ? "macOS" : "Windows",
        archLabel: "x64",
        platformLabel: isMac ? "macOS" : "Windows 64位",
        downloadUrl: "https://brave.com/download/",
        fallbackUrl: "https://brave.com/download/",
      });
    }
  };

  const globalOpBusy =
    launchingBrowser || switchingContext || profileLockBusy !== null;

  const handleQuickSwitchProxy = async (newId: string) => {
    if (!newId || newId === activeProxyId || globalOpBusy) return;
    setSwitchingContext(true);
    setTopError(null);
    setEnvChangeNotice(null);
    try {
      await api.setActiveProxy(newId);
      setActiveProxyId(newId);
      setReport(null);
      await triggerChecks();
    } catch (err) {
      setTopError(normalizeError(err));
    } finally {
      setSwitchingContext(false);
    }
  };

  const handleToggleSafeMode = async (enabled: boolean) => {
    setTopError(null);
    try {
      const saved = await api.updateSettings({
        ...settings,
        safeModeEnabled: enabled,
      });
      setSettings(saved);
      showToast(
        enabled
          ? "已开启安全模式（泄露与掉线自动熔断保护）"
          : "已关闭安全模式（浏览器运行期间将不执行自动熔断）",
      );
    } catch (err) {
      setTopError(normalizeError(err));
    }
  };

  const handleCycleThemeMode = async () => {
    const order: ThemeMode[] = ["system", "light", "dark"];
    const currentMode = themeDesiredRef.current ?? settingsRef.current.themeMode;
    const nextMode =
      order[(order.indexOf(currentMode) + 1) % order.length];

    // 乐观更新：连点/双击即时切换外观，零阻塞、不重跑代理检测、不重建或失焦窗口
    themeDesiredRef.current = nextMode;
    setSettings((prev) => ({ ...prev, themeMode: nextMode }));
    setTopError(null);
    showToast(`已切换界面外观：${THEME_FULL_LABELS[nextMode]}`);

    // 串行合批持久化，防止高频连点并发写配置竞态
    if (themePersistingRef.current) {
      return;
    }
    themePersistingRef.current = true;
    try {
      while (themeDesiredRef.current !== null) {
        const targetMode: ThemeMode = themeDesiredRef.current;
        const saved = await api.updateSettings({
          ...settingsRef.current,
          themeMode: targetMode,
        });
        // 若用户在持久化期间未再次点击，则同步落盘结果并结束循环
        if (themeDesiredRef.current === targetMode) {
          themeDesiredRef.current = null;
          setSettings(saved);
        }
      }
    } catch (err) {
      themeDesiredRef.current = null;
      setTopError(normalizeError(err));
    } finally {
      themePersistingRef.current = false;
    }
  };

  const handleSwitchBrowserEnv = async (envId: string) => {
    if (!envId || envId === activeBrowserEnvId || globalOpBusy) return;
    setSwitchingContext(true);
    setTopError(null);
    try {
      const res = await api.setActiveBrowserEnv(envId);
      setBrowserEnvs(res.browserEnvs);
      setActiveBrowserEnvId(res.activeBrowserEnvId);
      const envName =
        res.browserEnvs.find((e) => e.id === res.activeBrowserEnvId)?.name ??
        "默认环境";
      showToast(`已切换至独立浏览器环境：${envName}`);
    } catch (err) {
      setTopError(normalizeError(err));
    } finally {
      setSwitchingContext(false);
    }
  };

  const applyLaunchOutcome = async (
    outcome: Awaited<ReturnType<typeof api.launchBrowser>>,
    launchCtx: { force: boolean; allowWarnings?: boolean } = { force: false },
  ) => {
    if (outcome.outcome === "launched") {
      const bName =
        outcome.browser.kind === "custom" ? "Brave (自定义路径)" : "Brave";
      const curEnvName =
        browserEnvs.find((e) => e.id === activeBrowserEnvId)?.name ??
        "默认环境";
      if (outcome.envNotice) {
        setEnvChangeNotice(outcome.envNotice);
      }
      showToast(
        outcome.recoveredExisting
          ? `已无感唤起 ${bName} · ${curEnvName} 已有安全浏览器窗口（127.0.0.1:${outcome.forwarderPort}）`
          : `已安全启动 ${bName} · ${curEnvName}（本地转发端口 127.0.0.1:${outcome.forwarderPort}）`,
      );
      await refreshFullState();
    } else if (outcome.outcome === "braveMissing") {
      setBraveGuideInfo(outcome.downloadInfo);
    } else if (outcome.outcome === "needsWarningConfirm") {
      setReport(outcome.report);
      setRiskModalState({
        mode: "non_critical_warn",
        warnings: outcome.warnings,
      });
    } else if (outcome.outcome === "needsCountrySwitchConfirm") {
      if (outcome.report) setReport(outcome.report);
      setCountrySwitchState({
        prompt: outcome.prompt,
        force: launchCtx.force,
        allowWarnings: launchCtx.allowWarnings,
      });
    } else if (outcome.outcome === "blocked") {
      if (outcome.report) setReport(outcome.report);
      setTopError(outcome.reason);
    }
  };

  const executeLaunchBrowser = async (
    force: boolean,
    allowWarnings?: boolean,
    allowCountrySwitch?: boolean,
  ) => {
    if (globalOpBusy) return;
    // 若未完成首次净化，先拦截并弹出首次必做净化窗
    if (!hasInitialPurified) {
      setShowPurifyModal(true);
      return;
    }

    setLaunchingBrowser(true);
    setTopError(null);
    try {
      const outcome = await api.launchBrowser(
        force,
        allowWarnings,
        allowCountrySwitch,
      );
      await applyLaunchOutcome(outcome, { force, allowWarnings });
    } catch (err) {
      setTopError(normalizeError(err));
    } finally {
      setLaunchingBrowser(false);
    }
  };

  const handleFocusIsolatedBrowser = async () => {
    if (globalOpBusy) return;
    setProfileLockBusy("focus");
    try {
      const msg = await api.focusIsolatedBrowser();
      setTopError(null);
      showToast(msg);
      await refreshFullState();
    } catch (err) {
      setTopError(normalizeError(err));
    } finally {
      setProfileLockBusy(null);
    }
  };

  const handleRestartIsolatedBrowser = async () => {
    if (globalOpBusy) return;
    setProfileLockBusy("restart");
    try {
      const outcome = await api.restartIsolatedBrowser(false, true);
      setTopError(null);
      await applyLaunchOutcome(outcome);
    } catch (err) {
      setTopError(normalizeError(err));
    } finally {
      setProfileLockBusy(null);
    }
  };

  const handleCloseBrowser = async () => {
    setTopError(null);
    try {
      await api.closeBrowser();
      showToast("已安全终止 Brave 隔离进程树并释放本地转发端口");
      await refreshFullState();
    } catch (err) {
      setTopError(normalizeError(err));
    }
  };

  const handleLaunchCli = async () => {
    setToolBusy("cli");
    setTopError(null);
    setShowRecentDirs(false);
    try {
      const msg = await api.launchClaudeCode(cliWorkdir);
      showToast(msg);
      await refreshFullState();
    } catch (err) {
      setTopError(normalizeError(err));
    } finally {
      setToolBusy(null);
    }
  };

  const handleRemoveRecentWorkdir = async (targetPath: string) => {
    try {
      const next = await api.removeRecentCliWorkdir(targetPath);
      setRecentCliWorkdirs(next);
      if (next.length === 0) {
        setShowRecentDirs(false);
      }
    } catch (err) {
      setTopError(normalizeError(err));
    }
  };

  const handlePruneMissingWorkdirs = async () => {
    try {
      const next = await api.pruneMissingCliWorkdirs();
      setRecentCliWorkdirs(next);
      showToast("已清理失效的历史工作目录");
    } catch (err) {
      setTopError(normalizeError(err));
    }
  };

  const handleInlinePickBrave = async () => {
    setBraveInlineBusy("pick");
    setTopError(null);
    try {
      const picked = await api.pickBravePath();
      if (picked) {
        setBraveStatus(picked);
        if (picked.installed) {
          showToast("已绑定 Brave 安全浏览器路径，可立即启动");
          await refreshFullState();
        }
      }
    } catch (err) {
      setTopError(normalizeError(err));
    } finally {
      setBraveInlineBusy(null);
    }
  };

  const handleInlineRecheckBrave = async () => {
    setBraveInlineBusy("recheck");
    setTopError(null);
    try {
      const next = await api.checkBraveStatus();
      setBraveStatus(next);
      if (next.installed) {
        showToast("已检测到 Brave 安全浏览器，亮绿灯放行");
      } else {
        showToast("暂未扫描到 Brave，请先安装或手动指定路径");
      }
    } catch (err) {
      setTopError(normalizeError(err));
    } finally {
      setBraveInlineBusy(null);
    }
  };

  trayActionLaunchRef.current = (kind) => {
    if (kind === "browser") {
      if (browserState !== "running") {
        void executeLaunchBrowser(false);
      }
    } else if (kind === "cli") {
      void handleLaunchCli();
    }
  };

  const handleLaunchDesktop = async () => {
    setToolBusy("desktop");
    setTopError(null);
    try {
      const msg = await api.launchClaudeDesktop();
      showToast(msg);
      await refreshFullState();
    } catch (err) {
      setTopError(normalizeError(err));
    } finally {
      setToolBusy(null);
    }
  };

  const handleCopyQuickDiagnostics = async () => {
    setTopError(null);
    try {
      const text = await api.getDiagnosticReport();
      await navigator.clipboard.writeText(text);
      setDiagCopied(true);
      showToast("已复制脱敏诊断信息（已过滤代理密码与完整授权码）");
      setTimeout(() => setDiagCopied(false), 2600);
    } catch (err) {
      setTopError(normalizeError(err));
    }
  };

  // 计算主启动按钮动态配置（含「首次强制净化引导」状态切换）
  const browserBtnConfig = useMemo(() => {
    if (browserState === "running") {
      return {
        disabled: false,
        mode: "stop" as const,
        label: "关闭安全浏览器（隔离保护运行中）",
        subHint:
          "点击将精准终止 Brave 隔离进程树并立即释放本地转发端口",
      };
    }
    if (!hasInitialPurified) {
      return {
        disabled: false,
        mode: "purify_first" as const,
        label: "第一步：一键净化环境（首次必做）",
        subHint:
          "全新安装需先清空本地登录残余并锁定 Brave 禁定位与 WebRTC 防泄露配置，点击后永久解锁启动",
      };
    }
    if (circuitBreaker.locked) {
      return {
        disabled: true,
        mode: "locked" as const,
        label: "安全熔断已触发 · 已锁定启动",
        subHint: "安全熔断已触发，请先点击上方「重新检测」通过后再启动",
      };
    }
    if (!activeProxy) {
      return {
        disabled: true,
        mode: "disabled" as const,
        label: "启动安全浏览器访问 Claude",
        subHint: "请先添加并保存真实 SOCKS5 代理配置",
      };
    }
    if (
      checking ||
      launchingBrowser ||
      profileLockBusy !== null ||
      browserState === "launching"
    ) {
      return {
        disabled: true,
        mode: "busy" as const,
        label:
          profileLockBusy === "restart"
            ? "正在关闭此隔离实例并重启..."
            : profileLockBusy === "focus"
              ? "正在唤起已有安全浏览器窗口..."
              : launchingBrowser
                ? "正在执行启动前安全预检..."
                : "正在执行五项检测...",
        subHint: "请等待当前操作完成后自动完成安全启动",
      };
    }
    if (hasKnownCriticalRed) {
      return {
        disabled: true,
        mode: "blocked" as const,
        label: "关键检测项未通过 · 禁止直连启动",
        subHint: "关键项（01/02/04）存在红灯阻断，请修复代理后点击「重新检测」",
      };
    }
    return {
      disabled: false,
      mode: "launch" as const,
      label: "启动安全浏览器访问 Claude",
      subHint:
        "强制 Brave 强隔离沙盒 · 自动禁定位 · 出口时区/语言对齐 · 禁用 QUIC / WebRTC / 本地 DNS",
    };
  }, [
    browserState,
    hasInitialPurified,
    circuitBreaker.locked,
    activeProxy,
    checking,
    launchingBrowser,
    profileLockBusy,
    hasKnownCriticalRed,
  ]);

  // 底部巡检状态文案
  const watchdogFooterText = useMemo(() => {
    if (circuitBreaker.locked) {
      return `安全熔断锁定中（触发于 ${circuitBreaker.triggeredAt ?? "刚才"}）`;
    }
    if (!settings.safeModeEnabled) {
      return "安全模式已关闭（建议开启防泄露保护）";
    }
    if (circuitBreaker.monitoringActive) {
      const secAgo =
        lastCheckEpochMs !== null
          ? Math.max(0, Math.floor((nowEpochMs - lastCheckEpochMs) / 1000))
          : null;
      const agoStr =
        secAgo !== null
          ? `${secAgo}s 前`
          : (circuitBreaker.lastCheckAt ?? "刚刚");
      return `巡检守护正常 · 上次 ${agoStr}（每 ${settings.watchdogIntervalSec}s）`;
    }
    return `安全模式就绪（每 ${settings.watchdogIntervalSec}s 巡检）`;
  }, [
    circuitBreaker,
    settings.safeModeEnabled,
    settings.watchdogIntervalSec,
    lastCheckEpochMs,
    nowEpochMs,
  ]);

  // 底部转发器状态文案
  const forwarderFooterText = useMemo(() => {
    if (forwarderState.status === "running") {
      return `本地转发 127.0.0.1:${forwarderState.port} · 连接 ${forwarderState.activeConnections}`;
    }
    if (forwarderState.status === "tripped") {
      return "本地转发：已熔断断流";
    }
    return "本地转发：待命（按需激活）";
  }, [forwarderState]);

  const handleSwitchLicense = async () => {
    setTopError(null);
    try {
      const nextLic = await api.deactivateLicense();
      setLicense(nextLic);
    } catch (err) {
      setTopError(normalizeError(err));
    }
  };

  if (!bootLoaded) {
    return (
      <div className="auth-gate-screen">
        <div className="muted-hint">正在初始化安全引擎...</div>
      </div>
    );
  }

  if (!license.authorized) {
    return (
      <LicenseGateView
        license={license}
        existingActiveProxy={activeProxy}
        onActivated={async (hasProxy) => {
          const st = await refreshFullState();
          if (hasProxy && st.activeProxyId) {
            void triggerChecks();
          }
        }}
      />
    );
  }

  return (
    <div className="app-layout">
      {/* 1. 顶部工具栏（右侧双排精对齐；全区 no-drag 且拦截双击防误触 macOS 标题栏缩放） */}
      <header
        className="header-bar"
        onDoubleClick={(e) => {
          e.preventDefault();
          e.stopPropagation();
        }}
      >
        <div className="brand-area">
          <div className="shield-badge">
            <ShieldIcon size={20} />
          </div>
          <div className="brand-text">
            <h1 className="brand-title">Claude安全客户端</h1>
            <span className="brand-ver">独立环境隔离 · 代理链路守护</span>
          </div>
        </div>

        <div className="header-controls-stacked">
          {/* 上排：代理选择器 + 代理管理 + 安全模式胶囊 */}
          <div className="header-row">
            <div className="proxy-selector-group">
              <select
                className="proxy-select"
                value={activeProxyId ?? ""}
                title={
                  activeProxy ? formatProxyOptionLabel(activeProxy) : "未配置代理节点"
                }
                onChange={(e) => void handleQuickSwitchProxy(e.target.value)}
                disabled={proxies.length === 0 || globalOpBusy}
              >
                {proxies.length === 0 ? (
                  <option value="">未配置代理节点</option>
                ) : (
                  proxies.map((p) => (
                    <option key={p.id} value={p.id}>
                      {formatProxyOptionLabel(p)}
                    </option>
                  ))
                )}
              </select>
              <button
                type="button"
                className="btn btn-tool btn-secondary"
                onClick={() =>
                  setProxyModalMode(proxies.length === 0 ? "create" : "list")
                }
              >
                <ServerIcon size={14} />
                <span>代理管理</span>
              </button>
            </div>

            <label
              className={`safe-mode-pill tooltip-anchor ${settings.safeModeEnabled ? "on" : "off"}`}
              data-tooltip="开启后后台每 45 秒巡检出口 IP 与 DNS，掉线或泄露时秒级断流保护"
            >
              <input
                type="checkbox"
                checked={settings.safeModeEnabled}
                onChange={(e) => void handleToggleSafeMode(e.target.checked)}
              />
              <span className="pill-dot" />
              <span>安全模式{settings.safeModeEnabled ? "已开启" : "已关闭"}</span>
            </label>
          </div>

          {/* 下排：授权胶囊 + 设置 + 日志 + 一键净化环境（琥珀金微着色） */}
          <div className="header-row">
            <div
              className="license-user-pill"
              title={`授权用户：${license.holderName ?? ""} (${license.holderPhone ?? ""})${
                license.isPermanent
                  ? " · 永久有效"
                  : ` · 到期日：${license.expiresAt ?? "-"}`
              }`}
            >
              <KeyIcon size={12} />
              <span>{license.holderName}</span>
              <span
                className={
                  !license.isPermanent &&
                  license.daysRemaining !== null &&
                  license.daysRemaining <= 3
                    ? "license-days-soon tabular-nums"
                    : "tabular-nums"
                }
              >
                ·{" "}
                {license.isPermanent
                  ? "永久"
                  : license.daysRemaining !== null &&
                      license.daysRemaining !== undefined
                    ? `剩余 ${Math.max(0, license.daysRemaining)} 天`
                    : `至 ${license.expiresAt}`}
              </span>
              <button
                type="button"
                className="license-switch-link"
                onClick={() => void handleSwitchLicense()}
              >
                切换
              </button>
            </div>

            <div className="nav-icon-btns">
              <button
                type="button"
                className="btn btn-tool btn-ghost btn-theme-toggle tooltip-anchor"
                data-tooltip={`点击切换界面外观：跟随系统 / 浅色 / 深色（当前：${THEME_FULL_LABELS[settings.themeMode]}）`}
                aria-label={`切换界面外观，当前：${THEME_FULL_LABELS[settings.themeMode]}`}
                onDoubleClick={(e) => {
                  e.preventDefault();
                  e.stopPropagation();
                }}
                onClick={() => void handleCycleThemeMode()}
              >
                {settings.themeMode === "light" ? (
                  <SunIcon size={14} className="theme-toggle-icon" />
                ) : settings.themeMode === "dark" ? (
                  <MoonIcon size={14} className="theme-toggle-icon" />
                ) : (
                  <AutoThemeIcon size={14} className="theme-toggle-icon" />
                )}
                <span>外观: {THEME_LABELS[settings.themeMode]}</span>
              </button>
              <button
                type="button"
                className="btn btn-tool btn-ghost"
                onClick={() => setShowSettingsModal(true)}
              >
                <SettingsIcon size={14} />
                <span>设置</span>
              </button>
              <button
                type="button"
                className="btn btn-tool btn-ghost"
                onClick={() => setShowLogModal(true)}
              >
                <FileTextIcon size={14} />
                <span>日志</span>
              </button>
              <button
                type="button"
                className={`btn btn-tool btn-purify tooltip-anchor ${
                  !hasInitialPurified ? "btn-purify-attention" : ""
                }`}
                disabled={globalOpBusy}
                data-tooltip="换号或首次安装前点我，清空本地残余痕迹"
                onClick={() => setShowPurifyModal(true)}
              >
                <SparklesIcon size={14} />
                <span>一键净化环境</span>
              </button>
            </div>
          </div>
        </div>
      </header>

      {/* 主体内容区 */}
      <main className="main-scroll">
        {/* 2. 条件置顶：安全熔断红色锁定横幅 */}
        {circuitBreaker.locked && (
          <section className="circuit-locked-banner">
            <div className="locked-banner-left">
              <div className="locked-badge">安全自动熔断锁定态</div>
              <div className="locked-desc">
                {circuitBreaker.reason ??
                  "检测到代理连接断开或潜在泄露，已强制关闭安全浏览器并切断转发器流量。请确认代理恢复后点击右侧「立即重新检测」解锁。"}
              </div>
            </div>
            <button
              type="button"
              className="btn btn-danger-solid"
              disabled={checking || !activeProxy}
              onClick={() => void triggerChecks()}
            >
              <RefreshIcon size={14} />
              <span>{checking ? "正在重检..." : "立即重新检测"}</span>
            </button>
          </section>
        )}

        {/* 配置文件备份恢复提示 */}
        {backupRecoveredNotice && (
          <div className="info-banner">
            <span>
              提示：检测到主配置文件损坏，系统已自动从上一次有效备份 (config.json.bak) 恢复数据。
            </span>
            <button
              type="button"
              className="btn-icon-close"
              onClick={() => setBackupRecoveredNotice(false)}
            >
              ×
            </button>
          </div>
        )}

        {/* Toast 轻提示 */}
        {toastMessage && (
          <div className="toast-banner">
            <CheckIcon size={14} />
            <span>{toastMessage}</span>
          </div>
        )}

        {/* 隔离环境切换代理/地区防风控对齐提示 */}
        {envChangeNotice && (
          <div className="info-banner">
            <span>{envChangeNotice}</span>
            <button
              type="button"
              className="btn-icon-close"
              onClick={() => setEnvChangeNotice(null)}
            >
              ×
            </button>
          </div>
        )}

        {/* 顶层操作报错横幅 */}
        {topError && (
          <ErrorBanner
            error={topError}
            onDismiss={() => setTopError(null)}
            onOpenBraveGuide={() => void openBraveGuideModal()}
            profileLockBusy={profileLockBusy}
            onFocusIsolatedBrowser={() => void handleFocusIsolatedBrowser()}
            onRestartIsolatedBrowser={() => void handleRestartIsolatedBrowser()}
          />
        )}

        {/* 3. 核心检测区：五项安全检测卡片 */}
        <section className="panel-card">
          <div className="panel-head">
            <div>
              <h2 className="panel-title">代理环境五项安全检测</h2>
              <div className="summary-metrics">
                {!activeProxy ? (
                  <span className="metric-muted">
                    请先添加并保存真实 SOCKS5 代理配置
                  </span>
                ) : (
                  <>
                    <span className="metric-chip">
                      出口 IP
                      <strong className="tabular-nums">
                        {matchedReport?.exitIp ?? "待获取"}
                      </strong>
                    </span>
                    <span className="metric-chip">
                      归属国家
                      <strong>
                        {matchedReport?.countryDisplay ?? "待获取"}
                      </strong>
                    </span>
                    {matchedReport?.isp && (
                      <span className="metric-chip">
                        运营商
                        <strong>{matchedReport.isp}</strong>
                      </span>
                    )}
                    <span className="metric-chip">
                      风险分
                      <strong className="tabular-nums">
                        {matchedReport?.riskScore !== null &&
                        matchedReport?.riskScore !== undefined
                          ? `${matchedReport.riskScore} / 100`
                          : "—"}
                      </strong>
                    </span>
                  </>
                )}
              </div>
            </div>

            <div className="btn-row">
              <button
                type="button"
                className={`btn btn-tool btn-repair tooltip-anchor ${
                  hasAnyFailureRed ? "btn-repair-urgent" : ""
                }`}
                disabled={globalOpBusy}
                data-tooltip="微信断连、国内网页打不开时点我恢复"
                onClick={() => setShowRepairModal(true)}
              >
                <WifiWrenchIcon size={14} />
                <span>一键修复断网</span>
              </button>

              {checking ? (
                <button
                  type="button"
                  className="btn btn-tool btn-secondary btn-recheck"
                  onClick={() => void api.cancelChecks()}
                >
                  <span>取消检测</span>
                </button>
              ) : (
                <button
                  type="button"
                  className="btn btn-tool btn-secondary btn-recheck"
                  disabled={!activeProxy || globalOpBusy}
                  onClick={() => void triggerChecks()}
                >
                  <RefreshIcon size={14} />
                  <span>重新检测</span>
                </button>
              )}
            </div>
          </div>

          {!activeProxy ? (
            <div className="unconfigured-guide">
              <p>尚未配置上游 SOCKS5 代理，请先添加并保存真实代理配置。</p>
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => setProxyModalMode("create")}
              >
                + 添加 SOCKS5 代理配置
              </button>
            </div>
          ) : (
            <>
              <div className="five-lights-grid">
                {displayItems.map((item) => {
                  const displayConclusion =
                    item.status === "pending" || item.status === "checking"
                      ? statusLabelText(item.status)
                      : item.summary;
                  const showFullTooltip =
                    item.id === "dns_leak" || displayConclusion.length > 12;
                  return (
                    <div
                      key={item.id}
                      className={`light-card status-${item.status}${
                        showFullTooltip ? " tooltip-anchor light-card-tip" : ""
                      }${item.index >= 4 ? " tooltip-align-right" : " tooltip-align-left"}`}
                      data-tooltip={showFullTooltip ? displayConclusion : undefined}
                      title={displayConclusion}
                    >
                      <div className="light-card-top">
                        <span className="light-index tabular-nums">
                          0{item.index}
                        </span>
                        <span
                          className={`critical-tag ${item.critical ? "crit" : "warn"}`}
                        >
                          {item.critical ? "关键" : "参考"}
                        </span>
                      </div>

                      <div className="light-lamp-row">
                        <span className={`lamp-orb ${item.status}`} />
                        <span className="light-name">{item.title}</span>
                      </div>

                      <div
                        className={`light-conclusion status-text-${item.status}`}
                        title={displayConclusion}
                      >
                        {displayConclusion}
                      </div>

                      <div className="light-meta tabular-nums">
                        <span
                          className={`light-status-label status-meta-${item.status}`}
                        >
                          {statusLabelText(item.status)}
                        </span>
                        {item.latencyMs !== null && (
                          <span className="light-latency">
                            · {item.latencyMs}ms
                          </span>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>

              {itemIssues.length > 0 && (
                <div className="issues-stack">
                  {itemIssues.map((it) =>
                    it.error ? (
                      <ErrorBanner
                        key={it.id}
                        error={{
                          code: it.error.code,
                          userMessage: `[0${it.index} ${it.title}] ${it.error.userMessage}`,
                          technicalDetail: it.error.technicalDetail,
                        }}
                        variant={it.status === "red" ? "danger" : "warning"}
                        onOpenBraveGuide={() => void openBraveGuideModal()}
                      />
                    ) : null,
                  )}
                </div>
              )}
            </>
          )}
        </section>

        {/* 4. 底部左右等高双卡片：主入口 + 扩展工具 */}
        <section className="launch-grid">
          <div className="panel-card launch-primary-card">
            <div className="launch-head">
              <div className="launch-head-top">
                <h3 className="card-title-row">
                  <GlobeShieldIcon size={16} className="text-blue" />
                  <span>安全隔离浏览器（推荐主入口）</span>
                </h3>
                <select
                  className="env-select"
                  value={activeBrowserEnvId}
                  disabled={browserState === "running" || globalOpBusy}
                  title="切换不同 Claude 账号专属的 Brave 独立沙盒目录（Cookie 与本地缓存完全物理隔离）"
                  onChange={(e) => {
                    const val = e.target.value;
                    if (val === "__create_new__") {
                      setShowCreateEnvModal(true);
                    } else {
                      void handleSwitchBrowserEnv(val);
                    }
                  }}
                >
                  {browserEnvs.map((env) => (
                    <option key={env.id} value={env.id}>
                      {env.name}
                    </option>
                  ))}
                  <option value="__create_new__">+ 新建独立环境</option>
                </select>
              </div>
              <span className="muted-hint">{browserBtnConfig.subHint}</span>
            </div>

            <div className="primary-action-row">
              {braveStatus && !braveStatus.installed ? (
                <div className="brave-inline-guide">
                  <div className="brave-inline-guide-head">
                    <span className="modal-title-with-icon">
                      <AlertTriangleIcon size={15} className="text-amber" />
                      <span>未检测到 Brave 安全隔离浏览器</span>
                    </span>
                    <button
                      type="button"
                      className="btn-link"
                      disabled={braveInlineBusy !== null}
                      onClick={() => void handleInlineRecheckBrave()}
                    >
                      {braveInlineBusy === "recheck" ? "检测中..." : "重新检测"}
                    </button>
                  </div>
                  <div className="brave-inline-guide-desc">
                    为防止账号关联封禁，本客户端仅使用 Brave 独立沙盒。安装后点击「重新检测」即可立即放行。
                  </div>
                  <div className="brave-inline-guide-actions">
                    <button
                      type="button"
                      className="btn btn-sm btn-primary"
                      onClick={() =>
                        void api.openExternal(
                          braveStatus.downloadInfo.downloadUrl ||
                            "https://brave.com/download/",
                        )
                      }
                    >
                      <DownloadIcon size={13} />
                      <span>前往官网下载 Brave</span>
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm btn-secondary"
                      disabled={braveInlineBusy !== null}
                      onClick={() => void handleInlinePickBrave()}
                    >
                      <FolderOpenIcon size={13} />
                      <span>
                        {braveInlineBusy === "pick"
                          ? "选择中..."
                          : "手动选择 Brave 路径"}
                      </span>
                    </button>
                  </div>
                </div>
              ) : (
                <button
                  type="button"
                  className={`btn btn-hero ${
                    browserBtnConfig.mode === "stop"
                      ? "btn-stop-browser"
                      : browserBtnConfig.mode === "purify_first"
                        ? "btn-purify-hero"
                        : "btn-apple-accent"
                  }`}
                  disabled={browserBtnConfig.disabled}
                  onClick={() => {
                    if (browserBtnConfig.mode === "stop") {
                      void handleCloseBrowser();
                    } else if (browserBtnConfig.mode === "purify_first") {
                      setShowPurifyModal(true);
                    } else {
                      void executeLaunchBrowser(false);
                    }
                  }}
                >
                  {browserBtnConfig.mode === "purify_first" ? (
                    <SparklesIcon size={16} />
                  ) : browserBtnConfig.mode === "stop" ? (
                    <PowerIcon size={16} />
                  ) : (
                    <GlobeShieldIcon size={16} />
                  )}
                  <span>{browserBtnConfig.label}</span>
                </button>
              )}
            </div>

            <div className="secondary-force-row">
              <span className="muted-hint">
                所有流量统一经本地回环转发 · 不同节点与账号沙盒完全物理隔离
              </span>
              {hasInitialPurified &&
                !circuitBreaker.locked &&
                browserState !== "running" &&
                activeProxy && (
                  <button
                    type="button"
                    className="force-bypass-link whitespace-nowrap"
                    disabled={launchingBrowser}
                    onClick={() =>
                      setRiskModalState({
                        mode: "force_bypass",
                        warnings: [],
                      })
                    }
                  >
                    忽略检测，强制启动
                  </button>
                )}
            </div>
          </div>

          <div className="panel-card launch-tools-card">
            <div>
              <h3 className="card-title-row">
                <TerminalIcon size={16} className="text-muted-icon" />
                <span>扩展工具安全代理注入</span>
              </h3>
            </div>

            <div className="tools-body">
              <div
                className={`tool-block cli-drop-zone ${isCliDragging ? "drag-active" : ""}`}
              >
                <div className="tool-info">
                  <strong>启动 Claude Code (CLI)</strong>
                  <span>
                    独立终端自动注入代理 · 支持拖入文件夹填入路径，记忆最近 5 个目录
                  </span>
                </div>
                <div className="tool-cli-controls">
                  <div
                    className={`cli-input-wrap${
                      recentCliWorkdirs.length > 0 ? " has-history" : ""
                    }`}
                  >
                    <input
                      type="text"
                      className="form-input form-input-sm"
                      placeholder="拖入文件夹或输入路径（留空默认用户目录）"
                      value={cliWorkdir}
                      onChange={(e) => setCliWorkdir(e.target.value)}
                      onFocus={() => {
                        if (recentCliWorkdirs.length > 0) {
                          setShowRecentDirs(true);
                        }
                      }}
                    />
                    {recentCliWorkdirs.length > 0 && (
                      <button
                        type="button"
                        className="cli-history-toggle"
                        title="展开最近使用的工作目录"
                        onClick={() => setShowRecentDirs((v) => !v)}
                      >
                        <ChevronDownIcon size={13} />
                      </button>
                    )}
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm btn-secondary tool-action-btn"
                    disabled={
                      !activeProxy ||
                      circuitBreaker.locked ||
                      toolBusy === "cli"
                    }
                    onClick={() => void handleLaunchCli()}
                  >
                    <TerminalIcon size={13} />
                    <span>{toolBusy === "cli" ? "启动中..." : "启动 CLI"}</span>
                  </button>
                </div>

                {isCliDragging && (
                  <div className="cli-drop-hint">
                    松开鼠标即可填入真实本机目录路径（拖入文件将自动提取父目录）
                  </div>
                )}

                {showRecentDirs && recentCliWorkdirs.length > 0 && (
                  <div className="recent-dir-popover">
                    <div className="recent-dir-header">
                      <span>最近使用的工作目录（最多 5 条）</span>
                      <div className="btn-row">
                        {recentCliWorkdirs.some((d) => !d.exists) && (
                          <button
                            type="button"
                            className="btn-link"
                            onClick={() => void handlePruneMissingWorkdirs()}
                          >
                            清理失效
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn-link"
                          onClick={() => setShowRecentDirs(false)}
                        >
                          收起
                        </button>
                      </div>
                    </div>
                    {recentCliWorkdirs.map((item) => (
                      <div key={item.path} className="recent-dir-item">
                        <button
                          type="button"
                          className="recent-dir-select"
                          disabled={!item.exists}
                          title={item.path}
                          onClick={() => {
                            setCliWorkdir(item.path);
                            setShowRecentDirs(false);
                          }}
                        >
                          <span className="recent-dir-path">{item.path}</span>
                          {!item.exists && (
                            <span className="recent-dir-missing-badge">
                              路径已失效
                            </span>
                          )}
                        </button>
                        <button
                          type="button"
                          className="recent-dir-remove"
                          title="从最近列表移除"
                          onClick={() =>
                            void handleRemoveRecentWorkdir(item.path)
                          }
                        >
                          <XIcon size={12} />
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div className="tool-divider" />

              <div className="tool-block row-between">
                <div className="tool-info">
                  <strong>启动 Claude 桌面客户端</strong>
                  <span>
                    {isMac
                      ? "自动探测 /Applications/Claude.app · 注入安全代理转发参数"
                      : "自动探测本地已安装的 Claude 桌面客户端（兼容 MSIX 与独立版）· 注入安全代理转发参数"}
                  </span>
                </div>
                <button
                  type="button"
                  className="btn btn-sm btn-secondary tool-action-btn"
                  disabled={
                    !activeProxy ||
                    circuitBreaker.locked ||
                    toolBusy === "desktop"
                  }
                  onClick={() => void handleLaunchDesktop()}
                >
                  <MonitorIcon size={13} />
                  <span>
                    {toolBusy === "desktop" ? "启动中..." : "启动桌面端"}
                  </span>
                </button>
              </div>
            </div>
          </div>
        </section>
      </main>

      {/* 5. 底部常驻状态栏（左：转发器 & 巡检态 | 右：防封须知 & 一键复制脱敏诊断信息） */}
      <footer className="status-footer">
        <div className="footer-status-group tabular-nums">
          <span className="footer-item">
            <span
              className={`status-dot ${
                forwarderState.status === "running"
                  ? "dot-green"
                  : forwarderState.status === "tripped"
                    ? "dot-red"
                    : "dot-gray"
              }`}
            />
            <span>{forwarderFooterText}</span>
          </span>
          <span className="footer-sep">·</span>
          <span className="footer-item">
            <span
              className={`status-dot ${
                circuitBreaker.locked
                  ? "dot-red"
                  : settings.safeModeEnabled
                    ? "dot-green"
                    : "dot-amber"
              }`}
            />
            <span>{watchdogFooterText}</span>
          </span>
        </div>

        <div className="footer-action-group">
          {latestUpdate?.status === "updateAvailable" && (
            <button
              type="button"
              className="update-pill tabular-nums"
              title={`发现新版本 v${latestUpdate.latestVersion}，点击前往下载`}
              onClick={() => void api.openExternal(latestUpdate.releaseUrl)}
            >
              <span>发现新版本 v{latestUpdate.latestVersion} · 前往下载</span>
              <ArrowUpRightIcon size={12} />
            </button>
          )}
          <button
            type="button"
            className="btn-footer-ghost"
            onClick={() => setShowAntiBanModal(true)}
          >
            <BookShieldIcon size={13} />
            <span>防封须知</span>
          </button>
          <button
            type="button"
            className={`btn-footer-ghost ${diagCopied ? "copied" : ""}`}
            onClick={() => void handleCopyQuickDiagnostics()}
          >
            {diagCopied ? <CheckIcon size={13} /> : <CopyIcon size={13} />}
            <span>{diagCopied ? "已复制诊断信息" : "复制诊断信息"}</span>
          </button>
        </div>
      </footer>

      {/* 6. 弹窗层 */}
      {proxyModalMode !== "closed" && (
        <ProxyManagerModal
          proxies={proxies}
          activeProxyId={activeProxyId}
          runningProxyId={runningProxyId}
          initialMode={proxyModalMode === "create" ? "create" : "list"}
          onClose={() => setProxyModalMode("closed")}
          onChanged={async (shouldRunCheck) => {
            const st = await refreshFullState();
            if (shouldRunCheck && st.activeProxyId) {
              void triggerChecks();
            } else if (!st.activeProxyId) {
              setReport(null);
            }
          }}
        />
      )}

      {showLogModal && (
        <LogViewerModal onClose={() => setShowLogModal(false)} />
      )}

      {showPurifyModal && (
        <PurifyEnvModal
          isFirstTimeGuide={!hasInitialPurified}
          browserRunning={browserState === "running"}
          activeProxyName={activeProxy?.name ?? null}
          onClose={() => setShowPurifyModal(false)}
          onPurified={async (summary: PurifySummary) => {
            setHasInitialPurified(summary.hasInitialPurified);
            showToast(summary.headline);
            await refreshFullState();
          }}
        />
      )}

      {showRepairModal && (
        <NetworkRepairModal
          onClose={() => setShowRepairModal(false)}
          onRepaired={(res: NetworkRepairResult) => {
            void refreshFullState();
            if (res.connectivityOk && !res.cancelledByUser) {
              showToast("系统代理已重置，微信与国内网页恢复畅通");
            }
          }}
        />
      )}

      {braveGuideInfo && (
        <BraveGuideModal
          initialDownloadInfo={braveGuideInfo}
          onClose={() => setBraveGuideInfo(null)}
          onBraveReady={(nextStatus) => {
            setBraveStatus(nextStatus);
            showToast("已检测到 Brave 安全浏览器，亮绿灯放行");
            void refreshFullState();
          }}
        />
      )}

      {showAntiBanModal && (
        <AntiBanGuideModal onClose={() => setShowAntiBanModal(false)} />
      )}

      {showSettingsModal && (
        <SettingsModal
          settings={settings}
          appVersion={appVersion}
          latestUpdate={latestUpdate}
          onUpdateChecked={(outcome) => setLatestUpdate(outcome)}
          onPreviewTheme={(mode) => setPreviewThemeMode(mode)}
          onClose={() => {
            setPreviewThemeMode(null);
            setShowSettingsModal(false);
          }}
          onSaved={(newSettings) => {
            setPreviewThemeMode(null);
            setSettings(newSettings);
            showToast("应用与安全设置已保存生效");
            void refreshFullState();
          }}
        />
      )}

      {countrySwitchState && (
        <CountrySwitchModal
          prompt={countrySwitchState.prompt}
          onCancel={() => setCountrySwitchState(null)}
          onConfirmSwitch={() => {
            const { force, allowWarnings } = countrySwitchState;
            setCountrySwitchState(null);
            void executeLaunchBrowser(force, allowWarnings, true);
          }}
        />
      )}

      {showCreateEnvModal && (
        <CreateBrowserEnvModal
          suggestedName={`环境${browserEnvs.length + 1}`}
          onClose={() => setShowCreateEnvModal(false)}
          onCreated={(envs, activeId, createdName) => {
            setBrowserEnvs(envs);
            setActiveBrowserEnvId(activeId);
            showToast(`已创建并切换至独立环境：${createdName}`);
          }}
        />
      )}

      {riskModalState && (
        <RiskConfirmModal
          mode={riskModalState.mode}
          warnings={riskModalState.warnings}
          onCancel={() => setRiskModalState(null)}
          onConfirm={() => {
            const mode = riskModalState.mode;
            setRiskModalState(null);
            if (mode === "non_critical_warn") {
              void executeLaunchBrowser(false, true);
            } else {
              void executeLaunchBrowser(true);
            }
          }}
        />
      )}

      {closeProtectSource && (
        <WindowCloseProtectionModal
          source={closeProtectSource}
          onCancel={() => setCloseProtectSource(null)}
          onMinimizeToTray={() => {
            setCloseProtectSource(null);
            void api.hideToTray();
          }}
          onConfirmExit={() => {
            setCloseProtectSource(null);
            void api.confirmExitApp();
          }}
        />
      )}

      {activeWatchdogAlert && (
        <WatchdogAlertModal
          alert={activeWatchdogAlert}
          onDismiss={() => setActiveWatchdogAlert(null)}
          onRecheckNow={() => void triggerChecks()}
        />
      )}
    </div>
  );
}
