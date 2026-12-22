import { useEffect, useMemo, useState } from "react";
import { api, normalizeError } from "../api";
import type {
  AppSettings,
  BraveDetectionStatus,
  BraveDownloadInfo,
  CheckItemResult,
  CountrySwitchPrompt,
  HumanizedError,
  LogKind,
  NetworkRepairResult,
  ProxyView,
  PurifyEnvOptions,
  PurifySummary,
  SaveProxyInput,
  ThemeMode,
  UpdateCheckOutcome,
  WatchdogAlertPayload,
} from "../types";
import { ErrorBanner } from "./ErrorBanner";
import {
  AlertTriangleIcon,
  ArrowUpRightIcon,
  BookShieldIcon,
  CheckIcon,
  DownloadIcon,
  FolderOpenIcon,
  GlobeShieldIcon,
  RefreshIcon,
  SparklesIcon,
  WifiWrenchIcon,
  XIcon,
} from "./Icons";

const IS_MAC =
  typeof navigator !== "undefined" &&
  /Mac|iPod|iPhone|iPad/i.test(navigator.userAgent);

// ============================================================================
// 1. 代理配置管理与编辑弹窗（需求文档 5.3 & 6.1）
// ============================================================================

interface ProxyManagerModalProps {
  proxies: ProxyView[];
  activeProxyId: string | null;
  runningProxyId: string | null;
  initialMode?: "list" | "create";
  onClose: () => void;
  onChanged: (shouldRunCheck: boolean) => Promise<void>;
}

function validateHostClientSide(raw: string): string | null {
  const host = raw.trim();
  if (!host) return "代理主机地址不能为空";
  if (host.includes("://") || host.includes("/") || /\s/.test(host)) {
    return "主机地址不应包含协议头 (socks5://)、斜杠或空格";
  }
  if (host.startsWith("[") && host.endsWith("]")) {
    const inner = host.slice(1, -1);
    if (!inner.includes(":")) return "方括号内应为合法 IPv6 地址";
    return null;
  }
  if (host.includes(":")) {
    // 简单校验 IPv6 字符集
    if (!/^[0-9a-fA-F:]+$/.test(host)) {
      return "IPv6 地址包含非法字符（注意端口请填在右侧端口框）";
    }
    return null;
  }
  if (/^[0-9.]+$/.test(host)) {
    const parts = host.split(".");
    if (
      parts.length !== 4 ||
      parts.some((p) => p === "" || Number(p) < 0 || Number(p) > 255 || String(Number(p)) !== p)
    ) {
      return "IPv4 地址格式不合法（须为 4 段 0–255 数字）";
    }
    return null;
  }
  if (host.length > 253) return "域名总长度不能超过 253 个字符";
  const labels = host.split(".");
  if (
    labels.some(
      (l) =>
        !l ||
        l.length > 63 ||
        l.startsWith("-") ||
        l.endsWith("-") ||
        !/^[a-zA-Z0-9-]+$/.test(l),
    )
  ) {
    return "域名格式不合法";
  }
  return null;
}

export function ProxyManagerModal({
  proxies,
  activeProxyId,
  runningProxyId,
  initialMode = "list",
  onClose,
  onChanged,
}: ProxyManagerModalProps) {
  const [editingId, setEditingId] = useState<string | null>(null);
  const [isFormOpen, setIsFormOpen] = useState<boolean>(
    initialMode === "create" || proxies.length === 0,
  );

  // 表单字段：新建时一律留空，127.0.0.1 / 1080 仅作灰色 placeholder！
  const [name, setName] = useState("");
  const [host, setHost] = useState("");
  const [portText, setPortText] = useState("");
  const [authEnabled, setAuthEnabled] = useState(true);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [hasSavedPassword, setHasSavedPassword] = useState(false);
  const [showPassword, setShowPassword] = useState(false);

  const [quickPaste, setQuickPaste] = useState("");
  const [pasteNotice, setPasteNotice] = useState<string | null>(null);
  const [modalError, setModalError] = useState<HumanizedError | null>(null);
  const [testResult, setTestResult] = useState<CheckItemResult | null>(null);
  const [testing, setTesting] = useState(false);
  const [saving, setSaving] = useState(false);

  const openCreateForm = () => {
    setEditingId(null);
    setName("");
    setHost("");
    setPortText("");
    setAuthEnabled(true);
    setUsername("");
    setPassword("");
    setHasSavedPassword(false);
    setShowPassword(false);
    setQuickPaste("");
    setPasteNotice(null);
    setModalError(null);
    setTestResult(null);
    setIsFormOpen(true);
  };

  const openEditForm = (p: ProxyView) => {
    setEditingId(p.id);
    setName(p.name);
    setHost(p.host);
    setPortText(String(p.port));
    setAuthEnabled(p.authEnabled);
    setUsername(p.username);
    setPassword(""); // 零明文持有：编辑时留空表示沿用已加密旧密码
    setHasSavedPassword(p.hasPassword);
    setShowPassword(false);
    setQuickPaste("");
    setPasteNotice(null);
    setModalError(null);
    setTestResult(null);
    setIsFormOpen(true);
  };

  // 实时表单校验
  const validationMessage = useMemo(() => {
    if (!isFormOpen) return null;
    if (!name.trim()) return "请填写配置名称（如：美国静态住宅 01）";
    const hostErr = validateHostClientSide(host);
    if (hostErr) return hostErr;
    const trimmedPort = portText.trim();
    if (!trimmedPort || !/^\d+$/.test(trimmedPort)) {
      return "端口号必须为 1–65535 之间的整数";
    }
    const portNum = Number(trimmedPort);
    if (portNum < 1 || portNum > 65535) {
      return "端口号必须在 1–65535 范围内";
    }
    if (authEnabled) {
      if (!username.trim()) return "开启认证后代理用户名不能为空";
      if (new TextEncoder().encode(username.trim()).length > 255) {
        return "用户名 UTF-8 长度不能超过 255 字节";
      }
      if (!editingId || !hasSavedPassword) {
        if (!password) return "新建带认证代理时密码不能为空";
      }
      if (password && new TextEncoder().encode(password).length > 255) {
        return "密码 UTF-8 长度不能超过 255 字节";
      }
    }
    return null;
  }, [isFormOpen, name, host, portText, authEnabled, username, password, editingId, hasSavedPassword]);

  // 用于测试连接（允许名称暂未填时也能快速测连通）
  const canTestConnection = useMemo(() => {
    if (validateHostClientSide(host)) return false;
    const p = Number(portText.trim());
    if (!/^\d+$/.test(portText.trim()) || p < 1 || p > 65535) return false;
    if (authEnabled) {
      if (!username.trim()) return false;
      if (!password && (!editingId || !hasSavedPassword)) return false;
    }
    return true;
  }, [host, portText, authEnabled, username, password, editingId, hasSavedPassword]);

  const handleQuickParse = async () => {
    setModalError(null);
    setPasteNotice(null);
    if (!quickPaste.trim()) return;
    try {
      const parsed = await api.parseProxyText(quickPaste);
      setHost(parsed.host);
      setPortText(String(parsed.port));
      setAuthEnabled(parsed.authEnabled);
      setUsername(parsed.username);
      setPassword(parsed.password);
      if (!name.trim()) {
        setName(`SOCKS5 节点 (${parsed.host})`);
      }
      setPasteNotice("已自动解析并回填代理信息，请确认后点击保存");
      setTestResult(null);
    } catch (err) {
      setModalError(normalizeError(err));
    }
  };

  const buildPayload = (): SaveProxyInput => ({
    id: editingId,
    name: name.trim() || "临时测试节点",
    host: host.trim(),
    port: Number(portText.trim()),
    authEnabled,
    username: username.trim(),
    password: password ? password : null,
  });

  const handleTestConnection = async () => {
    setTesting(true);
    setModalError(null);
    setTestResult(null);
    try {
      const res = await api.testProxyConnection(buildPayload());
      setTestResult(res);
    } catch (err) {
      setModalError(normalizeError(err));
    } finally {
      setTesting(false);
    }
  };

  const handleSave = async () => {
    if (validationMessage) return;
    setSaving(true);
    setModalError(null);
    try {
      const saved = await api.saveProxy(buildPayload());
      const wasActiveOrFirst =
        proxies.length === 0 || saved.id === activeProxyId;
      await onChanged(wasActiveOrFirst);
      setIsFormOpen(false);
    } catch (err) {
      setModalError(normalizeError(err));
    } finally {
      setSaving(false);
    }
  };

  const handleActivate = async (id: string) => {
    setModalError(null);
    try {
      await api.setActiveProxy(id);
      await onChanged(true);
    } catch (err) {
      setModalError(normalizeError(err));
    }
  };

  const handleDuplicate = async (id: string) => {
    setModalError(null);
    try {
      await api.duplicateProxy(id);
      await onChanged(false);
    } catch (err) {
      setModalError(normalizeError(err));
    }
  };

  const handleDelete = async (p: ProxyView) => {
    setModalError(null);
    try {
      const wasActive = p.id === activeProxyId;
      const nextActive = await api.deleteProxy(p.id);
      await onChanged(wasActive && nextActive !== null);
    } catch (err) {
      setModalError(normalizeError(err));
    }
  };

  return (
    <div className="modal-backdrop">
      <div className="modal-card modal-lg">
        <div className="modal-header">
          <h3>
            {isFormOpen
              ? editingId
                ? "编辑 SOCKS5 代理配置"
                : "新建 SOCKS5 代理配置"
              : IS_MAC
                ? "多套代理配置管理 (本机硬件绑定加密存储)"
                : "多套代理配置管理 (DPAPI 加密存储)"}
          </h3>
          <button type="button" className="btn-icon-close" onClick={onClose}>
            ×
          </button>
        </div>

        <div className="modal-body">
          {modalError && (
            <ErrorBanner
              error={modalError}
              onDismiss={() => setModalError(null)}
            />
          )}

          {!isFormOpen ? (
            <div className="proxy-list-section">
              <div className="section-toolbar">
                <span className="muted-hint">
                  共 {proxies.length} 套配置 · 每套配置拥有独立浏览器隔离目录（Cookie 与登录态互不串号）
                </span>
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={openCreateForm}
                >
                  + 新增代理配置
                </button>
              </div>

              {proxies.length === 0 ? (
                <div className="empty-box">
                  <p>当前尚未保存任何代理配置。</p>
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={openCreateForm}
                  >
                    立即添加第一套代理
                  </button>
                </div>
              ) : (
                <div className="proxy-table">
                  {proxies.map((p) => {
                    const isActive = p.id === activeProxyId;
                    const isRunning = p.id === runningProxyId;
                    return (
                      <div
                        key={p.id}
                        className={`proxy-row ${isActive ? "active" : ""}`}
                      >
                        <div className="proxy-row-info">
                          <div className="proxy-row-title">
                            <strong>{p.name}</strong>
                            {isActive && (
                              <span className="tag tag-green">当前激活</span>
                            )}
                            {isRunning && (
                              <span className="tag tag-blue">浏览器运行中</span>
                            )}
                            <span className="tag tag-outline">
                              {p.authEnabled ? "RFC1929 认证" : "无认证"}
                            </span>
                          </div>
                          <div className="proxy-row-sub">
                            socks5://{p.host}:{p.port}
                            {p.authEnabled && p.username
                              ? ` · 账号: ${p.username}`
                              : ""}
                          </div>
                        </div>
                        <div className="proxy-row-ops">
                          {!isActive && (
                            <button
                              type="button"
                              className="btn btn-sm btn-secondary"
                              onClick={() => void handleActivate(p.id)}
                            >
                              切换启用
                            </button>
                          )}
                          <button
                            type="button"
                            className="btn btn-sm btn-ghost"
                            onClick={() => openEditForm(p)}
                          >
                            编辑
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm btn-ghost"
                            onClick={() => void handleDuplicate(p.id)}
                          >
                            复制
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm btn-danger-ghost"
                            onClick={() => void handleDelete(p)}
                          >
                            删除
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          ) : (
            <div className="proxy-form">
              <div className="quick-paste-box">
                <label className="form-label">
                  快捷粘贴解析（支持 <code>host:port:user:pass</code> 或{" "}
                  <code>socks5://user:pass@host:port</code>，兼容特殊字符密码）
                </label>
                <div className="input-group">
                  <input
                    type="text"
                    className="form-input"
                    placeholder="粘贴完整代理串到此处一键解析..."
                    value={quickPaste}
                    onChange={(e) => setQuickPaste(e.target.value)}
                  />
                  <button
                    type="button"
                    className="btn btn-secondary"
                    onClick={() => void handleQuickParse()}
                  >
                    解析填入
                  </button>
                </div>
                {pasteNotice && (
                  <div className="success-hint">{pasteNotice}</div>
                )}
              </div>

              <div className="form-grid">
                <div className="form-field full-width">
                  <label className="form-label">配置名称 *</label>
                  <input
                    type="text"
                    className="form-input"
                    placeholder="例如：美国静态住宅 01"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                  />
                </div>

                <div className="form-field">
                  <label className="form-label">
                    SOCKS5 主机地址 (域名 / IPv4 / IPv6) *
                  </label>
                  <input
                    type="text"
                    className="form-input"
                    placeholder="127.0.0.1"
                    value={host}
                    onChange={(e) => {
                      setHost(e.target.value);
                      setTestResult(null);
                    }}
                  />
                </div>

                <div className="form-field">
                  <label className="form-label">端口 (1–65535) *</label>
                  <input
                    type="text"
                    inputMode="numeric"
                    className="form-input"
                    placeholder="1080"
                    value={portText}
                    onChange={(e) => {
                      setPortText(e.target.value);
                      setTestResult(null);
                    }}
                  />
                </div>
              </div>

              <div className="switch-row">
                <label className="checkbox-label">
                  <input
                    type="checkbox"
                    checked={authEnabled}
                    onChange={(e) => {
                      setAuthEnabled(e.target.checked);
                      setTestResult(null);
                    }}
                  />
                  <span>开启用户名 / 密码认证 (RFC 1929)</span>
                </label>
              </div>

              {authEnabled && (
                <div className="form-grid">
                  <div className="form-field">
                    <label className="form-label">代理用户名 *</label>
                    <input
                      type="text"
                      className="form-input"
                      placeholder="输入代理账号"
                      value={username}
                      onChange={(e) => {
                        setUsername(e.target.value);
                        setTestResult(null);
                      }}
                    />
                  </div>

                  <div className="form-field">
                    <label className="form-label">
                      代理密码 {editingId && hasSavedPassword ? "(留空保持原密码)" : "*"}
                    </label>
                    <div className="input-group">
                      <input
                        type={showPassword ? "text" : "password"}
                        className="form-input"
                        placeholder={
                          editingId && hasSavedPassword
                            ? "已加密保存，留空则保持不变"
                            : IS_MAC
                              ? "输入代理密码（采用本机硬件绑定 AEAD 加密）"
                              : "输入代理密码（采用 Windows DPAPI 加密）"
                        }
                        value={password}
                        onChange={(e) => {
                          setPassword(e.target.value);
                          setTestResult(null);
                        }}
                      />
                      <button
                        type="button"
                        className="btn btn-ghost"
                        onClick={() => setShowPassword((v) => !v)}
                      >
                        {showPassword ? "隐藏" : "显示"}
                      </button>
                    </div>
                  </div>
                </div>
              )}

              {validationMessage && (
                <div className="validation-tip">提示：{validationMessage}</div>
              )}

              {testResult && (
                <div className="inline-test-result">
                  {testResult.status === "green" ? (
                    <div className="test-pass-banner">
                      ✓ 代理连接测试通过：{testResult.summary}
                    </div>
                  ) : testResult.error ? (
                    <ErrorBanner error={testResult.error} />
                  ) : (
                    <div className="validation-tip">
                      连接未通过：{testResult.summary}
                    </div>
                  )}
                </div>
              )}

              <div className="modal-footer-split">
                <div>
                  {proxies.length > 0 && (
                    <button
                      type="button"
                      className="btn btn-ghost"
                      onClick={() => setIsFormOpen(false)}
                    >
                      ← 返回配置列表
                    </button>
                  )}
                </div>
                <div className="btn-row">
                  <button
                    type="button"
                    className="btn btn-secondary"
                    disabled={!canTestConnection || testing}
                    onClick={() => void handleTestConnection()}
                  >
                    {testing ? "正在测试握手..." : "测试连接"}
                  </button>
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={Boolean(validationMessage) || saving}
                    onClick={() => void handleSave()}
                  >
                    {saving ? "加密保存中..." : "保存配置"}
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

// ============================================================================
// 2. 三分类脱敏日志查看器（需求文档 5.4）
// ============================================================================

export function LogViewerModal({ onClose }: { onClose: () => void }) {
  const [kind, setKind] = useState<LogKind>("check");
  const [lines, setLines] = useState<string[]>([]);
  const [loading, setLoading] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<HumanizedError | null>(null);

  const loadLogs = async (targetKind: LogKind) => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.readLog(targetKind, 500);
      setLines(data);
    } catch (err) {
      setError(normalizeError(err));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadLogs(kind);
  }, [kind]);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(lines.join("\n"));
      setNotice("已复制当前分类脱敏日志到剪贴板");
      setTimeout(() => setNotice(null), 2500);
    } catch {
      setNotice("复制失败，请使用导出功能保存文件");
    }
  };

  const handleCopyDiagnostics = async () => {
    setError(null);
    try {
      const reportText = await api.getDiagnosticReport();
      await navigator.clipboard.writeText(reportText);
      setNotice(
        "✓ 已复制脱敏诊断信息到剪贴板（节点密码、敏感代理地址与完整授权码均已 *** 脱敏）",
      );
      setTimeout(() => setNotice(null), 3500);
    } catch (err) {
      setError(normalizeError(err));
    }
  };

  const handleExport = async () => {
    setError(null);
    try {
      const path = await api.exportLog(kind);
      if (path) {
        setNotice(`已导出至: ${path}`);
      }
    } catch (err) {
      setError(normalizeError(err));
    }
  };

  const handleClear = async () => {
    setError(null);
    try {
      await api.clearLog(kind);
      setLines([]);
      setNotice("已清空当前分类日志");
    } catch (err) {
      setError(normalizeError(err));
    }
  };

  return (
    <div className="modal-backdrop">
      <div className="modal-card modal-lg">
        <div className="modal-header">
          <h3>系统分类日志（强制脱敏 · 最近 500 行）</h3>
          <button type="button" className="btn-icon-close" onClick={onClose}>
            ×
          </button>
        </div>

        <div className="modal-body">
          <div className="tabs-toolbar">
            <div className="tab-group">
              {(
                [
                  ["check", "检测日志 (check.log)"],
                  ["launch", "启动日志 (launch.log)"],
                  ["app", "应用日志 (app.log)"],
                ] as [LogKind, string][]
              ).map(([k, label]) => (
                <button
                  key={k}
                  type="button"
                  className={`tab-btn ${kind === k ? "active" : ""}`}
                  onClick={() => {
                    setNotice(null);
                    setKind(k);
                  }}
                >
                  {label}
                </button>
              ))}
            </div>

            <div className="btn-row">
              <button
                type="button"
                className="btn btn-sm btn-primary"
                onClick={() => void handleCopyDiagnostics()}
              >
                复制脱敏诊断信息
              </button>
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                onClick={() => void loadLogs(kind)}
              >
                刷新
              </button>
              <button
                type="button"
                className="btn btn-sm btn-secondary"
                disabled={lines.length === 0}
                onClick={() => void handleCopy()}
              >
                一键复制
              </button>
              <button
                type="button"
                className="btn btn-sm btn-secondary"
                disabled={lines.length === 0}
                onClick={() => void handleExport()}
              >
                导出文件
              </button>
              <button
                type="button"
                className="btn btn-sm btn-danger-ghost"
                disabled={lines.length === 0}
                onClick={() => void handleClear()}
              >
                清空当前分类
              </button>
            </div>
          </div>

          {notice && <div className="success-hint">{notice}</div>}
          {error && (
            <ErrorBanner error={error} onDismiss={() => setError(null)} />
          )}

          <div className="log-console">
            {loading ? (
              <div className="log-empty">正在读取日志...</div>
            ) : lines.length === 0 ? (
              <div className="log-empty">当前分类暂无日志记录</div>
            ) : (
              lines.map((line, idx) => {
                const cls = line.includes("[ERROR]")
                  ? "log-line error"
                  : line.includes("[WARN]")
                    ? "log-line warn"
                    : "log-line";
                return (
                  <div key={idx} className={cls}>
                    {line}
                  </div>
                );
              })
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

// ============================================================================
// 3. 一键净化环境弹窗（分级安全清理 + 自动重建与防泄露隐私锁死）
// ============================================================================

export function PurifyEnvModal({
  isFirstTimeGuide,
  browserRunning,
  activeProxyName,
  onClose,
  onPurified,
}: {
  isFirstTimeGuide: boolean;
  browserRunning: boolean;
  activeProxyName: string | null;
  onClose: () => void;
  onPurified: (summary: PurifySummary) => Promise<void>;
}) {
  const [options, setOptions] = useState<PurifyEnvOptions>({
    cleanCurrentNodeAndDesktop: true,
    cleanAllNodesSandbox: false,
    resetClaudeCliAuth: false,
  });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<HumanizedError | null>(null);
  const [result, setResult] = useState<PurifySummary | null>(null);

  const anySelected =
    options.cleanCurrentNodeAndDesktop ||
    options.cleanAllNodesSandbox ||
    options.resetClaudeCliAuth;

  const handleExecute = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await api.purifyEnvironment(options);
      await onPurified(res);
      setResult(res);
    } catch (err) {
      setError(normalizeError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="modal-backdrop">
      <div className="modal-card">
        <div className="modal-header">
          <h3 className="modal-title-with-icon">
            <SparklesIcon size={16} className="text-amber" />
            <span>
              一键净化环境{isFirstTimeGuide ? "（首次安装必做）" : ""}
            </span>
          </h3>
          <button
            type="button"
            className="btn-icon-close"
            onClick={onClose}
            aria-label="关闭"
          >
            <XIcon size={16} />
          </button>
        </div>

        <div className="modal-body">
          {error && (
            <ErrorBanner error={error} onDismiss={() => setError(null)} />
          )}

          {result ? (
            <div className="result-state-box">
              <div className="test-pass-banner">
                <strong>{result.headline}</strong>
                <div style={{ marginTop: 6, lineHeight: 1.55 }}>
                  若用于注册或切换新账号，请确保同时更换干净的独立 IP。
                </div>
              </div>

              {result.cleanedItems.length > 0 && (
                <div className="result-detail-card">
                  <div className="result-detail-title">本次净化执行明细</div>
                  <ul className="result-list">
                    {result.cleanedItems.map((item, idx) => (
                      <li key={idx}>
                        <CheckIcon size={13} className="text-green" />
                        <span>{item}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {result.warnings.length > 0 && (
                <div className="warning-item">
                  <strong>部分残余目录跳过提示</strong>
                  {result.warnings.map((w, i) => (
                    <p key={i}>{w}</p>
                  ))}
                </div>
              )}

              <div className="modal-footer">
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={onClose}
                >
                  我知道了
                </button>
              </div>
            </div>
          ) : (
            <>
              <div className="info-note-card">
                {browserRunning
                  ? "检测到安全浏览器正在运行：点击净化后将自动安全关闭本软件隔离进程，再清理残余数据。"
                  : "物理分层保护：本操作绝不删除永久配置区（激活码、代理节点），也绝不触碰 Chrome / Edge / Safari / 系统自带 Brave 数据。"}
              </div>

              <div className="checklist-group">
                <label className="checkbox-card checkbox-card-default">
                  <input
                    type="checkbox"
                    checked={options.cleanCurrentNodeAndDesktop}
                    onChange={(e) =>
                      setOptions((o) => ({
                        ...o,
                        cleanCurrentNodeAndDesktop: e.target.checked,
                      }))
                    }
                  />
                  <div>
                    <div className="checkbox-title">
                      默认清理：当前节点隔离沙盒 + 官方 Claude 桌面端残余
                    </div>
                    <div className="checkbox-desc">
                      {activeProxyName
                        ? `清空「${activeProxyName}」独立沙盒并清理官方 Claude 桌面端残余缓存，随后自动重建沙盒并锁定 Brave 禁定位与 WebRTC 防泄露策略。`
                        : "清理官方 Claude 桌面端残余缓存并重建全新隔离沙盒区。"}
                    </div>
                  </div>
                </label>

                <label className="checkbox-card">
                  <input
                    type="checkbox"
                    checked={options.cleanAllNodesSandbox}
                    onChange={(e) =>
                      setOptions((o) => ({
                        ...o,
                        cleanAllNodesSandbox: e.target.checked,
                      }))
                    }
                  />
                  <div>
                    <div className="checkbox-title">
                      同时清理全部代理节点的沙盒数据（可选）
                    </div>
                    <div className="checkbox-desc">
                      将清空所有代理节点与多账号独立环境下的浏览器登录态（默认不勾选，保护多号物理隔离用户）。
                    </div>
                  </div>
                </label>

                <label className="checkbox-card">
                  <input
                    type="checkbox"
                    checked={options.resetClaudeCliAuth}
                    onChange={(e) =>
                      setOptions((o) => ({
                        ...o,
                        resetClaudeCliAuth: e.target.checked,
                      }))
                    }
                  />
                  <div>
                    <div className="checkbox-title">
                      重置 Claude CLI 登录认证缓存（可选）
                    </div>
                    <div className="checkbox-desc">
                      仅清理 <code>~/.claude</code> 中的登录态/会话凭证缓存，
                      <strong>
                        严禁删除您自定义的指令规则或 <code>CLAUDE.md</code>
                      </strong>
                      。
                    </div>
                  </div>
                </label>
              </div>

              <div className="modal-footer">
                <button
                  type="button"
                  className="btn btn-ghost"
                  disabled={busy}
                  onClick={onClose}
                >
                  取消
                </button>
                <button
                  type="button"
                  className="btn btn-amber-solid"
                  disabled={!anySelected || busy}
                  onClick={() => void handleExecute()}
                >
                  {busy ? "正在精准清理并重建..." : "立即净化环境"}
                </button>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

// ============================================================================
// 4. 应用设置弹窗（外观主题 / 托盘驻留 / 开机静默自启 / 安全巡检 / Brave 路径 / 版本更新）
// ============================================================================

export function SettingsModal({
  settings,
  appVersion,
  latestUpdate,
  onUpdateChecked,
  onPreviewTheme,
  onClose,
  onSaved,
}: {
  settings: AppSettings;
  appVersion: string;
  latestUpdate: UpdateCheckOutcome | null;
  onUpdateChecked: (outcome: UpdateCheckOutcome) => void;
  onPreviewTheme: (mode: ThemeMode) => void;
  onClose: () => void;
  onSaved: (s: AppSettings) => void;
}) {
  const [themeMode, setThemeMode] = useState<ThemeMode>(settings.themeMode);
  const [closeToTray, setCloseToTray] = useState(settings.closeToTray);
  const [safeMode, setSafeMode] = useState(settings.safeModeEnabled);
  const [autoStart, setAutoStart] = useState(settings.autoStartEnabled);
  const [intervalSec, setIntervalSec] = useState(settings.watchdogIntervalSec);
  const [browserPath, setBrowserPath] = useState(
    settings.customBrowserPath ?? "",
  );
  const [saving, setSaving] = useState(false);
  const [picking, setPicking] = useState(false);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [manualUpdateNote, setManualUpdateNote] = useState<string | null>(null);
  const [error, setError] = useState<HumanizedError | null>(null);

  const handleCancel = () => {
    // 取消时回滚预览外观，保持与持久化配置一致
    onPreviewTheme(settings.themeMode);
    onClose();
  };

  const handlePickBrave = async () => {
    setPicking(true);
    setError(null);
    try {
      const status = await api.pickBravePath();
      if (status?.path) {
        const updated = await api.getAppState();
        setBrowserPath(updated.settings.customBrowserPath ?? status.path);
        onSaved(updated.settings);
      }
    } catch (err) {
      setError(normalizeError(err));
    } finally {
      setPicking(false);
    }
  };

  const handleManualCheckUpdate = async () => {
    setCheckingUpdate(true);
    setManualUpdateNote(null);
    try {
      const outcome = await api.checkAppUpdate();
      onUpdateChecked(outcome);
      if (outcome.status === "updateAvailable") {
        setManualUpdateNote(
          `发现新版本 v${outcome.latestVersion}，可点击右侧按钮前往下载`,
        );
      } else if (outcome.status === "upToDate") {
        setManualUpdateNote(`当前已是最新版本 (v${outcome.currentVersion})`);
      } else {
        setManualUpdateNote("暂无法连接更新服务，请稍后重试");
      }
    } catch {
      setManualUpdateNote("暂无法连接更新服务，请稍后重试");
    } finally {
      setCheckingUpdate(false);
    }
  };

  const handleSave = async () => {
    setSaving(true);
    setError(null);
    try {
      const updated = await api.updateSettings({
        themeMode,
        closeToTray,
        safeModeEnabled: safeMode,
        autoStartEnabled: autoStart,
        watchdogIntervalSec: intervalSec,
        customBrowserPath: browserPath.trim() ? browserPath.trim() : null,
      });
      onSaved(updated);
      onClose();
    } catch (err) {
      setError(normalizeError(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="modal-backdrop">
      <div className="modal-card">
        <div className="modal-header">
          <h3>应用与安全设置</h3>
          <button
            type="button"
            className="btn-icon-close"
            onClick={handleCancel}
          >
            <XIcon size={16} />
          </button>
        </div>

        <div className="modal-body">
          {error && (
            <ErrorBanner error={error} onDismiss={() => setError(null)} />
          )}

          {/* 1. 苹果风三档外观选择器 */}
          <div className="form-field">
            <label className="form-label">外观主题（自动联动原生标题栏）</label>
            <div className="segmented-group">
              {(
                [
                  ["system", "跟随系统 (默认)"],
                  ["light", "浅色"],
                  ["dark", "深色"],
                ] as [ThemeMode, string][]
              ).map(([mode, label]) => (
                <button
                  key={mode}
                  type="button"
                  className={`segment-btn ${themeMode === mode ? "active" : ""}`}
                  onClick={() => {
                    setThemeMode(mode);
                    onPreviewTheme(mode);
                  }}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <div className="settings-divider" />

          {/* 2. 安全守护、托盘驻留与开机静默自启 */}
          <div className="form-field">
            <label className="checkbox-label">
              <input
                type="checkbox"
                checked={safeMode}
                onChange={(e) => setSafeMode(e.target.checked)}
              />
              <span>启用安全模式（IP/DNS 泄露与掉线自动熔断保护，强烈推荐）</span>
            </label>
          </div>

          <div className="form-field">
            <label className="checkbox-label">
              <input
                type="checkbox"
                checked={closeToTray}
                onChange={(e) => setCloseToTray(e.target.checked)}
              />
              <span>
                关闭窗口时最小化到{IS_MAC ? "顶部菜单栏" : "系统托盘"}
                （默认开启，持续保持本地转发与 45s 巡检）
              </span>
            </label>
          </div>

          <div className="form-field">
            <label className="checkbox-label">
              <input
                type="checkbox"
                checked={autoStart}
                onChange={(e) => setAutoStart(e.target.checked)}
              />
              <span>
                开机静默自启（自动初始化本地转发并静默驻留
                {IS_MAC ? "菜单栏" : "托盘"}，不弹窗打扰）
              </span>
            </label>
          </div>

          <div className="form-field" style={{ marginTop: 4 }}>
            <label className="form-label">后台安全巡检周期</label>
            <div className="segmented-group">
              {[30, 45, 60].map((sec) => (
                <button
                  key={sec}
                  type="button"
                  className={`segment-btn ${intervalSec === sec ? "active" : ""}`}
                  onClick={() => setIntervalSec(sec)}
                >
                  {sec} 秒{sec === 45 ? " (默认)" : ""}
                </button>
              ))}
            </div>
          </div>

          <div className="settings-divider" />

          {/* 3. 自定义 Brave 路径 */}
          <div className="form-field">
            <label className="form-label">
              {IS_MAC
                ? "手动指定 Brave 浏览器路径（支持 Brave Browser.app，留空自动探测）"
                : "手动指定 Brave 可执行文件路径（留空则自动探测系统 Brave）"}
            </label>
            <div className="input-group">
              <input
                type="text"
                className="form-input"
                placeholder={
                  IS_MAC
                    ? "例如 /Applications/Brave Browser.app"
                    : "例如 C:\\Program Files\\BraveSoftware\\Brave-Browser\\Application\\brave.exe"
                }
                value={browserPath}
                onChange={(e) => setBrowserPath(e.target.value)}
              />
              <button
                type="button"
                className="btn btn-secondary"
                disabled={picking}
                onClick={() => void handlePickBrave()}
              >
                <FolderOpenIcon size={14} />
                <span>{picking ? "选择中..." : "浏览"}</span>
              </button>
            </div>
            <div className="muted-hint" style={{ marginTop: 4 }}>
              为保障账号防封安全，本客户端强制仅使用 Brave 安全隔离浏览器。{" "}
              <button
                type="button"
                className="btn-link"
                onClick={() =>
                  void api.openExternal("https://brave.com/download/")
                }
              >
                打开 Brave 官方下载页
              </button>
            </div>
          </div>

          <div className="settings-divider" />

          {/* 4. 轻量版本更新检查 */}
          <div className="update-status-row">
            <div className="update-status-info">
              <span className="update-status-title tabular-nums">
                当前版本 v{appVersion}
              </span>
              <span className="update-status-sub">
                {manualUpdateNote
                  ? manualUpdateNote
                  : latestUpdate?.status === "updateAvailable"
                    ? `发现新版本 v${latestUpdate.latestVersion}`
                    : "启动后静默检查新版本，弱网环境自动跳过"}
              </span>
            </div>
            <div className="btn-row">
              {latestUpdate?.status === "updateAvailable" && (
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  onClick={() => void api.openExternal(latestUpdate.releaseUrl)}
                >
                  <span>前往下载</span>
                  <ArrowUpRightIcon size={13} />
                </button>
              )}
              <button
                type="button"
                className="btn btn-sm btn-secondary"
                disabled={checkingUpdate}
                onClick={() => void handleManualCheckUpdate()}
              >
                <RefreshIcon size={13} />
                <span>{checkingUpdate ? "检查中..." : "检查更新"}</span>
              </button>
            </div>
          </div>

          <div className="modal-footer">
            <button
              type="button"
              className="btn btn-ghost"
              onClick={handleCancel}
            >
              取消
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={saving}
              onClick={() => void handleSave()}
            >
              {saving ? "保存中..." : "保存设置"}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

// ============================================================================
// 4.5 隔离环境 × 出口国家「防串号提醒」二次确认弹窗
// ============================================================================

export function CountrySwitchModal({
  prompt,
  onCancel,
  onConfirmSwitch,
}: {
  prompt: CountrySwitchPrompt;
  onCancel: () => void;
  onConfirmSwitch: () => void;
}) {
  return (
    <div className="modal-backdrop">
      <div className="modal-card">
        <div className="modal-header">
          <h3 className="modal-title-with-icon">
            <AlertTriangleIcon size={16} className="text-amber" />
            <span>出口地区变更 · 防串号风控提醒</span>
          </h3>
          <button type="button" className="btn-icon-close" onClick={onCancel}>
            <XIcon size={16} />
          </button>
        </div>

        <div className="modal-body">
          <div className="country-switch-compare">
            <div className="country-switch-node">
              <span className="country-switch-label">
                隔离环境「{prompt.envName}」上次绑定地区
              </span>
              <strong className="country-switch-value">
                {prompt.previousRegionName}
              </strong>
            </div>
            <span className="country-switch-arrow">→</span>
            <div className="country-switch-node">
              <span className="country-switch-label">当前代理检测出口地区</span>
              <strong className="country-switch-value text-amber">
                {prompt.currentRegionName}
              </strong>
            </div>
          </div>

          <div className="warning-item">
            <strong>跨国家使用同一隔离环境可能触发账号风控或串号</strong>
            <p>
              若您并非刻意切换地区，建议先取消并检查上方所选代理节点；若确需切换至新地区，确认后将自动重新对齐时区（
              <code>{prompt.targetTimezone}</code>）与语言（
              <code>{prompt.targetLang}</code>）后再启动，并更新该环境的地区绑定记录。
            </p>
          </div>

          <div className="modal-footer">
            <button
              type="button"
              className="btn btn-warning-solid"
              onClick={onConfirmSwitch}
            >
              确认切换并重新对齐时区/语言
            </button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={onCancel}
            >
              取消并检查代理
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

// ============================================================================
// 5. 启动风险确认弹窗（非关键项黄灯确认 / 强制启动高危二次确认）
// ============================================================================

export function RiskConfirmModal({
  mode,
  warnings,
  onCancel,
  onConfirm,
}: {
  mode: "non_critical_warn" | "force_bypass";
  warnings: CheckItemResult[];
  onCancel: () => void;
  onConfirm: () => void;
}) {
  return (
    <div className="modal-backdrop">
      <div className="modal-card">
        <div className="modal-header">
          <h3 className="modal-title-with-icon">
            <AlertTriangleIcon
              size={16}
              className={mode === "force_bypass" ? "text-red" : "text-amber"}
            />
            <span>
              {mode === "non_critical_warn"
                ? "检测到非阻断项风险提示"
                : "高危操作 · 强行启动确认"}
            </span>
          </h3>
          <button type="button" className="btn-icon-close" onClick={onCancel}>
            <XIcon size={16} />
          </button>
        </div>

        <div className="modal-body">
          {mode === "non_critical_warn" ? (
            <>
              <p className="confirm-desc">
                关键连通项（代理连接、出口国家、Claude 可访问）均已通过，但以下非关键项存在风险警告：
              </p>
              <div className="warning-list">
                {warnings.map((w) => (
                  <div key={w.id} className="warning-item">
                    <strong>
                      0{w.index} {w.title}：{w.summary}
                    </strong>
                    {w.error && <p>{w.error.userMessage}</p>}
                  </div>
                ))}
              </div>
            </>
          ) : (
            <p className="confirm-warning-text">
              当前网络环境未通过安全检测，强行启动极易导致 Claude
              账号被封。非受保护环境下操作后果自负，确认继续吗？（本次操作将记入{" "}
              <code>launch.log</code>）
            </p>
          )}

          <div className="modal-footer">
            <button type="button" className="btn btn-ghost" onClick={onCancel}>
              取消启动
            </button>
            <button
              type="button"
              className={
                mode === "force_bypass"
                  ? "btn btn-danger-solid"
                  : "btn btn-warning-solid"
              }
              onClick={onConfirm}
            >
              {mode === "non_critical_warn"
                ? "知晓风险，继续启动"
                : "已知晓风险，确认继续"}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

// ============================================================================
// 6. 窗口关闭保护弹窗 & 安全熔断即时告警弹窗（需求文档 5.2 & 8.3）
// ============================================================================

export function WindowCloseProtectionModal({
  source = "window_close",
  onCancel,
  onMinimizeToTray,
  onConfirmExit,
}: {
  source?: "window_close" | "tray_exit";
  onCancel: () => void;
  onMinimizeToTray: () => void;
  onConfirmExit: () => void;
}) {
  const isTrayExit = source === "tray_exit";
  return (
    <div className="modal-backdrop">
      <div className="modal-card">
        <div className="modal-header">
          <h3>
            {isTrayExit
              ? "确认退出客户端？"
              : "安全浏览器正在受保护运行中"}
          </h3>
          <button type="button" className="btn-icon-close" onClick={onCancel}>
            <XIcon size={16} />
          </button>
        </div>
        <div className="modal-body">
          <p className="confirm-desc">
            {isTrayExit
              ? "当前仍有由本客户端托管运行的隔离 Brave 实例。退出客户端将中断本地安全转发并优雅关闭该隔离浏览器（自动清理锁文件，不留残留）。"
              : "当前安全浏览器正在通过本地转发器运行。请选择关闭窗口的方式："}
          </p>
          <div className="close-choice-box">
            <button
              type="button"
              className="choice-card recommended"
              onClick={onMinimizeToTray}
            >
              <div className="choice-title">
                {IS_MAC
                  ? "继续在顶部菜单栏后台运行（推荐）"
                  : "最小化到系统托盘继续运行（推荐）"}
              </div>
              <div className="choice-sub">
                隐藏主窗口，持续维持本地代理转发与 IP/DNS 泄露自动熔断保护
              </div>
            </button>

            <button
              type="button"
              className="choice-card danger"
              onClick={onConfirmExit}
            >
              <div className="choice-title">确认退出客户端</div>
              <div className="choice-sub">
                优雅关闭当前隔离安全浏览器、清理隔离进程锁并停止本地安全转发
              </div>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

export function WatchdogAlertModal({
  alert,
  onDismiss,
  onRecheckNow,
}: {
  alert: WatchdogAlertPayload;
  onDismiss: () => void;
  onRecheckNow: () => void;
}) {
  return (
    <div className="modal-backdrop">
      <div className="modal-card modal-alert-danger">
        <div className="modal-header">
          <h3>🚨 安全自动熔断已触发</h3>
          <button type="button" className="btn-icon-close" onClick={onDismiss}>
            ×
          </button>
        </div>
        <div className="modal-body">
          <div className="trip-headline">{alert.notificationBody}</div>
          <div className="muted-hint" style={{ marginBottom: 12 }}>
            触发时间：{alert.triggeredAt} · 本地转发器与安全浏览器进程树已原子切断
          </div>
          <ErrorBanner error={alert.bannerError} />
          <div className="modal-footer">
            <button type="button" className="btn btn-ghost" onClick={onDismiss}>
              稍后处理
            </button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => {
                onDismiss();
                onRecheckNow();
              }}
            >
              立即重新检测解锁
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

// ============================================================================
// 7. 新建多账号独立浏览器环境弹窗
// ============================================================================

export function CreateBrowserEnvModal({
  suggestedName,
  onClose,
  onCreated,
}: {
  suggestedName: string;
  onClose: () => void;
  onCreated: (
    envs: { id: string; name: string }[],
    activeId: string,
    createdName: string,
  ) => void;
}) {
  const [envName, setEnvName] = useState(suggestedName);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<HumanizedError | null>(null);

  const handleSubmit = async () => {
    const trimmed = envName.trim();
    if (!trimmed) {
      setError({
        code: "EMPTY_ENV_NAME",
        userMessage: "请输入独立环境名称（例如：环境2）",
        technicalDetail: "",
      });
      return;
    }
    setSaving(true);
    setError(null);
    try {
      const res = await api.createBrowserEnv(trimmed);
      onCreated(res.browserEnvs, res.activeBrowserEnvId, trimmed);
      onClose();
    } catch (err) {
      setError(normalizeError(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="modal-backdrop">
      <div className="modal-card" style={{ maxWidth: 420 }}>
        <div className="modal-header">
          <h3>新建独立浏览器环境</h3>
          <button type="button" className="btn-icon-close" onClick={onClose}>
            ×
          </button>
        </div>
        <div className="modal-body">
          {error && (
            <ErrorBanner error={error} onDismiss={() => setError(null)} />
          )}
          <div className="form-field">
            <label className="form-label">环境名称</label>
            <input
              type="text"
              className="form-input"
              placeholder="例如：环境2 / 工作账号"
              value={envName}
              maxLength={24}
              autoFocus
              onChange={(e) => setEnvName(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !saving) {
                  void handleSubmit();
                }
              }}
            />
            <span className="muted-hint" style={{ marginTop: 4 }}>
              每个环境自动映射独立的浏览器数据目录，多 Claude 账号 Cookie 与本地缓存完全物理隔离。
            </span>
          </div>
          <div className="modal-footer">
            <button type="button" className="btn btn-ghost" onClick={onClose}>
              取消
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={saving || !envName.trim()}
              onClick={() => void handleSubmit()}
            >
              {saving ? "创建中..." : "创建并切换"}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

// ============================================================================
// 8. 一键修复断网弹窗（清晰告知 + 防巡检冲突 + 国内连通性回测报喜/排查）
// ============================================================================

export function NetworkRepairModal({
  onClose,
  onRepaired,
}: {
  onClose: () => void;
  onRepaired: (res: NetworkRepairResult) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<NetworkRepairResult | null>(null);
  const [showTech, setShowTech] = useState(false);
  const [error, setError] = useState<HumanizedError | null>(null);

  const handleRunRepair = async () => {
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const res = await api.repairNetwork();
      setResult(res);
      onRepaired(res);
    } catch (err) {
      setError(normalizeError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="modal-backdrop">
      <div className="modal-card">
        <div className="modal-header">
          <h3 className="modal-title-with-icon">
            <WifiWrenchIcon size={16} className="text-sky" />
            <span>一键修复断网</span>
          </h3>
          <button
            type="button"
            className="btn-icon-close"
            disabled={busy}
            onClick={onClose}
          >
            <XIcon size={16} />
          </button>
        </div>

        <div className="modal-body">
          {error && (
            <ErrorBanner error={error} onDismiss={() => setError(null)} />
          )}

          {!result ? (
            <>
              <div className="info-note-card info-note-sky">
                此操作将关闭电脑所有系统级代理开关（含其他代理工具）并刷新
                DNS，帮您立刻恢复微信与国内网页正常上网。macOS
                可能需要输入一次开机密码。
              </div>
              <div className="muted-hint" style={{ lineHeight: 1.55 }}>
                修复过程中将安全暂停后台安全巡检，避免代理状态冲突；本软件的本地回环转发服务不受破坏，下次启动安全浏览器时会自动恢复保护。
              </div>
              <div className="modal-footer">
                <button
                  type="button"
                  className="btn btn-ghost"
                  disabled={busy}
                  onClick={onClose}
                >
                  取消
                </button>
                <button
                  type="button"
                  className="btn btn-sky-solid"
                  disabled={busy}
                  onClick={() => void handleRunRepair()}
                >
                  {busy ? "正在重置代理并测试国内网络..." : "确认修复断网"}
                </button>
              </div>
            </>
          ) : (
            <>
              {result.connectivityOk && !result.cancelledByUser ? (
                <div className="test-pass-banner">
                  <div style={{ fontWeight: 700, fontSize: 14 }}>
                    {result.headline}
                  </div>
                  <div style={{ marginTop: 6, lineHeight: 1.55 }}>
                    系统代理已重置，微信与国内网页现在可正常打开。（如需使用
                    Claude，随时点击下方启动按钮即可）
                  </div>
                  {result.probeLatencyMs !== null && (
                    <div
                      className="muted-hint tabular-nums"
                      style={{ marginTop: 6, color: "var(--status-green-text)" }}
                    >
                      国内直连回测已通过 · 响应耗时 {result.probeLatencyMs}ms
                      {result.forwarderPort
                        ? ` · 本地转发 127.0.0.1:${result.forwarderPort}`
                        : ""}
                    </div>
                  )}
                  {result.portChangedWarning && (
                    <div
                      className="warning-item"
                      style={{ marginTop: 8 }}
                    >
                      {result.portChangedWarning}
                    </div>
                  )}
                </div>
              ) : (
                <div className="confirm-warning-text">
                  <div style={{ fontWeight: 700, fontSize: 14 }}>
                    {result.headline}
                  </div>
                  <div style={{ marginTop: 6 }}>{result.message}</div>
                  {result.troubleshootSteps.length > 0 && (
                    <ol className="troubleshoot-list">
                      {result.troubleshootSteps.map((step, i) => (
                        <li key={i}>{step}</li>
                      ))}
                    </ol>
                  )}
                </div>
              )}

              {result.technicalDetail && (
                <div>
                  <button
                    type="button"
                    className="btn-link"
                    onClick={() => setShowTech((v) => !v)}
                  >
                    {showTech ? "收起排查详情" : "查看重置与回测详情"}
                  </button>
                  {showTech && (
                    <pre className="human-error-tech">
                      {result.technicalDetail}
                    </pre>
                  )}
                </div>
              )}

              <div className="modal-footer">
                {(!result.connectivityOk || result.cancelledByUser) && (
                  <button
                    type="button"
                    className="btn btn-secondary"
                    disabled={busy}
                    onClick={() => void handleRunRepair()}
                  >
                    重试修复
                  </button>
                )}
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={onClose}
                >
                  {result.connectivityOk ? "完成" : "关闭"}
                </button>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

// ============================================================================
// 9. Brave 缺失零报毒半自动引导弹窗
// ============================================================================

export function BraveGuideModal({
  initialDownloadInfo,
  onClose,
  onBraveReady,
}: {
  initialDownloadInfo: BraveDownloadInfo;
  onClose: () => void;
  onBraveReady: (status: BraveDetectionStatus) => void;
}) {
  const [checking, setChecking] = useState(false);
  const [picking, setPicking] = useState(false);
  const [status, setStatus] = useState<BraveDetectionStatus | null>(null);
  const [hint, setHint] = useState<string | null>(null);
  const [error, setError] = useState<HumanizedError | null>(null);

  const info = status?.downloadInfo ?? initialDownloadInfo;

  const handleDownload = async () => {
    setError(null);
    try {
      await api.openExternal(info.downloadUrl);
      setHint(
        "已调用系统默认浏览器开始下载 Brave 官方安装包，安装完成后点击「装好了，重新检测」即可放行。",
      );
    } catch (err) {
      setError(normalizeError(err));
    }
  };

  const handleRecheck = async () => {
    setChecking(true);
    setError(null);
    setHint(null);
    try {
      const next = await api.checkBraveStatus();
      setStatus(next);
      if (next.installed) {
        onBraveReady(next);
      } else {
        setHint(
          "暂未扫描到已安装的 Brave 浏览器，请确认安装完成，或点击下方「已安装？手动选择路径」。",
        );
      }
    } catch (err) {
      setError(normalizeError(err));
    } finally {
      setChecking(false);
    }
  };

  const handlePickPath = async () => {
    setPicking(true);
    setError(null);
    setHint(null);
    try {
      const picked = await api.pickBravePath();
      if (picked) {
        setStatus(picked);
        if (picked.installed) {
          onBraveReady(picked);
        }
      }
    } catch (err) {
      setError(normalizeError(err));
    } finally {
      setPicking(false);
    }
  };

  return (
    <div className="modal-backdrop">
      <div className="modal-card">
        <div className="modal-header">
          <h3 className="modal-title-with-icon">
            <GlobeShieldIcon size={16} className="text-amber" />
            <span>需要 Brave 安全隔离浏览器</span>
          </h3>
          <button type="button" className="btn-icon-close" onClick={onClose}>
            <XIcon size={16} />
          </button>
        </div>

        <div className="modal-body">
          {error && (
            <ErrorBanner error={error} onDismiss={() => setError(null)} />
          )}

          {status?.installed ? (
            <div className="test-pass-banner">
              <div style={{ fontWeight: 700, fontSize: 14 }}>
                ✓ 已检测到 Brave 安全浏览器并亮绿灯放行！
              </div>
              <div
                className="muted-hint"
                style={{
                  marginTop: 6,
                  color: "var(--status-green-text)",
                  wordBreak: "break-all",
                }}
              >
                路径：{status.path}
              </div>
            </div>
          ) : (
            <>
              <div className="info-note-card">
                为保障 Claude 账号防封安全，本软件
                <strong>强制使用 Brave 安全隔离浏览器</strong>
                （内置防指纹隔离且永不触碰您日常浏览器的数据）。
              </div>
              <div className="platform-chip-row">
                <span className="tag tag-blue">
                  已自动匹配：{info.platformLabel} 官方直链
                </span>
                <span className="muted-hint">
                  由系统浏览器直接下载官方原版，绝不后台静默安装
                </span>
              </div>
            </>
          )}

          {hint && !status?.installed && (
            <div className="validation-tip">{hint}</div>
          )}

          {status?.installed ? (
            <div className="modal-footer">
              <button
                type="button"
                className="btn btn-primary"
                onClick={onClose}
              >
                立即返回启动
              </button>
            </div>
          ) : (
            <>
              <div className="brave-actions-stack">
                <button
                  type="button"
                  className="btn btn-hero btn-apple-accent"
                  onClick={() => void handleDownload()}
                >
                  <DownloadIcon size={16} />
                  <span>一键下载 Brave（{info.platformLabel}）</span>
                </button>
                <button
                  type="button"
                  className="btn btn-secondary"
                  style={{ height: 40 }}
                  disabled={checking}
                  onClick={() => void handleRecheck()}
                >
                  <RefreshIcon size={14} />
                  <span>{checking ? "正在扫描本机..." : "装好了，重新检测"}</span>
                </button>
              </div>

              <div className="brave-guide-links">
                <button
                  type="button"
                  className="btn-link"
                  disabled={picking}
                  onClick={() => void handlePickPath()}
                >
                  {picking ? "正在打开文件选择框..." : "已安装？手动选择路径"}
                </button>
                <button
                  type="button"
                  className="btn-link"
                  onClick={() => void api.openExternal(info.fallbackUrl)}
                >
                  打开 Brave 官网下载页
                </button>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

// ============================================================================
// 10. 内嵌「防封须知」弹窗（三大核心铁律）
// ============================================================================

export function AntiBanGuideModal({ onClose }: { onClose: () => void }) {
  const rules = [
    {
      num: "01",
      title: "邮件验证铁律",
      desc: "优先使用 6 位数字验证码；若收到登录验证链接，严禁直接在邮件客户端点击，必须右键复制链接并粘贴到本客户端打开的 Brave 窗口地址栏中访问。",
    },
    {
      num: "02",
      title: "环境隔离铁律",
      desc: "请立即删除日常浏览器（Chrome / Edge / Safari）中的 Claude 书签，仅在本安全客户端内使用；脱离本软件受保护通道操作导致封号不在售后范围内。",
    },
    {
      num: "03",
      title: "换号清场铁律",
      desc: "若原账号被封，在注册或切换新号前，务必先点击右上角「一键净化环境」彻底清除本地痕迹，并确保同步更换干净的独立代理 IP。",
    },
  ];

  return (
    <div className="modal-backdrop">
      <div className="modal-card">
        <div className="modal-header">
          <h3 className="modal-title-with-icon">
            <BookShieldIcon size={16} className="text-blue" />
            <span>防封须知 · 核心使用铁律</span>
          </h3>
          <button type="button" className="btn-icon-close" onClick={onClose}>
            <XIcon size={16} />
          </button>
        </div>

        <div className="modal-body">
          <div className="antiban-cards">
            {rules.map((r) => (
              <div key={r.num} className="antiban-card">
                <div className="antiban-card-head">
                  <span className="antiban-num tabular-nums">{r.num}</span>
                  <strong>{r.title}</strong>
                </div>
                <p>{r.desc}</p>
              </div>
            ))}
          </div>

          <div className="modal-footer">
            <button
              type="button"
              className="btn btn-primary"
              onClick={onClose}
            >
              我已牢记
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
