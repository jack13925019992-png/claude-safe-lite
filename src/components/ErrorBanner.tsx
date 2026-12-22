import { useState } from "react";
import { api } from "../api";
import type { HumanizedError } from "../types";

interface ErrorBannerProps {
  error: HumanizedError;
  variant?: "danger" | "warning";
  onDismiss?: () => void;
  actionLabel?: string;
  onAction?: () => void;
  onOpenBraveGuide?: () => void;
  profileLockBusy?: "focus" | "restart" | null;
  onFocusIsolatedBrowser?: () => void;
  onRestartIsolatedBrowser?: () => void;
}

export function ErrorBanner({
  error,
  variant = "danger",
  onDismiss,
  actionLabel,
  onAction,
  onOpenBraveGuide,
  profileLockBusy = null,
  onFocusIsolatedBrowser,
  onRestartIsolatedBrowser,
}: ErrorBannerProps) {
  const [expanded, setExpanded] = useState(false);

  const isBrowserMissing =
    error.code === "BRAVE_NOT_FOUND" || error.code === "BROWSER_NOT_FOUND";
  const isProfileLocked = error.code === "PROFILE_LOCKED";
  const lockActionDisabled = profileLockBusy !== null;

  return (
    <div className={`human-error-box ${variant}`}>
      <div className="human-error-main">
        <div className="human-error-text">
          <span className="human-error-icon">
            {variant === "danger" ? "⚠" : "⚡"}
          </span>
          <span>{error.userMessage}</span>
        </div>
        <div className="human-error-actions">
          {isProfileLocked && onFocusIsolatedBrowser && (
            <button
              type="button"
              className="btn btn-sm btn-apple-subtle"
              disabled={lockActionDisabled}
              onClick={onFocusIsolatedBrowser}
            >
              {profileLockBusy === "focus" ? "正在唤起..." : "唤起已有窗口"}
            </button>
          )}
          {isProfileLocked && onRestartIsolatedBrowser && (
            <button
              type="button"
              className="btn btn-sm btn-danger-solid"
              disabled={lockActionDisabled}
              onClick={onRestartIsolatedBrowser}
            >
              {profileLockBusy === "restart"
                ? "正在关闭并重启..."
                : "关闭此隔离实例并重启"}
            </button>
          )}
          {isBrowserMissing && (
            <button
              type="button"
              className="btn btn-sm btn-primary"
              onClick={() => {
                if (onOpenBraveGuide) {
                  onOpenBraveGuide();
                } else {
                  void api.openExternal("https://brave.com/download/");
                }
              }}
            >
              安装 / 引导 Brave
            </button>
          )}
          {actionLabel && onAction && (
            <button
              type="button"
              className="btn btn-sm btn-danger-solid"
              onClick={onAction}
            >
              {actionLabel}
            </button>
          )}
          {error.technicalDetail && (
            <button
              type="button"
              className="btn-link"
              onClick={() => setExpanded((v) => !v)}
            >
              {expanded ? "收起技术细节" : "查看技术细节"}
            </button>
          )}
          {onDismiss && (
            <button
              type="button"
              className="btn-icon-close"
              title="关闭提示"
              onClick={onDismiss}
            >
              ×
            </button>
          )}
        </div>
      </div>
      {expanded && error.technicalDetail && (
        <pre className="human-error-tech">
          [{error.code}] {error.technicalDetail}
        </pre>
      )}
    </div>
  );
}
