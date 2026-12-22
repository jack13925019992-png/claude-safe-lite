//! 轻量静默版本更新检查模块（Updater）
//!
//! 设计红线：
//! 1. 零新增重型依赖：复用已有 `reqwest` + `serde_json`；
//! 2. 弱网 / 断网 / 超时 / 限流 / 非法 JSON 100% 静默失败，绝不阻塞启动、绝不弹错打扰用户；
//! 3. 纯函数解析 SemVer 与 Release JSON，保证 100% 可离线单元测试。

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::constants::{
    GITHUB_LATEST_RELEASE_API_URL, GITHUB_RELEASES_PAGE_URL, UPDATE_CHECK_TIMEOUT_SECS,
};

/// 更新检查结构化结果（供前后端契约与单测共享）
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum UpdateCheckOutcome {
    #[serde(rename_all = "camelCase")]
    UpdateAvailable {
        current_version: String,
        latest_version: String,
        release_url: String,
        release_notes: Option<String>,
        published_at: Option<String>,
    },
    #[serde(rename_all = "camelCase")]
    UpToDate {
        current_version: String,
        latest_version: String,
    },
    #[serde(rename_all = "camelCase")]
    Unavailable {
        current_version: String,
        reason: String,
    },
}

#[derive(Debug, Deserialize)]
struct GithubLatestReleasePayload {
    tag_name: Option<String>,
    html_url: Option<String>,
    body: Option<String>,
    published_at: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
}

/// 剥离前导 `v`/`V` 与构建元数据，解析核心 SemVer 三元组 `(major, minor, patch)` 及是否预发布
pub fn parse_semver_core(raw: &str) -> Option<((u64, u64, u64), Option<String>)> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    if trimmed.is_empty() {
        return None;
    }
    let without_build = trimmed.split('+').next().unwrap_or(trimmed);
    let (core, pre) = match without_build.split_once('-') {
        Some((c, p)) => (c, Some(p.trim().to_string()).filter(|s| !s.is_empty())),
        None => (without_build, None),
    };

    let parts: Vec<&str> = core.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return None;
    }

    let major = parts.first()?.parse::<u64>().ok()?;
    let minor = match parts.get(1) {
        Some(s) => s.parse::<u64>().ok()?,
        None => 0,
    };
    let patch = match parts.get(2) {
        Some(s) => s.parse::<u64>().ok()?,
        None => 0,
    };

    Some(((major, minor, patch), pre))
}

/// 语义化版本号比较：仅当 `latest` 严格大于 `current` 时返回 `true`
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    let Some((cur_core, cur_pre)) = parse_semver_core(current) else {
        return false;
    };
    let Some((lat_core, lat_pre)) = parse_semver_core(latest) else {
        return false;
    };

    if lat_core != cur_core {
        return lat_core > cur_core;
    }

    // 同一主次补丁号：正式版 > 预发布版；同为预发布按字典序比较
    match (cur_pre, lat_pre) {
        (Some(_), None) => true,
        (None, Some(_)) => false,
        (Some(a), Some(b)) => b > a,
        (None, None) => false,
    }
}

/// 标准化展示版本号（去掉前导 `v`）
pub fn normalize_version_display(raw: &str) -> String {
    raw.trim().trim_start_matches(['v', 'V']).to_string()
}

/// 解析 GitHub Release / 轻量版本清单 JSON 响应（纯函数，异常一律降级为 `Unavailable`）
pub fn parse_github_release_response(
    current_version: &str,
    json_body: &str,
) -> UpdateCheckOutcome {
    let cur = normalize_version_display(current_version);
    let parsed = match serde_json::from_str::<GithubLatestReleasePayload>(json_body) {
        Ok(p) => p,
        Err(err) => {
            return UpdateCheckOutcome::Unavailable {
                current_version: cur,
                reason: format!("版本清单 JSON 解析失败: {}", err),
            };
        }
    };

    if parsed.draft || parsed.prerelease {
        return UpdateCheckOutcome::UpToDate {
            current_version: cur.clone(),
            latest_version: cur,
        };
    }

    let Some(raw_tag) = parsed.tag_name.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return UpdateCheckOutcome::Unavailable {
            current_version: cur,
            reason: "版本清单缺少 tag_name 字段".to_string(),
        };
    };

    if parse_semver_core(raw_tag).is_none() {
        return UpdateCheckOutcome::Unavailable {
            current_version: cur,
            reason: format!("无法解析版本号格式: {}", raw_tag),
        };
    }

    let latest_clean = normalize_version_display(raw_tag);
    if is_newer_version(&cur, &latest_clean) {
        let release_url = parsed
            .html_url
            .map(|s| s.trim().to_string())
            .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
            .unwrap_or_else(|| GITHUB_RELEASES_PAGE_URL.to_string());

        let release_notes = parsed
            .body
            .map(|b| b.trim().to_string())
            .filter(|b| !b.is_empty())
            .map(|b| b.chars().take(280).collect::<String>());

        UpdateCheckOutcome::UpdateAvailable {
            current_version: cur,
            latest_version: latest_clean,
            release_url,
            release_notes,
            published_at: parsed.published_at,
        }
    } else {
        UpdateCheckOutcome::UpToDate {
            current_version: cur,
            latest_version: latest_clean,
        }
    }
}

/// 异步请求自定义端点或默认 GitHub Release 最新版本（弱网/断网/限流/超时 100% 静默返回 `Unavailable`）
pub async fn check_latest_release_from_url(
    endpoint_url: &str,
    current_version: &str,
    local_proxy_port: Option<u16>,
    timeout: Duration,
) -> UpdateCheckOutcome {
    let cur = normalize_version_display(current_version);
    let user_agent = format!("Claude-Safe-Lite/{}", cur);

    // 优先直连（避免本地未就绪或代理限流）；若直连失败且存在本地安全转发端口，静默回退走本地代理尝试一次
    let mut attempts: Vec<Option<u16>> = vec![None];
    if let Some(port) = local_proxy_port {
        attempts.push(Some(port));
    }

    let mut last_reason = String::from("无法连接更新服务器");

    for proxy_opt in attempts {
        let mut builder = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout)
            .user_agent(&user_agent);

        if let Some(port) = proxy_opt {
            let proxy_uri = format!("socks5h://127.0.0.1:{}", port);
            match reqwest::Proxy::all(&proxy_uri) {
                Ok(p) => {
                    builder = builder.proxy(p);
                }
                Err(e) => {
                    last_reason = format!("代理构造失败: {}", e);
                    continue;
                }
            }
        } else {
            builder = builder.no_proxy();
        }

        let client = match builder.build() {
            Ok(c) => c,
            Err(e) => {
                last_reason = format!("HTTP 客户端初始化失败: {}", e);
                continue;
            }
        };

        match client
            .get(endpoint_url)
            .header("Accept", "application/vnd.github+json")
            .send()
            .await
        {
            Ok(resp) => {
                let status = resp.status();
                if !status.is_success() {
                    last_reason = format!("更新接口返回 HTTP {}", status.as_u16());
                    continue;
                }
                match resp.text().await {
                    Ok(body) => return parse_github_release_response(&cur, &body),
                    Err(e) => {
                        last_reason = format!("读取响应体失败: {}", e);
                    }
                }
            }
            Err(e) => {
                last_reason = if e.is_timeout() {
                    "更新检查超时".to_string()
                } else {
                    format!("网络请求不可达: {}", e)
                };
            }
        }
    }

    UpdateCheckOutcome::Unavailable {
        current_version: cur,
        reason: last_reason,
    }
}

/// 默认检查入口（指向常量中配置的 GitHub Release 最新版本接口）
pub async fn check_latest_release(local_proxy_port: Option<u16>) -> UpdateCheckOutcome {
    check_latest_release_from_url(
        GITHUB_LATEST_RELEASE_API_URL,
        env!("CARGO_PKG_VERSION"),
        local_proxy_port,
        Duration::from_secs(UPDATE_CHECK_TIMEOUT_SECS),
    )
    .await
}
