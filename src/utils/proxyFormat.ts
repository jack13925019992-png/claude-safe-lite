import type { ProxyView } from "../types";

/**
 * 格式化顶部代理下拉框与展示标签：
 * 1. 若代理名称已包含主机地址（如默认生成的 `SOCKS5 (101.193.89.172)`），严禁重复拼接 `(${host}:${port})`；
 * 2. 若名称中含主机但未含端口，则在原括号内补齐 `:port` 或以紧凑形式展示，避免出现 `SOCKS5 (1.2.3.4) (1.2.3.4:1080)`；
 * 3. 若名称本身是自定义别名（如 `美西静态住宅`），正常格式化为 `美西静态住宅 (1.2.3.4:1080)`。
 */
export function formatProxyOptionLabel(
  proxy: Pick<ProxyView, "name" | "host" | "port">,
): string {
  const rawName = (proxy.name ?? "").trim();
  const host = (proxy.host ?? "").trim();
  const port = proxy.port;
  const hostPort = host ? `${host}:${port}` : "";

  if (!rawName) {
    return hostPort ? `SOCKS5 (${hostPort})` : "未命名代理";
  }

  if (!host) {
    return rawName;
  }

  const lowerName = rawName.toLowerCase();
  const lowerHost = host.toLowerCase();
  const lowerHostPort = hostPort.toLowerCase();

  // 已完整包含 host:port，直接返回，绝不重复拼接
  if (lowerName.includes(lowerHostPort)) {
    return rawName;
  }

  // 名称中已包含主机 IP/域名（典型场景：`SOCKS5 (101.193.89.172)`），严禁再追加第二个括号
  if (lowerName.includes(lowerHost)) {
    const exactParen = `(${host})`;
    if (rawName.includes(exactParen)) {
      return rawName.replace(exactParen, `(${hostPort})`);
    }
    return `${rawName}:${port}`;
  }

  return `${rawName} (${hostPort})`;
}
