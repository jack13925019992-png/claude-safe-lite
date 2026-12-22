import type { ThemeMode } from "../types";

export const THEME_STORAGE_KEY = "csl_theme_mode";

export type EffectiveTheme = "light" | "dark";

export function detectSystemPrefersDark(): boolean {
  if (typeof window === "undefined" || !window.matchMedia) {
    return true;
  }
  return window.matchMedia("(prefers-color-scheme: dark)").matches;
}

export function resolveEffectiveTheme(
  mode: ThemeMode,
  systemIsDark: boolean,
): EffectiveTheme {
  if (mode === "light") return "light";
  if (mode === "dark") return "dark";
  return systemIsDark ? "dark" : "light";
}

export function applyDocumentTheme(
  mode: ThemeMode,
  systemIsDark: boolean,
): EffectiveTheme {
  const effective = resolveEffectiveTheme(mode, systemIsDark);
  if (typeof document !== "undefined") {
    const root = document.documentElement;
    root.setAttribute("data-theme", effective);
    root.style.colorScheme = effective;
    root.style.backgroundColor = effective === "dark" ? "#0b0d11" : "#f5f5f7";
  }
  try {
    localStorage.setItem(THEME_STORAGE_KEY, mode);
  } catch {
    // 忽略受限环境存储异常
  }
  return effective;
}
