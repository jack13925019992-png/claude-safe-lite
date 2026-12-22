#!/bin/zsh
set -euo pipefail

PROJECT_DIR="/Users/jack/AI_Projects/claude-safe-lite"
LOG_DIR="$PROJECT_DIR/logs"
LOG_FILE="$LOG_DIR/build-macos.log"
APP_SRC="$PROJECT_DIR/src-tauri/target/release/bundle/macos/Claude Safe Lite.app"
APP_DST="/Applications/Claude Safe Lite.app"
BACKUP_DIR="/Users/jack/AI_Projects/backups"

mkdir -p "$LOG_DIR" "$BACKUP_DIR"
cd "$PROJECT_DIR"

echo "============================================================"
echo "  Claude安全客户端 · 正式版 macOS App 构建与覆盖安装"
echo "============================================================"
echo "[1/4] 正在编译前端与 macOS Release 正式版（日志写入 logs/build-macos.log）..."

APPLE_SIGNING_IDENTITY="-" CSC_IDENTITY_AUTO_DISCOVERY="false" \
  npx tauri build --bundles app > "$LOG_FILE" 2>&1

if [ ! -d "$APP_SRC" ]; then
  echo "❌ 未找到构建产物：$APP_SRC"
  tail -n 30 "$LOG_FILE"
  exit 1
fi

BIN_SIZE=$(ls -lh "$APP_SRC/Contents/MacOS/claude-safe-lite" | awk '{print $5}')
APP_SIZE=$(du -sh "$APP_SRC" | awk '{print $1}')
echo "✓ 构建成功！主程序体积: $BIN_SIZE | App 包总大小: $APP_SIZE"

echo "[2/4] 正在温和停止旧版 Claude Safe Lite 主进程（绝不触碰您的浏览器）..."
pkill -TERM -f "/Applications/Claude Safe Lite.app/Contents/MacOS/claude-safe-lite" 2>/dev/null || true
sleep 1.2
pkill -KILL -f "/Applications/Claude Safe Lite.app/Contents/MacOS/claude-safe-lite" 2>/dev/null || true

echo "[3/4] 正在备份旧版并安装最新正式版到 /Applications/Claude Safe Lite.app ..."
if [ -d "$APP_DST" ]; then
  TS=$(date +"%Y%m%d-%H%M%S")
  rm -rf "$BACKUP_DIR/Claude Safe Lite.backup-$TS.app"
  cp -R "$APP_DST" "$BACKUP_DIR/Claude Safe Lite.backup-$TS.app" 2>/dev/null || true
  rm -rf "$APP_DST"
fi
cp -R "$APP_SRC" "$APP_DST"
xattr -cr "$APP_DST" 2>/dev/null || true

echo "[4/4] 正在为您自动启动新版 Claude安全客户端..."
open "$APP_DST"
echo "✅ 全部完成！您现在可以在主界面右上角直接切换「浅色 / 深色 / 自动」外观。"
