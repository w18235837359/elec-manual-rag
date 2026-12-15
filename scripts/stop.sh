#!/usr/bin/env bash
# One-Click Stop Script for Elec-Manual RAG (Windows Double-Click / WSL2 / Linux)

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

FROM_WINDOWS=false
for arg in "$@"; do
  if [[ "$arg" == "--from-windows" ]]; then
    FROM_WINDOWS=true
    break
  fi
done

pause_if_interactive() {
  if [[ "$FROM_WINDOWS" == "false" && -t 0 && -t 1 ]]; then
    echo ""
    read -rp "按回车键退出窗口..." _ || true
  fi
}

if ! command -v docker >/dev/null 2>&1; then
  case "$(uname -s 2>/dev/null || echo "")" in
    MINGW*|MSYS*|CYGWIN*)
      WSL_BIN="$(command -v wsl.exe 2>/dev/null || echo "/c/Windows/System32/wsl.exe")"
      if [[ -x "$WSL_BIN" ]] || command -v wsl.exe >/dev/null 2>&1; then
        WIN_ROOT="$(cygpath -m "$ROOT_DIR" 2>/dev/null || echo "$ROOT_DIR")"
        DRIVE_LETTER="$(printf '%s' "${WIN_ROOT:0:1}" | tr '[:upper:]' '[:lower:]')"
        WSL_ROOT="/mnt/${DRIVE_LETTER}${WIN_ROOT:2}"
        echo "[INFO] 检测到 Windows Git Bash 环境，自动桥接至 WSL2 停止容器栈..."
        export MSYS_NO_PATHCONV=1
        export MSYS2_ARG_CONV_EXCL="*"
        set +e
        "$WSL_BIN" -e bash "${WSL_ROOT}/scripts/stop.sh" --from-windows
        rc=$?
        set -e
        pause_if_interactive
        exit "$rc"
      fi
      ;;
  esac
fi

echo "[INFO] 正在优雅停止 Elec-Manual RAG 容器栈（数据卷与已入库说明书保留不变）..."
docker compose -f docker-compose.yml -f docker-compose.dev.yml --profile sglang down
echo "[INFO] ✅ 已全部停止。"
pause_if_interactive
