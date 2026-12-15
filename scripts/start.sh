#!/usr/bin/env bash
# ==============================================================================
# One-Click Startup Script for Elec-Manual RAG (Windows Double-Click / WSL2 / Linux)
# Usage:
#   双击运行 scripts/start.sh              # 自动桥接 WSL2，按 .env 档位智能免重构建极速启动
#   ./scripts/start.sh --dev               # 单机演示模式（本机 LM Studio / Ollama + 调试口）
#   ./scripts/start.sh --dev --build       # 强制重新构建镜像后启动
#   ./scripts/start.sh --prod              # 生产加固双网络模式（仅暴露 127.0.0.1:8000）
#   ./scripts/start.sh --profile sglang    # Linux GPU 服务器 + 内置 SGLang 容器
# ==============================================================================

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
  # Keep Windows double-click terminal open so user can read URL or diagnostics
  if [[ "$FROM_WINDOWS" == "false" && -t 0 && -t 1 ]]; then
    echo ""
    read -rp "按回车键退出窗口..." _ || true
  fi
}

on_error() {
  local exit_code=$?
  local line_no=$1
  trap - ERR
  echo ""
  echo "[ERROR] 启动脚本在第 ${line_no} 行失败（退出码: ${exit_code}）。"
  pause_if_interactive
  exit "$exit_code"
}
trap 'on_error $LINENO' ERR

# 0. Windows Git Bash / MSYS2 auto-bridge -> WSL2
# When double-clicked in Windows Explorer, Git Bash does not see WSL2's docker CLI.
if ! command -v docker >/dev/null 2>&1; then
  for dpath in \
    "/c/Program Files/Docker/Docker/resources/bin" \
    "/d/Program Files/Docker/Docker/resources/bin" \
    "/d/Docker/Docker/resources/bin"; do
    if [[ -x "${dpath}/docker.exe" || -x "${dpath}/docker" ]]; then
      export PATH="${dpath}:$PATH"
      break
    fi
  done
fi

if ! command -v docker >/dev/null 2>&1; then
  case "$(uname -s 2>/dev/null || echo "")" in
    MINGW*|MSYS*|CYGWIN*)
      WSL_BIN="$(command -v wsl.exe 2>/dev/null || echo "/c/Windows/System32/wsl.exe")"
      if [[ -x "$WSL_BIN" ]] || command -v wsl.exe >/dev/null 2>&1; then
        if command -v cygpath >/dev/null 2>&1; then
          WIN_ROOT="$(cygpath -m "$ROOT_DIR")"
        else
          WIN_ROOT="$ROOT_DIR"
        fi
        DRIVE_LETTER="$(printf '%s' "${WIN_ROOT:0:1}" | tr '[:upper:]' '[:lower:]')"
        WSL_ROOT="/mnt/${DRIVE_LETTER}${WIN_ROOT:2}"
        echo "[INFO] 检测到 Windows Git Bash 环境（docker 位于 WSL2），自动桥接至 WSL2 执行一键启动..."
        export MSYS_NO_PATHCONV=1
        export MSYS2_ARG_CONV_EXCL="*"
        set +e
        "$WSL_BIN" -e bash "${WSL_ROOT}/scripts/start.sh" --from-windows "$@"
        rc=$?
        trap - ERR
        pause_if_interactive
        exit "$rc"
      fi
      ;;
  esac
fi

DEV_MODE=false
PROD_EXPLICIT=false
FORCE_BUILD=false
NO_BUILD=false
COMPOSE_ARGS=("-f" "docker-compose.yml")
PROFILE_ARGS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --from-windows)
      FROM_WINDOWS=true
      shift
      ;;
    --dev)
      DEV_MODE=true
      shift
      ;;
    --prod)
      PROD_EXPLICIT=true
      DEV_MODE=false
      shift
      ;;
    --build)
      FORCE_BUILD=true
      NO_BUILD=false
      shift
      ;;
    --no-build)
      NO_BUILD=true
      FORCE_BUILD=false
      shift
      ;;
    --profile)
      if [[ $# -lt 2 ]]; then
        echo "[ERROR] --profile 缺少参数（例如: --profile sglang）"
        pause_if_interactive
        exit 1
      fi
      PROFILE_ARGS+=("--profile" "$2")
      shift 2
      ;;
    -h|--help)
      echo "用法: ./scripts/start.sh [--dev | --prod] [--build | --no-build] [--profile sglang]"
      echo "  直接双击或无参运行时，若 .env 为 demo_3060 档位则自动以 --dev 启动，并自动复用已构建镜像。"
      pause_if_interactive
      exit 0
      ;;
    *)
      echo "[ERROR] 未知参数: $1"
      echo "用法: ./scripts/start.sh [--dev | --prod] [--build | --no-build] [--profile sglang]"
      pause_if_interactive
      exit 1
      ;;
  esac
done

# 1. Pre-flight check: Docker CLI & Daemon availability
if ! command -v docker >/dev/null 2>&1; then
  echo "[ERROR] 未找到 docker 命令！"
  echo "排查建议（Windows + WSL2 常见原因）："
  echo "  1. 请先启动 Windows 上的 Docker Desktop；"
  echo "  2. 在 Docker Desktop -> Settings -> Resources -> WSL Integration 中勾选默认 WSL 发行版并点 Apply & Restart；"
  echo "  3. 然后重新双击 scripts/start.sh 或在 WSL 终端运行: ./scripts/start.sh --dev"
  pause_if_interactive
  exit 127
fi

if ! docker info >/dev/null 2>&1; then
  echo "[ERROR] 已找到 docker 命令，但 Docker 守护进程未运行或无权限连接。"
  echo "请先启动 Docker Desktop（或 Linux 执行 sudo systemctl start docker）后重试。"
  pause_if_interactive
  exit 1
fi

if ! docker compose version >/dev/null 2>&1; then
  echo "[ERROR] 未检测到 'docker compose' v2 插件，请升级 Docker Desktop / docker-compose-plugin。"
  pause_if_interactive
  exit 1
fi

# 2. Prepare .env (strip CRLF safely in case edited in Windows Notepad)
if [[ ! -f ".env" ]]; then
  echo "[INFO] 未检测到 .env，自动从 .env.example 复制..."
  cp .env.example .env
fi

if grep -q $'\r' .env 2>/dev/null; then
  echo "[INFO] 检测到 .env 含 Windows CRLF 换行符，自动转换为 LF..."
  sed -i 's/\r$//' .env
fi

mkdir -p ./data/staging

set -a
# shellcheck disable=SC1091
source .env
set +a

# Auto-enable --dev when double-clicked on demo_3060 profile unless --prod was explicitly requested
if [[ "$PROD_EXPLICIT" == "false" && "$DEV_MODE" == "false" && "${HARDWARE_PROFILE:-demo_3060}" == "demo_3060" ]]; then
  DEV_MODE=true
fi

if [[ "$DEV_MODE" == "true" ]]; then
  export APP_BIND_HOST="0.0.0.0"
  COMPOSE_ARGS+=("-f" "docker-compose.dev.yml")
fi

# Smart build detection: reuse existing local images unless --build is passed
if [[ "$FORCE_BUILD" == "false" && "$NO_BUILD" == "false" ]]; then
  if docker image inspect elec-manual-rag-rag-app >/dev/null 2>&1 \
     && docker image inspect elec-manual-rag-model-service >/dev/null 2>&1; then
    NO_BUILD=true
  fi
fi

# 3. Friendly LLM endpoint check (LM Studio / Ollama)
LLM_PROV="${LLM_PROVIDER:-ollama}"
if [[ "$LLM_PROV" == "ollama" ]]; then
  if ! curl -fsS --max-time 2 "http://127.0.0.1:11434/api/tags" >/dev/null 2>&1; then
    echo "[WARN] 未在本机 11434 端口检测到 Ollama（问答将自动降级为纯检索模式；如需生成请启动 Ollama）。"
  fi
elif [[ "$LLM_PROV" == "openai_compat" ]]; then
  echo "[INFO] 当前本地 LLM 后端: openai_compat (${LLM_BASE_URL:-http://host.docker.internal:1234/v1}) · 模型: ${LLM_MODEL_NAME:-qwen2.5-1.5b-instruct}"
  echo "       请确认宿主机 LM Studio 的 Local Server 已开启（若未开启，系统仍可启动并自动降级为纯检索模式）。"
fi

MODE_LABEL=$([[ "$DEV_MODE" == "true" ]] && echo "DEV演示模式" || echo "PROD加固模式")
BUILD_LABEL=$([[ "$NO_BUILD" == "true" ]] && echo "复用已有镜像极速启动" || echo "构建并启动镜像")
echo "[INFO] 正在启动企业内网电气说明书 RAG 容器栈 (${MODE_LABEL} · ${BUILD_LABEL} · profile=${HARDWARE_PROFILE:-demo_3060})..."

if [[ "$NO_BUILD" == "true" ]]; then
  docker compose "${COMPOSE_ARGS[@]}" ${PROFILE_ARGS[@]+"${PROFILE_ARGS[@]}"} up -d --no-build
else
  docker compose "${COMPOSE_ARGS[@]}" ${PROFILE_ARGS[@]+"${PROFILE_ARGS[@]}"} up -d --build
fi

APP_PORT_VAL="${APP_PORT:-8000}"
echo "[INFO] 等待核心服务健康检查就绪 (http://127.0.0.1:${APP_PORT_VAL}/api/v1/health)..."
for i in $(seq 1 90); do
  if curl -fsS "http://127.0.0.1:${APP_PORT_VAL}/api/v1/health" >/dev/null 2>&1; then
    echo ""
    echo "=================================================================="
    echo "  ✅ 电气设备说明书 RAG 系统启动成功！"
    echo "  Web 控制台:      http://localhost:${APP_PORT_VAL}"
    echo "  API Swagger:     http://localhost:${APP_PORT_VAL}/docs"
    if [[ "$DEV_MODE" == "true" ]]; then
      echo "  Qdrant 调试台:   http://127.0.0.1:6333/dashboard (仅本机绑定)"
    fi
    echo "  LLM 后端模式:    ${LLM_PROV} (${LLM_BASE_URL:-}) · ${LLM_MODEL_NAME:-}"
    echo "=================================================================="
    set +e
    trap - ERR
    pause_if_interactive
    exit 0
  fi
  sleep 2
done

echo "[ERROR] 服务在 180 秒内未就绪，请执行以下命令排查日志:"
echo "        docker compose logs --tail=80"
pause_if_interactive
exit 1
