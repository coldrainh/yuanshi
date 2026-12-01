#!/usr/bin/env bash
# ARTEX 一键重启：重建内嵌前端 + 编译单二进制 + 启动（默认 auto 门卫）。
#
# 与 dev.sh（go run + next dev 分离）不同，本脚本产出「前端内嵌」的单二进制，
# 让 :8787 直接提供完整前端界面，并默认启用防测绘访问令牌门卫。
#
# 用法：
#   ./restart.sh                     重建内嵌前端并启动（每次令牌随机）
#   ARTEX_SKIP_BUILD=1 ./restart.sh  跳过前端重建，直接复用 ./artex 快速重启
#   ARTEX_ACCESS_TOKEN=xxx ./restart.sh   用固定令牌（默认 auto 随机）
#
# 可用环境变量：
#   ARTEX_ADDR      监听地址（默认 :8787）
#   ARTEX_PROXY     流量录制代理（默认 127.0.0.1:8788）
#   ARTEX_PG_DSN    PostgreSQL 连接串（默认从 docker 容器 artex-pg 推断）
#   ARTEX_ACCESS_TOKEN  门卫令牌（默认 auto=每次启动随机；空字符串=关闭门卫）
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"

ARTEX_ADDR="${ARTEX_ADDR:-:8787}"
ARTEX_PROXY="${ARTEX_PROXY:-127.0.0.1:8788}"
ARTEX_TOKEN="${ARTEX_ACCESS_TOKEN:-auto}"

info() { printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok()   { printf '\033[32m[+]\033[0m %s\n' "$*"; }

if [ "${ARTEX_SKIP_BUILD:-0}" != "1" ]; then
  info "重建内嵌前端并编译单二进制..."
  ARTEX_SKIP_NPM_CI=1 ./build.sh
  goos="$(go env GOOS)"
  goarch="$(go env GOARCH)"
  cp "dist/artex-${goos}-${goarch}/artex" ./artex
  ok "二进制已更新：./artex"
else
  [ -x ./artex ] || { echo "[x] ./artex 不存在，去掉 ARTEX_SKIP_BUILD=1 先完整构建一次" >&2; exit 1; }
  info "跳过前端重建，复用现有 ./artex"
fi

# 停止旧进程（仅监听中的端口）。
for port in 8787 8788; do
  for pid in $(lsof -t -iTCP:$port -sTCP:LISTEN 2>/dev/null); do
    kill -TERM "$pid" 2>/dev/null || true
  done
done
sleep 1

# 解析 PostgreSQL 连接串：环境变量优先，否则从 artex-pg 容器推断。
if [ -z "${ARTEX_PG_DSN:-}" ]; then
  pgpw="$(docker inspect artex-pg --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null | sed -n 's/^POSTGRES_PASSWORD=//p' || true)"
  if [ -n "$pgpw" ]; then
    ARTEX_PG_DSN="postgres://artex:${pgpw}@127.0.0.1:5432/artex?sslmode=disable"
  else
    echo "[x] 未设置 ARTEX_PG_DSN，且无法从 artex-pg 容器推断，请显式指定 ARTEX_PG_DSN" >&2
    exit 1
  fi
fi

if [ "$ARTEX_TOKEN" = "auto" ]; then
  info "启动 ARTEX（内嵌前端，门卫令牌=每次启动随机）..."
else
  info "启动 ARTEX（内嵌前端，门卫令牌=${ARTEX_TOKEN}）..."
fi
exec env ARTEX_PG_DSN="$ARTEX_PG_DSN" ARTEX_ACCESS_TOKEN="$ARTEX_TOKEN" \
  ./artex -addr "$ARTEX_ADDR" -proxy "$ARTEX_PROXY"
