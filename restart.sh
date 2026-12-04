#!/usr/bin/env bash
# ARTEX 一键重启：重建内嵌前端 + 编译单二进制 + 启动（默认 auto 门卫）。
#
# 与 dev.sh（go run + next dev 分离）不同，本脚本产出「前端内嵌」的单二进制，
# 让 :8787 直接提供完整前端界面，并默认启用防测绘访问令牌门卫。
#
# 用法：
#   ./restart.sh                     重建内嵌前端并启动（每次令牌随机）
#   YUANSHI_SKIP_BUILD=1 ./restart.sh  跳过前端重建，直接复用 ./yuanshi 快速重启
#   YUANSHI_ACCESS_TOKEN=xxx ./restart.sh   用固定令牌（默认 auto 随机）
#
# 可用环境变量：
#   YUANSHI_ADDR      监听地址（默认 :8787）
#   YUANSHI_PROXY     流量录制代理（默认 127.0.0.1:8788）
#   YUANSHI_PG_DSN    PostgreSQL 连接串（默认从 docker 容器 yuanshi-pg 推断）
#   YUANSHI_ACCESS_TOKEN  门卫令牌（默认 auto=每次启动随机；空字符串=关闭门卫）
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"

YUANSHI_ADDR="${YUANSHI_ADDR:-:8787}"
YUANSHI_PROXY="${YUANSHI_PROXY:-127.0.0.1:8788}"
YUANSHI_TOKEN="${YUANSHI_ACCESS_TOKEN:-auto}"

info() { printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok()   { printf '\033[32m[+]\033[0m %s\n' "$*"; }

if [ "${YUANSHI_SKIP_BUILD:-0}" != "1" ]; then
  info "重建内嵌前端并编译单二进制..."
  YUANSHI_SKIP_NPM_CI=1 ./build.sh
  goos="$(go env GOOS)"
  goarch="$(go env GOARCH)"
  cp "dist/yuanshi-${goos}-${goarch}/yuanshi" ./yuanshi
  ok "二进制已更新：./yuanshi"
else
  [ -x ./yuanshi ] || { echo "[x] ./yuanshi 不存在，去掉 YUANSHI_SKIP_BUILD=1 先完整构建一次" >&2; exit 1; }
  info "跳过前端重建，复用现有 ./yuanshi"
fi

# 停止旧进程（仅监听中的端口）。
for port in 8787 8788; do
  for pid in $(lsof -t -iTCP:$port -sTCP:LISTEN 2>/dev/null); do
    kill -TERM "$pid" 2>/dev/null || true
  done
done
sleep 1

# 解析 PostgreSQL 连接串：环境变量优先，否则从容器推断。
#
# 改名前的旧容器 artex-pg 也要认：数据都在那个卷里，按新名字去找会扑空。
if [ -z "${YUANSHI_PG_DSN:-}" ]; then
  PG_NAME="yuanshi-pg"
  PG_DBNAME="yuanshi"
  PG_USERNAME="yuanshi"
  if ! docker inspect "$PG_NAME" >/dev/null 2>&1 && docker inspect artex-pg >/dev/null 2>&1; then
    PG_NAME="artex-pg"
    PG_DBNAME="artex"
    PG_USERNAME="artex"
    echo "[*] 检测到旧版容器 artex-pg，沿用其中的既有数据"
  fi
  pgpw="$(docker inspect "$PG_NAME" --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null | sed -n 's/^POSTGRES_PASSWORD=//p' || true)"
  if [ -n "$pgpw" ]; then
    YUANSHI_PG_DSN="postgres://${PG_USERNAME}:${pgpw}@127.0.0.1:5432/${PG_DBNAME}?sslmode=disable"
  else
    echo "[x] 未设置 YUANSHI_PG_DSN，且无法从 ${PG_NAME} 容器推断，请显式指定 YUANSHI_PG_DSN" >&2
    exit 1
  fi
fi

if [ "$YUANSHI_TOKEN" = "auto" ]; then
  info "启动 ARTEX（内嵌前端，门卫令牌=每次启动随机）..."
else
  info "启动 ARTEX（内嵌前端，门卫令牌=${YUANSHI_TOKEN}）..."
fi
exec env YUANSHI_PG_DSN="$YUANSHI_PG_DSN" YUANSHI_ACCESS_TOKEN="$YUANSHI_TOKEN" \
  ./yuanshi -addr "$YUANSHI_ADDR" -proxy "$YUANSHI_PROXY"
