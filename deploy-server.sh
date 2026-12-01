#!/usr/bin/env bash
# ARTEX 服务器部署脚本：本地编译的单二进制 + Docker PostgreSQL。
#
# 前置：在本地交叉编译并上传以下文件到同一目录：
#   ./build.sh --target linux/amd64
#   scp dist/artex-linux-amd64/artex root@server:/opt/artex/
#   scp start.sh deploy-server.sh root@server:/opt/artex/
#   scp -r skills root@server:/opt/artex/     # 可选
#
# 用法：
#   ./deploy-server.sh                        首次部署 / 重启
#   PG_PASSWORD='强密码' ./deploy-server.sh    指定数据库密码
#   ARTEX_ACCESS_TOKEN=固定令牌 ./deploy-server.sh
#   ARTEX_ACCESS_TOKEN= ./deploy-server.sh     关闭门卫
#
# 可配置环境变量：
#   ARTEX_ADDR         监听地址（默认 :8787）
#   ARTEX_PROXY        流量录制代理（默认 127.0.0.1:8788）
#   ARTEX_ACCESS_TOKEN 门卫令牌（默认 auto=每次启动随机；空=关闭）
#   PG_CONTAINER       PostgreSQL 容器名（默认 artex-pg）
#   PG_USER / PG_DB    （默认 artex / artex）
#   PG_PASSWORD        （默认自动生成并持久化到 .pg-password）
#   PG_PORT            宿主机端口（默认 5432，只绑 127.0.0.1）
#   PG_IMAGE           （默认 postgres:16-alpine）
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"
# 被 `sh deploy-server.sh` 调用时自动切回 bash（脚本用到 pipefail 等 bash 特性）。
if [ -z "${BASH_VERSION:-}" ]; then
  exec bash "$0" "$@"
fi

info(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok(){   printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m[!]\033[0m %s\n' "$*"; }
die(){  printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
rand(){ head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24; }

ARTEX_ADDR="${ARTEX_ADDR:-:8787}"
ARTEX_PROXY="${ARTEX_PROXY:-127.0.0.1:8788}"
ARTEX_ACCESS_TOKEN="${ARTEX_ACCESS_TOKEN:-auto}"
PG_CONTAINER="${PG_CONTAINER:-artex-pg}"
PG_USER="${PG_USER:-artex}"
PG_DB="${PG_DB:-artex}"
PG_PORT="${PG_PORT:-5432}"
PG_IMAGE="${PG_IMAGE:-postgres:16-alpine}"

# ── 前置检查 ────────────────────────────────────────────────────────────
[ -f ./artex ] || die "缺少 ./artex（请先在本地交叉编译：./build.sh --target linux/amd64 后上传）"
chmod +x ./artex 2>/dev/null || true
if command -v file >/dev/null 2>&1 && ! file -b ./artex | grep -qi "ELF"; then
  die "./artex 不是 Linux 可执行文件（当前：$(file -b ./artex)）。请在本地用 ./build.sh --target linux/amd64 交叉编译后上传。"
fi
if [ -f ./start.sh ]; then
  chmod +x ./start.sh 2>/dev/null || true
  LAUNCHER="./start.sh"
else
  LAUNCHER="./artex"
  warn "未找到 ./start.sh：直接后台运行 ./artex（无崩溃自动重启）"
fi
# 与 install.sh 一致：缺 docker 就自动装，而不是让用户手动折腾。
ensure_docker(){
  if command -v docker >/dev/null 2>&1; then
    ok "已检测到 docker：$(docker --version 2>/dev/null)"
    return
  fi
  warn "未检测到 docker，自动安装中…"
  case "$(uname -s)" in
    Linux)
      if command -v curl >/dev/null 2>&1 && curl -fsSL https://get.docker.com -o /tmp/get-docker.sh 2>/dev/null; then
        # 国内服务器优先走阿里云镜像，失败再退回官方源。
        sh /tmp/get-docker.sh --mirror Aliyun 2>/dev/null || sh /tmp/get-docker.sh 2>/dev/null || true
        rm -f /tmp/get-docker.sh
      fi
      if ! command -v docker >/dev/null 2>&1; then
        if command -v apt-get >/dev/null 2>&1; then
          apt-get update && apt-get install -y docker.io
        elif command -v yum >/dev/null 2>&1; then
          yum install -y docker
        else
          die "自动安装 docker 失败，请手动安装后重试"
        fi
      fi
      systemctl enable --now docker 2>/dev/null || true
      command -v docker >/dev/null 2>&1 || die "docker 安装失败，请手动安装后重试"
      ok "docker 安装完成：$(docker --version 2>/dev/null)"
      ;;
    *)
      die "仅支持在 Linux 上自动安装 docker，请手动安装后重试"
      ;;
  esac
}
ensure_docker

# ── PostgreSQL ──────────────────────────────────────────────────────────
if [ -z "${PG_PASSWORD:-}" ]; then
  if [ -f .pg-password ]; then
    PG_PASSWORD="$(cat .pg-password)"
  else
    PG_PASSWORD="$(rand)"
    ( umask 077; printf '%s' "$PG_PASSWORD" > .pg-password )
    info "已生成数据库密码并保存到 .pg-password"
  fi
fi

if docker ps -a --format '{{.Names}}' | grep -qx "$PG_CONTAINER"; then
  info "PostgreSQL 容器 $PG_CONTAINER 已存在"
  if ! docker ps --format '{{.Names}}' | grep -qx "$PG_CONTAINER"; then
    info "启动容器 $PG_CONTAINER …"
    docker start "$PG_CONTAINER" >/dev/null
  fi
else
  info "创建 PostgreSQL 容器 $PG_CONTAINER …"
  docker run -d --name "$PG_CONTAINER" \
    -p "127.0.0.1:${PG_PORT}:5432" \
    -e POSTGRES_USER="$PG_USER" \
    -e POSTGRES_PASSWORD="$PG_PASSWORD" \
    -e POSTGRES_DB="$PG_DB" \
    -v "${PG_CONTAINER}-data:/var/lib/postgresql/data" \
    --restart unless-stopped \
    "$PG_IMAGE" >/dev/null
fi
ok "PostgreSQL 就绪：127.0.0.1:${PG_PORT}/${PG_DB}"

# ── config.json ─────────────────────────────────────────────────────────
if [ -f config.json ]; then
  info "沿用已存在的 config.json（数据库连接以它为准）"
else
  if [ -d ./skills ]; then
    cat > config.json <<JSON
{
  "database": {
    "dsn": "postgres://${PG_USER}:${PG_PASSWORD}@127.0.0.1:${PG_PORT}/${PG_DB}?sslmode=disable"
  },
  "skill_dir": "$(pwd)/skills"
}
JSON
  else
    cat > config.json <<JSON
{
  "database": {
    "dsn": "postgres://${PG_USER}:${PG_PASSWORD}@127.0.0.1:${PG_PORT}/${PG_DB}?sslmode=disable"
  }
}
JSON
  fi
  chmod 600 config.json
  ok "已生成 config.json"
fi

# ── 停掉旧进程 ──────────────────────────────────────────────────────────
port="${ARTEX_ADDR##*:}"
if command -v lsof >/dev/null 2>&1; then
  for pid in $(lsof -t -iTCP:"$port" -sTCP:LISTEN 2>/dev/null || true); do
    kill -TERM "$pid" 2>/dev/null || true
  done
  sleep 1
fi

# ── 后台启动（start.sh 负责崩溃重启与信号转发）──────────────────────────
info "启动 ARTEX（$LAUNCHER）…"
ARTEX_ACCESS_TOKEN="$ARTEX_ACCESS_TOKEN" nohup "$LAUNCHER" -addr "$ARTEX_ADDR" -proxy "$ARTEX_PROXY" > artex.log 2>&1 &

# ── 就绪探测 ────────────────────────────────────────────────────────────
ready=0
if command -v curl >/dev/null 2>&1; then
  for _ in $(seq 1 30); do
    code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:${port}/api/health" || true)"
    if [ "$code" != "000" ]; then ready=1; break; fi
    sleep 1
  done
else
  sleep 3
  ready=1
fi

if [ "$ready" -eq 0 ]; then
  warn "启动超时，请查看日志：$(pwd)/artex.log"
  tail -n 20 artex.log 2>/dev/null || true
  exit 1
fi

ok "ARTEX 已启动（后台，日志：$(pwd)/artex.log）"

# ── 打印敲门地址 ────────────────────────────────────────────────────────
if grep -q "敲门地址" artex.log 2>/dev/null; then
  echo
  grep "敲门地址" artex.log | tail -1
  echo
  info "把上面的 localhost 换成服务器 IP/域名，在浏览器打开即可"
else
  info "门卫未启用（ARTEX_ACCESS_TOKEN 为空），直接访问 http://服务器IP:${port}/"
fi

info "常用命令："
echo "  查看日志   tail -f $(pwd)/artex.log"
echo "  停止服务   pkill -f 'artex -addr'"
echo "  重启服务   ./deploy-server.sh"
