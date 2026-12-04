#!/usr/bin/env bash
# ARTEX 服务器部署脚本：本地编译的单二进制 + Docker PostgreSQL。
#
# 前置：在本地交叉编译并上传以下文件到同一目录：
#   ./build.sh --target linux/amd64
#   scp dist/yuanshi-linux-amd64/yuanshi root@server:/opt/yuanshi/
#   scp start.sh deploy-server.sh root@server:/opt/yuanshi/
#   scp -r skills root@server:/opt/yuanshi/     # 可选
#
# 用法：
#   ./deploy-server.sh                        首次部署 / 重启
#   PG_PASSWORD='强密码' ./deploy-server.sh    指定数据库密码
#   YUANSHI_ACCESS_TOKEN=固定令牌 ./deploy-server.sh
#   YUANSHI_ACCESS_TOKEN= ./deploy-server.sh     关闭门卫
#
# 可配置环境变量：
#   YUANSHI_ADDR         监听地址（默认 :8787）
#   YUANSHI_PROXY        流量录制代理（默认 127.0.0.1:8788）
#   YUANSHI_ACCESS_TOKEN 门卫令牌（默认 auto=每次启动随机；空=关闭）
#   PG_CONTAINER       PostgreSQL 容器名（默认 yuanshi-pg；会自动沿用旧的 artex-pg）
#   PG_USER / PG_DB    （默认 yuanshi / yuanshi）
#   PG_PASSWORD        （默认自动生成并持久化到 .pg-password）
#   PG_PORT            宿主机端口（默认 5432，只绑 127.0.0.1）
#   PG_IMAGE           PostgreSQL 镜像（默认 postgres:16-alpine，拉不到会自动换国内加速源）
#   PG_PULL_TIMEOUT    单次拉取超时秒数（默认 120）
#   PG_DSN             直接用现成数据库，跳过容器（如云数据库）
#   DOCKER_PROXY       给 dockerd 用的 HTTP 代理（如 127.0.0.1:7897；不填会自动探测常见端口）
#   DOCKER_MIRROR      自定义镜像加速器（阿里云控制台给的专属地址，最稳）
#   ALLOW_SYSTEM_PG=1  仅当所有镜像源都不可用时，才允许 apt 装系统 PostgreSQL（默认关闭）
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

YUANSHI_ADDR="${YUANSHI_ADDR:-:8787}"
YUANSHI_PROXY="${YUANSHI_PROXY:-127.0.0.1:8788}"
YUANSHI_ACCESS_TOKEN="${YUANSHI_ACCESS_TOKEN:-auto}"
PG_CONTAINER="${PG_CONTAINER:-yuanshi-pg}"
PG_USER="${PG_USER:-yuanshi}"
PG_DB="${PG_DB:-yuanshi}"
PG_PORT="${PG_PORT:-5432}"
PG_IMAGE="${PG_IMAGE:-postgres:16-alpine}"
PG_PULL_TIMEOUT="${PG_PULL_TIMEOUT:-180}"

# ── 前置检查 ────────────────────────────────────────────────────────────
[ -f ./yuanshi ] || die "缺少 ./yuanshi（请先在本地交叉编译：./build.sh --target linux/amd64 后上传）"
chmod +x ./yuanshi 2>/dev/null || true
if command -v file >/dev/null 2>&1 && ! file -b ./yuanshi | grep -qi "ELF"; then
  die "./yuanshi 不是 Linux 可执行文件（当前：$(file -b ./yuanshi)）。请在本地用 ./build.sh --target linux/amd64 交叉编译后上传。"
fi
if [ -f ./start.sh ]; then
  chmod +x ./start.sh 2>/dev/null || true
  LAUNCHER="./start.sh"
else
  LAUNCHER="./yuanshi"
  warn "未找到 ./start.sh：直接后台运行 ./yuanshi（无崩溃自动重启）"
fi
# skills 不在二进制里：缺目录时技能页会空白，提前提醒而不是静默创建空目录。
if [ -d ./skills ] && [ -n "$(ls -A ./skills 2>/dev/null)" ]; then
  ok "skills：$(ls -1 ./skills | wc -l | tr -d ' ') 个（$(pwd)/skills）"
else
  warn "未发现 ./skills，技能页会是空的。本地执行：scp -r skills root@服务器:$(pwd)/ 后重跑本脚本"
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

# ── PostgreSQL ──────────────────────────────────────────────────────────
EFFECTIVE_DSN="${PG_DSN:-}"

# 只有自建数据库（docker / 系统 PostgreSQL）才需要密码。
if [ -z "$EFFECTIVE_DSN" ] && [ -z "${PG_PASSWORD:-}" ]; then
  if [ -f .pg-password ]; then
    PG_PASSWORD="$(cat .pg-password)"
  else
    PG_PASSWORD="$(rand)"
    ( umask 077; printf '%s' "$PG_PASSWORD" > .pg-password )
    info "已生成数据库密码并保存到 .pg-password"
  fi
fi

# 国内直连 Docker Hub 基本必超时。镜像按这个顺序取：
#   本地已有 → 本地 tar 归档 → dockerd 走本地代理直拉官方镜像 → 国内加速源 → 写 daemon 加速器再试
MIRROR_PREFIXES=("docker.1panel.live" "docker.m.daocloud.io" "docker.1ms.run" "hub.rat.dev")
RESOLVED_IMAGE=""

# 拉镜像的是 dockerd 而不是当前 shell，所以代理必须配到 systemd 的 docker.service 上。
# 服务器上常见 Clash/v2ray 的 HTTP 端口，按命中率排列。
PROXY_PORTS=(7897 7890 7891 1080 10809 2080 8889 6152)
DETECTED_PROXY=""

proxy_works(){
  local p="$1" code=""
  command -v curl >/dev/null 2>&1 || return 1
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 6 --connect-timeout 4 \
    --noproxy '' --proxy "http://${p}" https://registry-1.docker.io/v2/ 2>/dev/null || true)"
  # Docker Hub 的 /v2/ 未认证时返回 401，能拿到 401 就说明链路是通的。
  [ "$code" = "200" ] || [ "$code" = "401" ]
}

detect_proxy(){
  if [ -n "${DOCKER_PROXY:-}" ]; then
    DETECTED_PROXY="${DOCKER_PROXY#http://}"
    DETECTED_PROXY="${DETECTED_PROXY#https://}"
    ok "使用指定代理：$DETECTED_PROXY"
    return 0
  fi
  local p
  for p in "${PROXY_PORTS[@]}"; do
    # 端口没在监听就不必浪费 6 秒去试。
    if command -v ss >/dev/null 2>&1 && ! ss -ltn 2>/dev/null | grep -q ":${p} "; then
      continue
    fi
    if proxy_works "127.0.0.1:${p}"; then
      DETECTED_PROXY="127.0.0.1:${p}"
      ok "检测到本地代理：$DETECTED_PROXY（docker 可经它拉取官方镜像）"
      return 0
    fi
  done
  return 1
}

configure_dockerd_proxy(){
  local p="$1" dir=/etc/systemd/system/docker.service.d
  if grep -rqs -i 'proxy' "$dir" 2>/dev/null; then
    info "dockerd 已配置过代理，跳过"
    return 0
  fi
  info "给 dockerd 配置代理 $p 并重启 docker…"
  mkdir -p "$dir"
  cat > "$dir/yuanshi-http-proxy.conf" <<EOF
[Service]
Environment="HTTP_PROXY=http://${p}"
Environment="HTTPS_PROXY=http://${p}"
Environment="NO_PROXY=localhost,127.0.0.1,::1"
EOF
  systemctl daemon-reload 2>/dev/null || true
  systemctl restart docker 2>/dev/null || true
  sleep 2
  if docker info >/dev/null 2>&1; then
    ok "dockerd 代理已生效"
    return 0
  fi
  warn "docker 重启后不可用，删除代理配置回退"
  rm -f "$dir/yuanshi-http-proxy.conf"
  systemctl daemon-reload 2>/dev/null || true
  systemctl restart docker 2>/dev/null || true
  return 1
}

pg_image_candidates(){
  local img="$PG_IMAGE"
  printf '%s\n' "$img"
  # 只给官方短名追加加速器前缀；自带仓库地址的镜像保持原样。
  if ! printf '%s' "$img" | grep -q '/'; then
    local p
    for p in "${MIRROR_PREFIXES[@]}"; do
      printf '%s/library/%s\n' "$p" "$img"
    done
  fi
}

configure_docker_mirror(){
  local f=/etc/docker/daemon.json
  if grep -qs 'registry-mirrors' "$f"; then
    info "docker 已配置镜像加速器，跳过"
    return 0
  fi
  warn "写入 docker 镜像加速器配置（$f）…"
  mkdir -p /etc/docker
  local mirrors=()
  if [ -n "${DOCKER_MIRROR:-}" ]; then mirrors+=("$DOCKER_MIRROR"); fi
  mirrors+=("https://docker.1panel.live" "https://docker.m.daocloud.io" "https://docker.1ms.run" "https://hub.rat.dev")
  if [ -s "$f" ]; then
    cp -a "$f" "$f.bak.$(date +%s)" 2>/dev/null || true
    # 已有 daemon.json：尽量合并，别丢掉 data-root 之类的既有配置。
    if command -v python3 >/dev/null 2>&1; then
      python3 - "$f" "${mirrors[@]}" <<'PY' >/dev/null 2>&1 || true
import json, sys
p, ms = sys.argv[1], sys.argv[2:]
d = json.load(open(p))
d["registry-mirrors"] = ms
json.dump(d, open(p, "w"), indent=2)
PY
    fi
  fi
  if ! grep -qs 'registry-mirrors' "$f"; then
    {
      printf '{\n  "registry-mirrors": [\n'
      local i
      for i in "${!mirrors[@]}"; do
        printf '    "%s"' "${mirrors[$i]}"
        if [ "$i" -lt $(( ${#mirrors[@]} - 1 )) ]; then printf ','; fi
        printf '\n'
      done
      printf '  ]\n}\n'
    } > "$f"
  fi
  systemctl daemon-reload 2>/dev/null || true
  systemctl restart docker 2>/dev/null || true
  sleep 2
}

try_pull(){
  local img="$1" t="${2:-$PG_PULL_TIMEOUT}" logf rc=0
  logf="$(mktemp)"
  info "拉取镜像 $img（超时 ${t}s，失败会自动换源）…"
  if command -v timeout >/dev/null 2>&1; then
    timeout "$t" docker pull "$img" 2>&1 | tee "$logf" || rc=$?
  else
    docker pull "$img" 2>&1 | tee "$logf" || rc=$?
  fi
  if [ "$rc" -eq 0 ]; then
    ok "镜像就绪：$img"
    rm -f "$logf"
    return 0
  fi
  warn "拉取失败：$img"
  tail -n 2 "$logf" 2>/dev/null | sed 's/^/    /' || true
  rm -f "$logf"
  return 1
}

load_local_image_tar(){
  local f
  for f in ./postgres*.tar ./postgres*.tar.gz ./pg*.tar ./pg*.tar.gz; do
    [ -f "$f" ] || continue
    info "从本地归档导入镜像：$f"
    if [ "${f##*.}" = "gz" ]; then
      gunzip -c "$f" | docker load >/dev/null 2>&1 || warn "导入失败：$f"
    else
      docker load -i "$f" >/dev/null 2>&1 || warn "导入失败：$f"
    fi
  done
  local img
  while IFS= read -r img; do
    if docker image inspect "$img" >/dev/null 2>&1; then
      RESOLVED_IMAGE="$img"
      ok "本地镜像可用：$img"
      return 0
    fi
  done < <(pg_image_candidates)
  return 1
}

resolve_pg_image(){
  local img
  # 1) 本地已经有（可能是上次 pull 成功 / 手动导入的另一个 tag）
  while IFS= read -r img; do
    if docker image inspect "$img" >/dev/null 2>&1; then
      RESOLVED_IMAGE="$img"
      ok "本地已有镜像：$img"
      return 0
    fi
  done < <(pg_image_candidates)
  # 2) 本地 tar 归档
  if load_local_image_tar; then
    return 0
  fi
  # 3) 有本地代理就走代理直拉官方镜像（镜像名最干净，也最快）
  if detect_proxy; then
    if configure_dockerd_proxy "$DETECTED_PROXY"; then
      if try_pull "$PG_IMAGE" 300; then
        RESOLVED_IMAGE="$PG_IMAGE"
        return 0
      fi
    fi
  fi
  # 4) 无代理 / 代理拉不动：逐个国内仓库直连拉取
  local t
  while IFS= read -r img; do
    t="$PG_PULL_TIMEOUT"
    # 官方短名在没有代理时基本必然超时，别耗满整个超时窗口。
    case "$img" in
      */*) : ;;
      *) if [ "$t" -gt 45 ]; then t=45; fi ;;
    esac
    if try_pull "$img" "$t"; then
      RESOLVED_IMAGE="$img"
      return 0
    fi
  done < <(pg_image_candidates)
  # 5) 配镜像加速器后重试一轮
  warn "直连全部失败，切换镜像加速器后重试…"
  configure_docker_mirror || true
  while IFS= read -r img; do
    if try_pull "$img"; then
      RESOLVED_IMAGE="$img"
      return 0
    fi
  done < <(pg_image_candidates)
  return 1
}

port_in_use(){
  if command -v ss >/dev/null 2>&1; then
    ss -ltn 2>/dev/null | grep -q "127.0.0.1:${PG_PORT} "
  elif command -v netstat >/dev/null 2>&1; then
    netstat -ltn 2>/dev/null | grep -q "127.0.0.1:${PG_PORT} "
  else
    return 1
  fi
}

wait_pg_ready(){
  info "等待 PostgreSQL 就绪…"
  local i
  for i in $(seq 1 60); do
    if docker exec "$PG_CONTAINER" pg_isready -U "$PG_USER" -d "$PG_DB" >/dev/null 2>&1; then
      ok "PostgreSQL 已就绪"
      return 0
    fi
    sleep 1
  done
  warn "PostgreSQL 等待超时，继续启动（应用会自行重试连接）"
}

# 仅 ALLOW_SYSTEM_PG=1 时才会走到这里：所有镜像源都拿不到时的显式降级。
ensure_system_postgres(){
  warn "改用系统 PostgreSQL（显式开启 ALLOW_SYSTEM_PG，apt/yum 安装）…"
  if ! command -v psql >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1; then
      apt-get update && apt-get install -y postgresql
    elif command -v yum >/dev/null 2>&1; then
      yum install -y postgresql-server postgresql || die "自动安装 PostgreSQL 失败，请手动安装后重试"
      postgresql-setup --initdb 2>/dev/null || true
    else
      die "无法自动安装 PostgreSQL，请手动安装后重试"
    fi
  fi
  systemctl enable --now postgresql 2>/dev/null || true
  runuser -u postgres -- psql -tAc "SELECT 1 FROM pg_roles WHERE rolname='${PG_USER}'" 2>/dev/null | grep -q 1 \
    || runuser -u postgres -- psql -c "CREATE USER ${PG_USER} WITH PASSWORD '${PG_PASSWORD}';"
  runuser -u postgres -- psql -tAc "SELECT 1 FROM pg_database WHERE datname='${PG_DB}'" 2>/dev/null | grep -q 1 \
    || runuser -u postgres -- psql -c "CREATE DATABASE ${PG_DB} OWNER ${PG_USER};"
  EFFECTIVE_DSN="postgres://${PG_USER}:${PG_PASSWORD}@127.0.0.1:5432/${PG_DB}?sslmode=disable"
  ok "系统 PostgreSQL 就绪：127.0.0.1:5432/${PG_DB}"
}

PG_MODE=""
if [ -n "$EFFECTIVE_DSN" ]; then
  PG_MODE="external"
  info "使用外部 PostgreSQL（PG_DSN），跳过容器"
else
  ensure_docker
  # 从 artex 改名为 yuanshi 之前的旧容器：沿用而不是新建。
  #
  # 容器名只是外部标识，数据全在卷里。改名之后若直接按新名字建一个空库，
  # 旧数据会留在 artex-pg 里没人认领 —— 表现就是"升级完数据全没了"。
  # 所以这里先认旧名：容器、数据卷、里面的库全都不动，只是继续用它。
  if [ "$PG_CONTAINER" = "yuanshi-pg" ] && ! docker ps -a --format '{{.Names}}' | grep -qx "$PG_CONTAINER" \
     && docker ps -a --format '{{.Names}}' | grep -qx "artex-pg"; then
    PG_CONTAINER="artex-pg"
    # 旧容器里的库名与账号是 artex，跟着它走，别用新默认值去连。
    [ "$PG_USER" = "yuanshi" ] && PG_USER="artex"
    [ "$PG_DB" = "yuanshi" ] && PG_DB="artex"
    info "检测到旧版容器 artex-pg（含既有数据），继续沿用：库 $PG_DB / 用户 $PG_USER"
  fi
  # 已有容器（无论运行中还是停止）直接复用，保证数据卷不丢。
  if docker ps -a --format '{{.Names}}' | grep -qx "$PG_CONTAINER"; then
    info "PostgreSQL 容器 $PG_CONTAINER 已存在"
    if docker ps --format '{{.Names}}' | grep -qx "$PG_CONTAINER" \
       || docker start "$PG_CONTAINER" >/dev/null 2>&1; then
      PG_MODE="container"
    else
      warn "容器无法启动，删除后重建（数据卷 ${PG_CONTAINER}-data 保留）"
      docker rm -f "$PG_CONTAINER" >/dev/null 2>&1 || true
    fi
  fi

  if [ -z "$PG_MODE" ]; then
    if port_in_use; then
      die "127.0.0.1:${PG_PORT} 已被占用（可能是系统自带 PostgreSQL）。换个端口重试：PG_PORT=5433 ./deploy-server.sh"
    fi
    if resolve_pg_image; then
      info "创建 PostgreSQL 容器 $PG_CONTAINER（镜像 $RESOLVED_IMAGE）…"
      if docker run -d --name "$PG_CONTAINER" \
        -p "127.0.0.1:${PG_PORT}:5432" \
        -e POSTGRES_USER="$PG_USER" \
        -e POSTGRES_PASSWORD="$PG_PASSWORD" \
        -e POSTGRES_DB="$PG_DB" \
        -v "${PG_CONTAINER}-data:/var/lib/postgresql/data" \
        --restart unless-stopped \
        "$RESOLVED_IMAGE" >/dev/null; then
        PG_MODE="container"
        ok "PostgreSQL 容器就绪：127.0.0.1:${PG_PORT}/${PG_DB}"
      else
        docker rm -f "$PG_CONTAINER" >/dev/null 2>&1 || true
        die "PostgreSQL 容器创建失败。排查：docker logs $PG_CONTAINER"
      fi
    elif [ "${ALLOW_SYSTEM_PG:-0}" = "1" ]; then
      ensure_system_postgres
      PG_MODE="system"
    else
      die "PostgreSQL 镜像拉取失败（已试本地代理、官方源和国内镜像）。四条出路：
  1) 服务器上有代理就直接告诉脚本端口：
       DOCKER_PROXY=127.0.0.1:7897 ./deploy-server.sh
     curl 走代理通 ≠ docker 通：拉镜像的是 dockerd，必须配 systemd 代理（脚本会自动做）。
  2) 本地拉好再上传：
       docker pull ${PG_IMAGE}
       docker save -o postgres-16-alpine.tar ${PG_IMAGE}
     scp postgres-16-alpine.tar root@server:$(pwd)/
     重跑本脚本会自动 docker load
  3) 已有数据库：
       PG_DSN='postgres://user:pass@host:5432/db?sslmode=disable' ./deploy-server.sh
  4) 确认要用系统 PostgreSQL（不推荐，会装进宿主机）：
       ALLOW_SYSTEM_PG=1 ./deploy-server.sh"
    fi
  fi

  if [ "$PG_MODE" = "container" ]; then
    EFFECTIVE_DSN="postgres://${PG_USER}:${PG_PASSWORD}@127.0.0.1:${PG_PORT}/${PG_DB}?sslmode=disable"
    wait_pg_ready
  fi
fi

# ── config.json ─────────────────────────────────────────────────────────
if [ -f config.json ]; then
  info "沿用已存在的 config.json（数据库连接以它为准）"
else
  if [ -d ./skills ]; then
    cat > config.json <<JSON
{
  "database": {
    "dsn": "${EFFECTIVE_DSN}"
  },
  "skill_dir": "$(pwd)/skills"
}
JSON
  else
    cat > config.json <<JSON
{
  "database": {
    "dsn": "${EFFECTIVE_DSN}"
  }
}
JSON
  fi
  chmod 600 config.json
  ok "已生成 config.json"
fi

# ── 停掉旧进程 ──────────────────────────────────────────────────────────
port="${YUANSHI_ADDR##*:}"
if command -v lsof >/dev/null 2>&1; then
  for pid in $(lsof -t -iTCP:"$port" -sTCP:LISTEN 2>/dev/null || true); do
    kill -TERM "$pid" 2>/dev/null || true
  done
  sleep 1
fi

# ── 后台启动（start.sh 负责崩溃重启与信号转发）──────────────────────────
info "启动 ARTEX（$LAUNCHER）…"
YUANSHI_ACCESS_TOKEN="$YUANSHI_ACCESS_TOKEN" nohup "$LAUNCHER" -addr "$YUANSHI_ADDR" -proxy "$YUANSHI_PROXY" > yuanshi.log 2>&1 &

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
  warn "启动超时，请查看日志：$(pwd)/yuanshi.log"
  tail -n 20 yuanshi.log 2>/dev/null || true
  exit 1
fi

ok "YuanShi 已启动（后台，日志：$(pwd)/yuanshi.log）"

# ── 打印敲门地址 ────────────────────────────────────────────────────────
if grep -q "敲门地址" yuanshi.log 2>/dev/null; then
  echo
  grep "敲门地址" yuanshi.log | tail -1
  echo
  info "把上面的 localhost 换成服务器 IP/域名，在浏览器打开即可"
else
  info "门卫未启用（YUANSHI_ACCESS_TOKEN 为空），直接访问 http://服务器IP:${port}/"
fi

info "常用命令："
echo "  查看日志   tail -f $(pwd)/yuanshi.log"
echo "  停止服务   pkill -f 'yuanshi -addr'"
echo "  重启服务   ./deploy-server.sh"
