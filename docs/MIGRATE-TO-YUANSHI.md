# 从 ARTEX 迁移到 YuanShi（服务器升级指南）

本次改名是**破坏性**的：可执行文件名、环境变量前缀、Cookie 名、登录用户名全变了。
按下面的顺序操作，数据库与历史数据不会丢。

> 你的部署形态：**二进制直接运行 + 系统安装的 PostgreSQL**（应用不在容器里）。
> 因此数据库可以完全不动，只需换二进制 + 改环境变量。

---

## 一、先搞清楚：哪些变了，哪些没变

| 项目 | 旧（ARTEX） | 新（YuanShi） | 要不要动 |
|---|---|---|---|
| 可执行文件 | `artex` | `yuanshi` | 换文件 |
| 环境变量前缀 | `ARTEX_*` | `YUANSHI_*` | **必须改**，旧名不再识别 |
| 启动参数 | `-addr` `-proxy` `-data` | 同左 | 不变 |
| 配置文件 | `config.json` | `config.json` | 不变，内容照旧 |
| 数据库 | 任意库名 | 同左 | **完全不动** |
| data 目录 | `data/` | `data/` | 不变 |
| 登录用户名 | `ARTEX` | `YuanShi` | 登录时改填 |
| 登录密码 | 不变 | 不变 | 不变 |
| 浏览器 Cookie | `artex_token` | `yuanshi_token` | 重新登录即可 |

**最关键的一条**：数据库、`config.json`、`data/` 目录都不需要动。
改名只影响「怎么启动它」和「怎么登录」。

---

## 二、升级步骤

### 步骤 0：备份（务必做）

```bash
# 在服务器上
cd /opt/artex                      # 你现在的部署目录，按实际改

# ① 备份数据库
pg_dump -U artex -d artex > /root/artex-backup-$(date +%F).sql

# ② 备份数据目录与配置
tar czf /root/artex-data-$(date +%F).tar.gz ./data ./config.json

# ③ 备份旧二进制（回滚用）
cp ./artex /root/artex.old-binary
```

### 步骤 1：本地编译新二进制

在**你的开发机**（不是服务器）执行：

```bash
cd /Users/mac/Desktop/Yuanshi

# 交叉编译到 Linux（按服务器架构选，绝大多数是 amd64）
YUANSHI_SKIP_NPM_CI=1 ./build.sh --target linux/amd64
# ARM 服务器用：YUANSHI_SKIP_NPM_CI=1 ./build.sh --target linux/arm64

# 产物：dist/yuanshi-linux-amd64/yuanshi
```

> 构建脚本自身的开关（`YUANSHI_SKIP_NPM_CI`、`YUANSHI_SKIP_FRONTEND`、
> `YUANSHI_TARGETS` 等）也一并改成了 `YUANSHI_` 前缀，旧名不再识别。

### 步骤 2：上传到服务器

```bash
scp dist/yuanshi-linux-amd64/yuanshi root@你的服务器:/opt/artex/yuanshi
scp start.sh deploy-server.sh root@你的服务器:/opt/artex/
```

### 步骤 3：停掉旧进程

```bash
# 在服务器上
cd /opt/artex
pkill -f './artex -addr'          # 或你原来的停止方式
sleep 2
pgrep -fl artex                   # 确认已停
```

### 步骤 4：改环境变量

这是**唯一容易出错**的一步。旧变量名 `ARTEX_*` 新程序完全不认。

如果你用 `start.sh` 或 `deploy-server.sh` 启动，它们已经全部改成读 `YUANSHI_*`，
不用手工处理。但如果你有自己的 systemd unit 或自定义脚本，需要改：

```bash
# 旧
Environment="ARTEX_PG_DSN=postgres://artex:密码@127.0.0.1:5432/artex?sslmode=disable"
Environment="ARTEX_ACCESS_TOKEN=你的令牌"

# 新
Environment="YUANSHI_PG_DSN=postgres://artex:密码@127.0.0.1:5432/artex?sslmode=disable"
Environment="YUANSHI_ACCESS_TOKEN=你的令牌"
```

> 注意 DSN 里的 `artex`（用户名和库名）**不要改** —— 那是你现有数据库的名字，
> 改了就连不上了。只有环境变量的**前缀**要改。

批量替换参考：

```bash
sed -i 's/ARTEX_/YUANSHI_/g' /etc/systemd/system/artex.service
systemctl daemon-reload
```

### 步骤 5：启动

**方式 A：用部署脚本（推荐，会自动写 config.json 并校验）**

```bash
cd /opt/artex

# 你的库名/用户名仍是 artex，DSN 指向它即可，脚本不会去建容器
PG_DSN='postgres://artex:你的密码@127.0.0.1:5432/artex?sslmode=disable' \
YUANSHI_ACCESS_TOKEN='你的令牌' \
./deploy-server.sh
```

脚本会：
- 跳过容器（因为有 `PG_DSN`）
- 发现 `config.json` 已存在 → **沿用其中的 DSN**，不覆盖
- 后台启动 `./yuanshi`

**方式 B：直接跑**

```bash
cd /opt/artex
YUANSHI_PG_DSN='postgres://artex:密码@127.0.0.1:5432/artex?sslmode=disable' \
YUANSHI_ACCESS_TOKEN='你的令牌' \
nohup ./yuanshi -addr :8787 -proxy 127.0.0.1:8788 > yuanshi.log 2>&1 &
```

**方式 C：用 start.sh（带崩溃自动重启）**

```bash
cd /opt/artex
YUANSHI_PG_DSN='postgres://artex:密码@127.0.0.1:5432/artex?sslmode=disable' \
YUANSHI_ACCESS_TOKEN='你的令牌' \
nohup ./start.sh > yuanshi.log 2>&1 &
```

### 步骤 6：验证

```bash
# ① 启动日志
tail -20 yuanshi.log
# 应看到：YuanShi <版本> backend listening on :8787

# ② 任务数量对得上（应该和你迁移前一致）
curl -s "http://127.0.0.1:8787/api/tasks" -H "Cookie: yuanshi_token=<你的JWT>" | head -c 200

# ③ 浏览器打开敲门地址
# http://服务器IP:8787/?access_token=你的令牌
# 标题应为「YuanShi — 自主渗透测试控制台」
```

**登录时用户名填 `YuanShi`**（不是 `ARTEX`），密码不变。

---

## 三、回滚

任何一步出问题，退回旧版：

```bash
cd /opt/artex
pkill -f './yuanshi -addr'
cp /root/artex.old-binary ./artex
chmod +x ./artex

# 用旧变量名启动
ARTEX_PG_DSN='postgres://artex:密码@127.0.0.1:5432/artex?sslmode=disable' \
ARTEX_ACCESS_TOKEN='你的令牌' \
nohup ./artex -addr :8787 -proxy 127.0.0.1:8788 > artex.log 2>&1 &
```

数据库没动过，所以回滚不需要恢复 SQL 备份。那份 `pg_dump` 是保险。

---

## 四、几个容易踩的坑

### 1. 容器版数据库的用户

如果你的 PostgreSQL 是**容器**跑的，`deploy-server.sh` 和 `restart.sh`
已经加了兼容逻辑：先探测旧的 `artex-pg`，存在就沿用它的数据卷和里面的
`artex` 库，不会新建空库。日志里会看到：

```
[*] 检测到旧版容器 artex-pg，沿用其中的既有数据
```

### 2. 浏览器需要重新登录

Cookie 名从 `artex_token` 变成 `yuanshi_token`，旧的登录态失效。
重新登录一次即可，用户名 `YuanShi`。

### 3. 界面偏好会重置

排序、列宽、折叠状态这些存在 localStorage，键名从 `artex_*` 改成 `yuanshi_*`，
会回到默认值。不影响任何业务数据。

### 4. 在线更新暂不可用（直到你发布第一个 Release）

新版的更新源已指向 `coldrainh/yuanshi`。在这个仓库还没有 Release 之前，
页面的「检查更新」会报「仓库不可访问或尚未发布正式版本」。发布第一个 tag 后正常。

---

## 五、之后的日常更新

首次迁移完成后，后续就能用页面一键更新了：

1. 本地打 tag：`git tag v0.3.32 && git push origin v0.3.32`
2. CI 自动构建并发布 Release
3. 服务器页面点「一键更新」

更新链路（`selfupdate`）已经适配新名字：暂存 `yuanshi.new` → 校验 SHA256 →
冒烟测试 → 换装 → 失败自动回滚到 `yuanshi.old`。
