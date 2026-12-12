"""ARTEX/YuanShi 运行时审计钩子（sitecustomize）。

放置位置：镜像内 site-packages 目录下，Python 启动时由 site 模块自动导入：
    /usr/local/lib/python3.12/site-packages/sitecustomize.py

它在解释器层面观测三类事件，这三类正是「读文件变成执行」的最小共因：

  1. os.exec / os.system / subprocess.Popen   —— 谁被执行了、从哪个路径
  2. os.memfd_create                          —— 无文件载荷（内存 fd + exec）
  3. socket.connect                           —— 回连 C2 的目的地址
  4. pickle.find_class                        —— 反序列化的类解析点

设计原则（重要）：
  * 默认 warn：只记录，不改变任何行为。渗透工具链（playwright、pip、nmap 包装脚本）
    在观测期必须能照常跑通，否则这个钩子会先于攻击者把产品搞坏。
  * block 需要显式开启，且只拦「路径/地址明确落在不可信区」的动作，
    不拦系统路径下的正常二进制。
  * 钩子自身异常一律吞掉：审计层绝不能成为可用性故障点。

环境变量：
  YUANSHI_AUDIT_MODE         warn(默认) | block | off
  YUANSHI_AUDIT_LOG          日志文件路径，默认 /app/data/audit/runtime.jsonl
  YUANSHI_QUARANTINE         不可信产物目录，默认 /app/quarantine
  YUANSHI_AUDIT_ALLOW_HOSTS  block 模式下的出网白名单（逗号分隔）
  YUANSHI_AUDIT_BLOCK_PICKLE 1 = block 模式下同时拦 pickle 类解析
"""

from __future__ import annotations

import json
import os
import sys
import time

_MODE = (os.environ.get("YUANSHI_AUDIT_MODE") or "warn").strip().lower()
if _MODE not in ("warn", "block", "off"):
    _MODE = "warn"

_LOG_PATH = os.environ.get("YUANSHI_AUDIT_LOG") or "/app/data/audit/runtime.jsonl"
_QUARANTINE = os.environ.get("YUANSHI_QUARANTINE") or "/app/quarantine"
_ALLOW_HOSTS = {
    h.strip().lower()
    for h in (os.environ.get("YUANSHI_AUDIT_ALLOW_HOSTS") or "").split(",")
    if h.strip()
}
_BLOCK_PICKLE = os.environ.get("YUANSHI_AUDIT_BLOCK_PICKLE") == "1"

# 每进程最多写多少行，避免被高频事件拖垮。
_MAX_LINES = 5000
_written = 0
_state = {"in_hook": False}

# 只订阅高信噪比事件；"open"/"import" 之类高频事件一律不碰。
_INTEREST = frozenset(
    {
        "os.exec",
        "os.system",
        "subprocess.Popen",
        "os.memfd_create",
        "socket.connect",
        "pickle.find_class",
        "ctypes.dlopen",
    }
)

_UNTRUSTED_PREFIXES = ("/tmp/", "/dev/shm/", "/var/tmp/", "/run/shm/")


def _under_quarantine(path: str) -> bool:
    try:
        p = os.path.abspath(path)
    except Exception:
        return False
    q = os.path.abspath(_QUARANTINE)
    return p == q or p.startswith(q + os.sep) or p.startswith(_UNTRUSTED_PREFIXES)


def _allow_host(host: str) -> bool:
    if not host:
        return True
    h = host.strip().lower()
    if h in ("localhost", "127.0.0.1", "::1"):
        return True
    for prefix in ("10.", "127.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.",
                   "172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.",
                   "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31."):
        if h.startswith(prefix):
            return True
    if not _ALLOW_HOSTS:
        # 白名单为空时不拦出网：空配置不能悄悄变成全阻断。
        return True
    for allowed in _ALLOW_HOSTS:
        if h == allowed or h.endswith("." + allowed):
            return True
    return False


def _emit(event: str, detail: dict) -> None:
    global _written
    if _written >= _MAX_LINES:
        return
    _written += 1
    rec = {
        "ts": round(time.time(), 3),
        "pid": os.getpid(),
        "event": event,
        "mode": _MODE,
        "detail": detail,
    }
    line = json.dumps(rec, ensure_ascii=False, default=str)
    try:
        sys.__stderr__.write("[yuanshi-audit] " + line + "\n")
        sys.__stderr__.flush()
    except Exception:
        pass
    try:
        d = os.path.dirname(_LOG_PATH)
        if d:
            os.makedirs(d, exist_ok=True)
        with open(_LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except Exception:
        pass


def _deny(event: str, detail: dict, why: str) -> None:
    _emit(event, detail)
    raise PermissionError(
        "【ARTEX 平台管控·运行时审计】已阻止：" + why + "。"
        "这是平台对本机执行的限制，不是目标侧的防护；改写命令或换解释器都不会改变结论。"
    )


def _hook(event: str, args: tuple) -> None:
    if _state["in_hook"]:
        return
    _state["in_hook"] = True
    try:
        if event in ("os.exec", "subprocess.Popen"):
            path = ""
            argv = ()
            if event == "os.exec":
                path = str(args[0]) if len(args) > 0 else ""
                argv = args[1] if len(args) > 1 and isinstance(args[1], (list, tuple)) else ()
            else:
                path = str(args[0]) if len(args) > 0 else ""
                argv = args[1] if len(args) > 1 and isinstance(args[1], (list, tuple)) else ()
            detail = {"path": path, "argv": [str(a) for a in list(argv)[:16]]}
            if path.startswith("/memfd:") or path.startswith("/proc/self/fd/"):
                _emit("memfd_exec", detail)
                if _MODE == "block":
                    _deny(event, detail, "执行来自内存 fd 的程序（无文件载荷）")
                return
            if _under_quarantine(path):
                if _MODE == "block":
                    _deny(event, detail, "执行不可信目录下的程序：" + path)
                else:
                    _emit("untrusted_exec", detail)
            return

        if event == "os.system":
            cmd = str(args[0]) if args else ""
            _emit("os.system", {"command": cmd[:400]})
            return

        if event == "os.memfd_create":
            name = str(args[0]) if args else ""
            _emit("memfd_create", {"name": name})
            return

        if event == "socket.connect":
            addr = args[1] if len(args) > 1 else None
            host, port = "", 0
            if isinstance(addr, tuple) and len(addr) >= 2:
                host, port = str(addr[0]), addr[1]
            elif isinstance(addr, (str, bytes)):
                host = str(addr)
            detail = {"host": host, "port": port}
            if not _allow_host(host):
                if _MODE == "block":
                    _deny(event, detail, "向非白名单地址建立连接：" + host + ":" + str(port))
                else:
                    _emit("egress_offallowlist", detail)
            else:
                _emit("connect", detail)
            return

        if event == "pickle.find_class":
            detail = {
                "module": str(args[0]) if len(args) > 0 else "",
                "name": str(args[1]) if len(args) > 1 else "",
            }
            _emit("pickle.find_class", detail)
            if _MODE == "block" and _BLOCK_PICKLE:
                _deny(event, detail, "解析 pickle 全局类（反序列化即代码执行）")
            return

        if event == "ctypes.dlopen":
            detail = {"library": str(args[0]) if args else ""}
            _emit("ctypes.dlopen", detail)
            if _MODE == "block" and _under_quarantine(detail["library"]):
                _deny(event, detail, "从不可信目录加载动态库：" + detail["library"])
            return
    except PermissionError:
        raise
    except Exception:
        # 审计失败绝不影响被审计的业务代码。
        pass
    finally:
        _state["in_hook"] = False


if _MODE != "off":
    try:
        sys.addaudithook(_hook)
        _emit("audit_hook_installed", {"mode": _MODE, "quarantine": _QUARANTINE})
    except Exception:
        pass
