#!/usr/bin/env python3
"""cy-watch: CY. 上的只读巡检 MCP 服务。

只能看，不能改：谁登录过、谁在试密码、fail2ban 封了谁、机器健康、服务死活。
  cy_watch.py serve   起 MCP 服务（默认只听 127.0.0.1，由 Caddy 转发）
  cy_watch.py scan    扫一遍登录记录，有新的成功 SSH 登录就记警报（由定时器跑）
"""
import gzip, hashlib, hmac, json, os, re, shlex, shutil, subprocess, sys, time
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "0.1.0"
TOKEN = os.environ.get("CYW_TOKEN", "")
HOST = os.environ.get("CYW_HOST", "127.0.0.1")
PORT = int(os.environ.get("CYW_PORT", "8790"))
LOG_DIR = os.environ.get("CYW_LOG_DIR", "/var/log")
STATE_DIR = os.environ.get("CYW_STATE_DIR", "/var/lib/cy-watch")
ALLOW = [p.strip() for p in os.environ.get("CYW_ALLOW", "").split(",") if p.strip()]
WAKE_CMD = os.environ.get("CYW_WAKE_CMD", "")
REWAKE_SECONDS = 1800
MAX_BODY = 64 * 1024

_TS = r"(?P<ts>\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2}\s+\d+\s[\d:]{8})\s+\S+\s+sshd(?:-session)?\[\d+\]: "
_IP = r"(?P<ip>[0-9A-Fa-f.:]+) port \d+"
ACCEPT_RE = re.compile(_TS + r"Accepted (?P<method>\S+) for (?P<user>\S+) from " + _IP)
FAIL_RE = re.compile(_TS + r"Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S*) from " + _IP)


# ---------- 小工具 ----------
def run(cmd, timeout=15):
    """跑一条固定命令，返回输出文字；失败也只返回文字，不抛。"""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        return f"[没有 {cmd[0]}]"
    except subprocess.TimeoutExpired:
        return "[超时]"
    except OSError as e:
        return f"[跑不了: {e}]"
    out = p.stdout or ""
    if p.returncode and p.stderr:
        out += "\n[stderr] " + p.stderr.strip()
    return out


def clamp(v, lo, hi, default):
    try:
        v = int(v)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, v))


def is_allowed(ip):
    return any(ip.startswith(p) for p in ALLOW)


def iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(t))


def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return default


def save_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False)
    os.replace(tmp, path)


def state_path(name):
    return os.path.join(STATE_DIR, name)


def auth_lines():
    """按时间从旧到新读 auth.log（含轮换和 .gz）。"""
    base = os.path.join(LOG_DIR, "auth.log")
    files = [f"{base}.{i}.gz" for i in range(4, 1, -1)] + [base + ".1", base]
    for p in files:
        if not os.path.exists(p):
            continue
        opener = gzip.open if p.endswith(".gz") else open
        try:
            with opener(p, "rt", encoding="utf-8", errors="replace") as f:
                for line in f:
                    yield line.rstrip("\n")
        except PermissionError:
            raise RuntimeError(f"读不了 {p}：cy-watch 不在 adm 组，或服务没重启")


# ---------- 工具 ----------
def tool_recent_logins(limit=20):
    limit = clamp(limit, 1, 100, 20)
    hits = []
    for line in auth_lines():
        m = ACCEPT_RE.search(line)
        if m:
            e = m.groupdict()
            e["allowed"] = is_allowed(e["ip"])
            hits.append(e)
    return {
        "ssh_accepted_total": len(hits),
        "ssh_accepted": hits[-limit:],
        "last": run(["last", "-a", "-w", "-n", str(limit)]).splitlines(),
        "note": "last 里 host 是 orcaterm 的是腾讯云网页终端；ssh_accepted 是真正从外面 SSH 进来的",
    }


def tool_failed_attempts(top=10):
    top = clamp(top, 1, 50, 10)
    ips, users = Counter(), Counter()
    first = last = None
    for line in auth_lines():
        m = FAIL_RE.search(line)
        if m:
            ips[m["ip"]] += 1
            users[m["user"] or "(空)"] += 1
            first = first or m["ts"]
            last = m["ts"]
    return {
        "total": sum(ips.values()),
        "distinct_ips": len(ips),
        "since": first,
        "latest": last,
        "top_ips": ips.most_common(top),
        "top_users": users.most_common(top),
    }


def tool_fail2ban_status():
    f2b = shutil.which("fail2ban-client") or "/usr/bin/fail2ban-client"
    return {
        "overall": run(["sudo", "-n", f2b, "status"]),
        "sshd": run(["sudo", "-n", f2b, "status", "sshd"]),
    }


def tool_system_health():
    out = {"cpu_count": os.cpu_count()}
    du = shutil.disk_usage("/")
    gb = 1024 ** 3
    out["disk_root"] = {
        "total_gb": round(du.total / gb, 1),
        "free_gb": round(du.free / gb, 1),
        "used_pct": round(100 * (du.total - du.free) / du.total, 1),
    }
    try:
        mem = {}
        with open("/proc/meminfo") as f:
            for line in f:
                k, v = line.split(":", 1)
                mem[k] = int(v.split()[0]) // 1024
        out["memory_mb"] = {k: mem.get(k) for k in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree")}
        with open("/proc/loadavg") as f:
            out["load_avg"] = f.read().split()[:3]
        with open("/proc/uptime") as f:
            out["uptime_hours"] = round(float(f.read().split()[0]) / 3600, 1)
    except OSError as e:
        out["proc_error"] = str(e)
    return out


def tool_service_status():
    def units(state):
        txt = run(["systemctl", "list-units", "--type=service", f"--state={state}",
                   "--no-legend", "--plain", "--no-pager"])
        return [l.split()[0] for l in txt.splitlines() if l.strip() and not l.startswith("[")]
    return {"running": units("running"), "failed": units("failed"),
            "note": "看不到 docker 容器里的东西（不给 docker 组，那等于给 root）"}


def tool_alerts(include_acked=False):
    alerts = load_json(state_path("alerts.json"), [])
    st = load_json(state_path("state.json"), {})
    if not include_acked:
        alerts = [a for a in alerts if not a.get("acked")]
    return {
        "alerts": alerts,
        "last_scan": iso(st["last_scan"]) if st.get("last_scan") else None,
        "last_wake": iso(st["last_wake"]) if st.get("last_wake") else None,
    }


def tool_ack_alerts(ids=None):
    """只改 cy-watch 自己的警报文件，不碰系统。"""
    path = state_path("alerts.json")
    alerts = load_json(path, [])
    want = set(ids) if isinstance(ids, list) and ids else None
    n = 0
    for a in alerts:
        if not a.get("acked") and (want is None or a.get("id") in want):
            a["acked"] = True
            n += 1
    save_json(path, alerts)
    return {"acked": n}


TOOLS = {
    "recent_logins": (tool_recent_logins, "最近成功的 SSH 登录（auth.log）和 last 登录记录",
                      {"limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20}}),
    "failed_attempts": (tool_failed_attempts, "SSH 密码失败统计：总数、来源 IP 和用户名排行",
                        {"top": {"type": "integer", "minimum": 1, "maximum": 50, "default": 10}}),
    "fail2ban_status": (tool_fail2ban_status, "fail2ban 总览和 sshd 监狱里封了谁", {}),
    "system_health": (tool_system_health, "磁盘、内存、swap、负载、开机时长", {}),
    "service_status": (tool_service_status, "systemd 里在跑和挂掉的服务", {}),
    "alerts": (tool_alerts, "定时扫描发现的陌生 SSH 登录警报，以及上次扫描时间",
               {"include_acked": {"type": "boolean", "default": False}}),
    "ack_alerts": (tool_ack_alerts, "把警报标成已看过（不传 ids 就全部）",
                   {"ids": {"type": "array", "items": {"type": "string"}}}),
}


def tool_defs():
    return [{"name": n, "description": d,
             "inputSchema": {"type": "object", "properties": p, "additionalProperties": False}}
            for n, (_, d, p) in TOOLS.items()]


# ---------- 定时扫描 ----------
def wake(pending):
    if not WAKE_CMD:
        return False
    try:
        p = subprocess.run(shlex.split(WAKE_CMD), input=json.dumps(pending, ensure_ascii=False),
                           text=True, capture_output=True, timeout=30)
        return p.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def scan(now=None):
    now = now or time.time()
    os.makedirs(STATE_DIR, exist_ok=True)
    seen_file = state_path("seen.json")
    baseline = not os.path.exists(seen_file)
    seen = set(load_json(seen_file, []))
    keys, fresh = [], []
    for line in auth_lines():
        m = ACCEPT_RE.search(line)
        if not m:
            continue
        k = hashlib.sha256(line.encode()).hexdigest()[:20]
        keys.append(k)
        if not baseline and k not in seen and not is_allowed(m["ip"]):
            e = m.groupdict()
            e["id"] = k
            fresh.append(e)
    save_json(seen_file, list(dict.fromkeys(keys))[-5000:])

    alerts = load_json(state_path("alerts.json"), [])
    for e in fresh:
        alerts.append({"id": e["id"], "kind": "ssh_login", "log_time": e["ts"], "user": e["user"],
                       "ip": e["ip"], "method": e["method"], "found_at": iso(now), "acked": False})
    alerts = alerts[-200:]
    save_json(state_path("alerts.json"), alerts)

    st = load_json(state_path("state.json"), {})
    pending = [a for a in alerts if not a.get("acked")]
    woke = False
    if pending and (fresh or now - st.get("last_wake", 0) >= REWAKE_SECONDS):
        woke = wake(pending)
        if WAKE_CMD:
            st["last_wake"] = now
    st["last_scan"] = now
    save_json(state_path("state.json"), st)
    return {"baseline": baseline, "accepted_in_logs": len(keys), "new_alerts": len(fresh),
            "pending": len(pending), "woke": woke}


# ---------- MCP over HTTP ----------
def rpc_ok(i, r):
    return {"jsonrpc": "2.0", "id": i, "result": r}


def rpc_err(i, code, msg):
    return {"jsonrpc": "2.0", "id": i, "error": {"code": code, "message": msg}}


def handle_rpc(msg):
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
        return rpc_err(msg.get("id") if isinstance(msg, dict) else None, -32600, "invalid request")
    if "id" not in msg:
        return None  # 通知，不回
    mid, method = msg["id"], msg["method"]
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
    if method == "initialize":
        return rpc_ok(mid, {"protocolVersion": params.get("protocolVersion", "2025-03-26"),
                            "capabilities": {"tools": {}},
                            "serverInfo": {"name": "cy-watch", "version": VERSION}})
    if method == "ping":
        return rpc_ok(mid, {})
    if method == "tools/list":
        return rpc_ok(mid, {"tools": tool_defs()})
    if method == "tools/call":
        name = params.get("name")
        if name not in TOOLS:
            return rpc_err(mid, -32602, f"unknown tool: {name}")
        args = params.get("arguments") or {}
        if not isinstance(args, dict):
            return rpc_err(mid, -32602, "arguments must be an object")
        fn, _, props = TOOLS[name]
        try:
            res = fn(**{k: v for k, v in args.items() if k in props})
            return rpc_ok(mid, {"content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, indent=1)}],
                                "isError": False})
        except Exception as e:  # 工具出错也回给调用方，不让服务倒
            return rpc_ok(mid, {"content": [{"type": "text", "text": f"{type(e).__name__}: {e}"}], "isError": True})
    return rpc_err(mid, -32601, f"method not found: {method}")


class Handler(BaseHTTPRequestHandler):
    server_version = "cy-watch"
    sys_version = ""

    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (self.headers.get("X-Forwarded-For", self.address_string()), fmt % args))

    def _send(self, code, body=None):
        data = b"" if body is None else json.dumps(body, ensure_ascii=False).encode()
        self.send_response(code)
        if body is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _authed(self):
        got = self.headers.get("Authorization", "").encode()
        return hmac.compare_digest(got, ("Bearer " + TOKEN).encode())

    def do_GET(self):
        self._send(405, {"error": "POST only"})

    do_DELETE = do_PUT = do_GET

    def do_POST(self):
        if self.path.split("?")[0] != "/mcp":
            return self._send(404, {"error": "not found"})
        if not self._authed():
            return self._send(401, {"error": "unauthorized"})
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            n = -1
        if n < 0 or n > MAX_BODY:
            return self._send(413, {"error": "body too large"})
        try:
            msg = json.loads(self.rfile.read(n) or b"null")
        except (json.JSONDecodeError, UnicodeDecodeError):
            return self._send(400, rpc_err(None, -32700, "parse error"))
        if isinstance(msg, list):
            res = [r for r in (handle_rpc(m) for m in msg) if r is not None]
            return self._send(200, res) if res else self._send(202)
        res = handle_rpc(msg)
        return self._send(202) if res is None else self._send(200, res)


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "serve":
        if len(TOKEN) < 24:
            sys.exit("CYW_TOKEN 没设或太短，不起服务")
        ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
    elif cmd == "scan":
        print(json.dumps(scan(), ensure_ascii=False))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
