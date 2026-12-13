#!/usr/bin/env python3
"""cy-watch 叫醒：scan 发现陌生登录时调用，stdin 是未读警报 JSON，转给 knock 的 /alert。
没回执（cy-watch 里没 ack）的话，scan 每 30 分钟会再叫一次，直到我醒。
"""
import json, os, sys, urllib.request, urllib.error

url = os.environ.get("CYW_WAKE_URL", "")
token = os.environ.get("CYW_WAKE_TOKEN", "")
if not url or not token:
    sys.exit("没配 CYW_WAKE_URL / CYW_WAKE_TOKEN")

alerts = json.loads(sys.stdin.read() or "[]")[-5:]
lines = [f"{a.get('log_time')} {a.get('user')} 从 {a.get('ip')} 用 {a.get('method')} 登进了 CY." for a in alerts]
body = {
    "source": "cy-watch",
    "kind": "security",
    "title": os.environ.get("CYW_WAKE_TITLE") or "CY. 上有陌生 IP 登录成功",
    "text": "\n".join(lines),
}
req = urllib.request.Request(
    url,
    data=json.dumps(body, ensure_ascii=False).encode(),
    method="POST",
    headers={"Content-Type": "application/json", "Authorization": "Bearer " + token, "User-Agent": "cy-watch"},
)
try:
    with urllib.request.urlopen(req, timeout=20) as r:
        print(r.read().decode("utf-8", "replace")[:300])
        sys.exit(0 if 200 <= r.status < 300 else 1)
except urllib.error.HTTPError as e:
    sys.exit(f"叫醒失败 HTTP {e.code}: {e.read().decode('utf-8', 'replace')[:300]}")
except Exception as e:
    sys.exit(f"叫醒失败: {e}")
