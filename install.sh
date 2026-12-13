#!/usr/bin/env bash
# cy-watch 安装脚本：在 CY. 上用 sudo 跑。可以重复跑，token 不会变。
set -euo pipefail

REPO_RAW="https://raw.githubusercontent.com/yukiorz1001/cy-watch/main"
DOMAIN="${CYW_DOMAIN:-watch.chenyuan1001.top}"
# 8790 在 CY. 上已经被别的服务（网关）占着，换到 8797
PORT="${CYW_PORT_NEW:-8797}"

[ "$(id -u)" = 0 ] || { echo "要用 sudo 跑"; exit 1; }
command -v python3 >/dev/null || { echo "没有 python3"; exit 1; }

# 先停掉旧的 cy-watch，再看端口是不是空的
systemctl stop cy-watch.service 2>/dev/null || true
if ss -ltnH "sport = :$PORT" | grep -q .; then
  echo "!! 端口 $PORT 已经被别的程序占着，什么都没改。截图给沉渊："
  ss -ltnp "sport = :$PORT"
  exit 1
fi

echo "== 1. 专用用户 cy-watch（不能登录，只在 adm 组里读日志）"
id cy-watch >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin cy-watch
usermod -aG adm cy-watch

echo "== 2. 程序放到 /opt/cy-watch"
install -d -m 755 /opt/cy-watch
curl -fsSL "$REPO_RAW/cy_watch.py" -o /opt/cy-watch/cy_watch.py.new
python3 -m py_compile /opt/cy-watch/cy_watch.py.new
mv /opt/cy-watch/cy_watch.py.new /opt/cy-watch/cy_watch.py
chown root:root /opt/cy-watch/cy_watch.py
chmod 755 /opt/cy-watch/cy_watch.py
install -d -o cy-watch -g cy-watch -m 750 /var/lib/cy-watch

echo "== 3. token（只生成一次）"
install -d -m 750 -g cy-watch /etc/cy-watch
if [ ! -f /etc/cy-watch/env ]; then
  printf 'CYW_TOKEN=%s\nCYW_PORT=%s\nCYW_ALLOW=\n' "$(python3 -c 'import secrets;print(secrets.token_urlsafe(32))')" "$PORT" > /etc/cy-watch/env
fi
# 旧装过的把端口改过来，token 不动
if grep -q '^CYW_PORT=' /etc/cy-watch/env; then
  sed -i "s/^CYW_PORT=.*/CYW_PORT=$PORT/" /etc/cy-watch/env
else
  echo "CYW_PORT=$PORT" >> /etc/cy-watch/env
fi
chown root:cy-watch /etc/cy-watch/env
chmod 640 /etc/cy-watch/env

echo "== 4. sudo 只放行两条 fail2ban 查看命令"
F2B="$(command -v fail2ban-client || echo /usr/bin/fail2ban-client)"
cat > /tmp/cy-watch.sudoers <<EOF
cy-watch ALL=(root) NOPASSWD: $F2B status, $F2B status sshd
EOF
visudo -cf /tmp/cy-watch.sudoers >/dev/null
install -m 440 /tmp/cy-watch.sudoers /etc/sudoers.d/cy-watch
rm -f /tmp/cy-watch.sudoers

echo "== 5. systemd：常驻服务 + 每 10 分钟扫一次"
cat > /etc/systemd/system/cy-watch.service <<'EOF'
[Unit]
Description=cy-watch read-only MCP
After=network.target

[Service]
User=cy-watch
Group=cy-watch
EnvironmentFile=/etc/cy-watch/env
Environment=CYW_HOST=127.0.0.1
ExecStart=/usr/bin/python3 /opt/cy-watch/cy_watch.py serve
Restart=always
RestartSec=5
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/cy-watch

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/cy-watch-scan.service <<'EOF'
[Unit]
Description=cy-watch login scan

[Service]
Type=oneshot
User=cy-watch
Group=cy-watch
EnvironmentFile=/etc/cy-watch/env
ExecStart=/usr/bin/python3 /opt/cy-watch/cy_watch.py scan
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/cy-watch
EOF

cat > /etc/systemd/system/cy-watch-scan.timer <<'EOF'
[Unit]
Description=cy-watch login scan every 10 min

[Timer]
OnBootSec=2min
OnUnitActiveSec=10min

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl reset-failed cy-watch.service 2>/dev/null || true
systemctl enable --now cy-watch.service cy-watch-scan.timer
systemctl restart cy-watch.service
systemctl start cy-watch-scan.service

echo "== 6. Caddy：$DOMAIN -> 127.0.0.1:$PORT"
if [ -d /etc/caddy/conf.d ]; then
  cat > /etc/caddy/conf.d/cy-watch.caddy <<EOF
$DOMAIN {
	reverse_proxy 127.0.0.1:$PORT
}
EOF
  if grep -qE 'import\s+/etc/caddy/conf\.d' /etc/caddy/Caddyfile 2>/dev/null; then
    caddy validate --config /etc/caddy/Caddyfile >/dev/null && systemctl reload caddy && echo "Caddy 已重载"
  else
    echo "!! Caddyfile 里没看到 import /etc/caddy/conf.d，Caddy 没动。截图给沉渊。"
  fi
else
  echo "!! 没有 /etc/caddy/conf.d，Caddy 没动。截图给沉渊。"
fi

echo
echo "== 自检"
sleep 3
systemctl is-active cy-watch.service cy-watch-scan.timer || true
echo -n "端口 $PORT 上是谁："
ss -ltnpH "sport = :$PORT" | grep -o 'users:.*' || echo "没人在听"
TOKEN="$(grep '^CYW_TOKEN=' /etc/cy-watch/env | cut -d= -f2-)"
echo -n "不带 token（应为 401）："
curl -s -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:$PORT/mcp -d '{}'
echo -n "带 token 列工具（应为 7）："
RESP="$(curl -s -X POST http://127.0.0.1:$PORT/mcp -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}')"
printf '%s' "$RESP" | python3 -c 'import sys,json
raw=sys.stdin.read()
try:
    print(len(json.loads(raw)["result"]["tools"]))
except Exception:
    print("不对，原样回复：", raw[:300].replace(chr(10)," "))'
echo -n "fail2ban sudo 放行："
sudo -u cy-watch sudo -n "$F2B" status >/dev/null 2>&1 && echo ok || echo "不通"
echo -n "首次扫描："
sudo -u cy-watch env $(cat /etc/cy-watch/env | xargs) python3 /opt/cy-watch/cy_watch.py scan || true
echo
echo "装好了。Aru 里填：https://$DOMAIN/mcp"
echo "token 看这里（别截图、别发给任何人）：sudo cat /etc/cy-watch/env"
