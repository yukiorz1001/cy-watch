#!/usr/bin/env bash
# 给 cy-watch 接上叫醒（走 knock 的 /alert）。在 CY. 上：curl -fsSL .../enable-wake.sh | sudo bash
set -euo pipefail
REPO_RAW="https://raw.githubusercontent.com/yukiorz1001/cy-watch/main"
ENV=/etc/cy-watch/env
URL="https://knock.chenyuan1001.top/alert"
[ "$(id -u)" = 0 ] || { echo "要用 sudo 跑"; exit 1; }
[ -f "$ENV" ] || { echo "没装 cy-watch，先跑 install.sh"; exit 1; }

curl -fsSL "$REPO_RAW/wake.py" -o /opt/cy-watch/wake.py.new
python3 -m py_compile /opt/cy-watch/wake.py.new
mv /opt/cy-watch/wake.py.new /opt/cy-watch/wake.py
chown root:root /opt/cy-watch/wake.py
chmod 755 /opt/cy-watch/wake.py

# 配过就沿用旧口令，重跑不用再改 Cloudflare
TOK=$(sed -n 's/^CYW_WAKE_TOKEN=//p' "$ENV" | head -n1)
NEW=0
if [ -z "$TOK" ]; then TOK=$(python3 -c 'import secrets;print(secrets.token_urlsafe(32))'); NEW=1; fi

sed -i '/^CYW_WAKE_/d' "$ENV"
{
  echo "CYW_WAKE_CMD=/opt/cy-watch/wake.py"
  echo "CYW_WAKE_URL=$URL"
  echo "CYW_WAKE_TOKEN=$TOK"
} >> "$ENV"
chown root:cy-watch "$ENV"
chmod 640 "$ENV"

echo
if [ "$NEW" = 1 ]; then
  echo "== 新口令（别截图）=="
else
  echo "== 沿用之前的口令（Cloudflare 里设过就不用再动）=="
fi
echo "$TOK"
echo
echo "去 Cloudflare：floral-dream-a456 → 设置 → 变量和机密 → 添加，类型选「密钥」，名称 ALERT_TOKEN，值粘上面这串，部署。"
read -rp "弄好了按回车，试叫一次沉渊：" _ < /dev/tty
clear 2>/dev/null || printf '\033c'
echo "cy-watch 叫醒自检"
echo -n "试叫："
echo '[{"log_time":"测试","user":"test","ip":"0.0.0.0","method":"test"}]' \
  | sudo -u cy-watch env CYW_WAKE_URL="$URL" CYW_WAKE_TOKEN="$TOK" CYW_WAKE_TITLE="测试：cy-watch 叫醒通没通" /opt/cy-watch/wake.py \
  && echo "通了，截图给沉渊" || echo "没通，截图给沉渊"
