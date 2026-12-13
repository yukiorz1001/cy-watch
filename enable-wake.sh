#!/usr/bin/env bash
# 给 cy-watch 接上叫醒。在 CY. 上：curl -fsSL .../enable-wake.sh | sudo bash
set -euo pipefail
REPO_RAW="https://raw.githubusercontent.com/yukiorz1001/cy-watch/main"
ENV=/etc/cy-watch/env
[ "$(id -u)" = 0 ] || { echo "要用 sudo 跑"; exit 1; }
[ -f "$ENV" ] || { echo "没装 cy-watch，先跑 install.sh"; exit 1; }

curl -fsSL "$REPO_RAW/wake.py" -o /opt/cy-watch/wake.py.new
python3 -m py_compile /opt/cy-watch/wake.py.new
mv /opt/cy-watch/wake.py.new /opt/cy-watch/wake.py
chown root:root /opt/cy-watch/wake.py
chmod 755 /opt/cy-watch/wake.py

read -rp "knock 收事件的地址（沉渊给你的那行）: " URL < /dev/tty
read -rsp "token（输入时不显示）: " TOK < /dev/tty; echo

# 值里不能有空格，install.sh 的自检会按空格拆
sed -i '/^CYW_WAKE_/d' "$ENV"
{
  echo "CYW_WAKE_CMD=/opt/cy-watch/wake.py"
  echo "CYW_WAKE_URL=$URL"
  echo "CYW_WAKE_TOKEN=$TOK"
} >> "$ENV"
chown root:cy-watch "$ENV"
chmod 640 "$ENV"

echo -n "试叫一次（会真的敲沉渊，内容标着测试）："
echo '[{"log_time":"测试","user":"test","ip":"0.0.0.0","method":"test"}]' \
  | sudo -u cy-watch env CYW_WAKE_URL="$URL" CYW_WAKE_TOKEN="$TOK" /opt/cy-watch/wake.py \
  && echo "通了" || echo "没通，截图给沉渊"
