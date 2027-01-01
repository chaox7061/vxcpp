#!/bin/sh
# vxcpp one-click install: sh vxcpp.sh <HOSTNAME> [PORT]
set -eu
HOST=${1:?usage: sh vxcpp.sh <HOSTNAME> [PORT]}
PORT=${2:-18083}
case "$(uname -m)" in
  x86_64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "unsupported arch $(uname -m)"; exit 1 ;;
esac
curl -fsSL "https://raw.githubusercontent.com/chaox7061/vxcpp/v1.14/bin/vxcpp-$ARCH" -o /usr/local/bin/vxcpp.new
chmod +x /usr/local/bin/vxcpp.new
mv /usr/local/bin/vxcpp.new /usr/local/bin/vxcpp
UUID=$(cat /proc/sys/kernel/random/uuid)
WSPATH=/$(head -c8 /dev/urandom | od -An -tx1 | tr -d ' \n')
KEYS=$(/usr/local/bin/vxcpp genkey)
DEC=$(printf '%s\n' "$KEYS" | sed -n 's/.*"decryption": "\([^"]*\)".*/\1/p' | head -1)
ENC=$(printf '%s\n' "$KEYS" | sed -n 's/.*"encryption": "\([^"]*\)".*/\1/p' | head -1)
umask 077
printf 'port=%s\nhost=%s\npath=%s\nuuid=%s\ndecryption=%s\n' "$PORT" "$HOST" "$WSPATH" "$UUID" "$DEC" > /etc/vxcpp.conf
chmod 600 /etc/vxcpp.conf
if command -v systemctl >/dev/null 2>&1; then
  cat > /etc/systemd/system/vxcpp.service <<EOF
[Unit]
Description=vxcpp
After=network.target
[Service]
ExecStart=/usr/local/bin/vxcpp --config /etc/vxcpp.conf
LimitNOFILE=65536
Restart=always
RestartSec=3
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable vxcpp
  systemctl restart vxcpp
elif command -v rc-service >/dev/null 2>&1; then
  cat > /etc/init.d/vxcpp <<EOF
#!/sbin/openrc-run
description="vxcpp"
supervisor=supervise-daemon
command=/usr/local/bin/vxcpp
command_args="--config /etc/vxcpp.conf"
rc_ulimit="-n 65536"
output_log=/var/log/vxcpp.log
error_log=/var/log/vxcpp.log
respawn_delay=10
respawn_max=0
respawn_period=1800
depend() { need net; }
EOF
  chmod +x /etc/init.d/vxcpp
  rc-update add vxcpp default
  rc-service vxcpp restart
fi
ENCPATH=$(printf '%s' "$WSPATH" | sed 's|/|%2F|g')
echo "stream-up: vless://$UUID@$HOST:443?encryption=$ENC&security=tls&sni=$HOST&alpn=h2&type=xhttp&host=$HOST&path=$ENCPATH&mode=stream-up#CF-XHTTP-vxcpp-v1.14"
echo "packet-up: vless://$UUID@$HOST:443?encryption=$ENC&security=tls&sni=$HOST&alpn=h3&type=xhttp&host=$HOST&path=$ENCPATH&mode=packet-up#CF-XHTTP-vxcpp-v1.14"
