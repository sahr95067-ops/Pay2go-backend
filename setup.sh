#!/bin/bash
# Pay2Go backend: Hostinger VPS (Ubuntu 22.04/24.04) setup. Root se chalayein.
set -e
[ "$EUID" -eq 0 ] || { echo "Root user se chalayein"; exit 1; }

read -p "Domain ya subdomain (jaise api.example.com): " DOMAIN
read -p "Admin mobile number(s), comma se: " ADMINS
read -p "Email (SSL certificate ke liye): " EMAIL
read -p "Business ka naam (policy pages mein dikhega): " BIZ
read -p "Support email (users ko dikhega): " SUPMAIL
read -p "Support phone (optional): " SUPPHONE
read -p "Play review test number (optional, khaali chhod sakte hain): " TPHONE
TOTP=""; [ -n "$TPHONE" ] && TOTP=$(shuf -i 100000-999999 -n 1)
REPO="${REPO:-https://github.com/sahr95067-ops/Pay2Go-backend.git}"

[ -f /root/serviceAccount.json ] || { echo "Pehle /root/serviceAccount.json banayein (guide dekhein)"; exit 1; }
MYIP=$(curl -4 -s https://ifconfig.me || true)
DIP=$(getent ahostsv4 "$DOMAIN" | awk '{print $1; exit}' || true)
if [ -n "$MYIP" ] && [ "$MYIP" != "$DIP" ]; then
  echo "Domain ($DOMAIN) ka A record is server ke IP ($MYIP) par nahi hai (abhi: ${DIP:-koi nahi}). Pehle DNS theek karein, 5-30 minute lag sakte hain."; exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update -y && apt-get upgrade -y
apt-get install -y curl git nginx ufw certbot python3-certbot-nginx openssl
curl -fsSL https://deb.nodesource.com/setup_22.x | bash - || true
apt-get install -y nodejs || true
NODEMAJOR=$(node -v 2>/dev/null | sed -E 's/v([0-9]+).*/\1/')
if [ -z "$NODEMAJOR" ] || [ "$NODEMAJOR" -lt 20 ]; then apt-get install -y nodejs npm; fi
echo "Node version: $(node -v)"
npm install -g pm2

id pay2go >/dev/null 2>&1 || adduser --disabled-password --gecos "" pay2go
mv /root/serviceAccount.json /home/pay2go/serviceAccount.json
chown pay2go:pay2go /home/pay2go/serviceAccount.json && chmod 600 /home/pay2go/serviceAccount.json

if [ ! -d /home/pay2go/app ]; then sudo -u pay2go git clone "$REPO" /home/pay2go/app; else sudo -u pay2go git -C /home/pay2go/app pull; fi
sudo -u pay2go bash -c "cd /home/pay2go/app && npm install --omit=dev"

if [ ! -f /home/pay2go/app/.env ]; then   # JWT_SECRET dobara na badle, warna sab users logout ho jayenge
  cat > /home/pay2go/app/.env <<ENV
PORT=3000
JWT_SECRET=$(openssl rand -hex 32)
ADMIN_PHONES=$ADMINS
GOOGLE_APPLICATION_CREDENTIALS=/home/pay2go/serviceAccount.json
BIZ_NAME=$BIZ
SUPPORT_EMAIL=$SUPMAIL
SUPPORT_PHONE=$SUPPHONE
TEST_PHONE=$TPHONE
TEST_OTP=$TOTP
ENV
  chown pay2go:pay2go /home/pay2go/app/.env && chmod 600 /home/pay2go/app/.env
fi

sudo -u pay2go bash -c "cd /home/pay2go/app && pm2 delete pay2go >/dev/null 2>&1 || true; pm2 start server.js --name pay2go && pm2 save"
env PATH=$PATH:/usr/bin pm2 startup systemd -u pay2go --hp /home/pay2go

cat > /etc/nginx/sites-available/pay2go <<'NGX'
server {
  listen 80;
  server_name __DOMAIN__;
  client_max_body_size 2m;
  location /stream {
    proxy_pass http://127.0.0.1:3000;
    proxy_http_version 1.1;
    proxy_set_header Connection '';
    proxy_buffering off;
    proxy_cache off;
    proxy_read_timeout 3600s;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
  }
  location / {
    proxy_pass http://127.0.0.1:3000;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
  }
}
NGX
sed -i "s/__DOMAIN__/$DOMAIN/" /etc/nginx/sites-available/pay2go
ln -sf /etc/nginx/sites-available/pay2go /etc/nginx/sites-enabled/pay2go
rm -f /etc/nginx/sites-enabled/default
nginx -t && systemctl reload nginx

ufw allow OpenSSH && ufw allow 'Nginx Full' && ufw --force enable
certbot --nginx -d "$DOMAIN" -m "$EMAIL" --agree-tos --non-interactive --redirect

echo; echo "Ho gaya. Test: https://$DOMAIN/margins  (Login required dikhna chahiye)"
echo "App mein API ka URL: https://$DOMAIN"
echo "Privacy policy URL (Play Console): https://$DOMAIN/privacy"
echo "Delete account URL (Play Console): https://$DOMAIN/delete-account"
[ -n "$TPHONE" ] && echo "Play reviewer login: number $TPHONE, OTP $TOTP"
