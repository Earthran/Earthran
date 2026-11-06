#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
[ "$(id -u)" = 0 ] || { echo 'Run as root'; exit 1; }
command -v nginx >/dev/null
[ -x /root/.acme.sh/acme.sh ]
nginx -t
docker compose -p earthran -f compose.nginx.yaml config -q
# Never overwrite an existing site. An interrupted setup must be inspected first.
[ ! -e /etc/nginx/sites-available/earthran ] && [ ! -L /etc/nginx/sites-enabled/earthran ] || { echo 'Earthran nginx site already exists; inspect it before retrying.'; exit 1; }
if nginx -T 2>/dev/null | grep -Eq 'server_name[[:space:]]+install\.earthran\.com([;[:space:]])'; then
  echo 'This hostname is already configured in nginx. Stop to avoid a conflict.'; exit 1
fi
if ss -lntH 'sport = :3930' | grep -q .; then echo 'Port 3930 is occupied'; exit 1; fi
# Build before touching nginx. Existing Docker services are not stopped.
docker compose -p earthran -f compose.nginx.yaml up -d --build
ready=0
for i in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:3930/api/health >/dev/null; then ready=1; break; fi
  sleep 2
done
[ "$ready" = 1 ] || { echo 'Application not ready. Check compose logs.'; exit 1; }
mkdir -p /var/www/earthran-acme/.well-known/acme-challenge /etc/nginx/ssl/earthran
chmod 700 /etc/nginx/ssl/earthran
cat > /etc/nginx/sites-available/earthran <<'NGINX'
server {
    listen 80;
    listen [::]:80;
    server_name install.earthran.com;
    location ^~ /.well-known/acme-challenge/ {
        root /var/www/earthran-acme;
        default_type text/plain;
    }
    location / { return 503; }
}
NGINX
ln -s /etc/nginx/sites-available/earthran /etc/nginx/sites-enabled/earthran
if ! nginx -t; then
  unlink /etc/nginx/sites-enabled/earthran
  echo 'Nginx validation failed; new site disabled, no reload performed.'; exit 1
fi
systemctl reload nginx
/root/.acme.sh/acme.sh --issue --server letsencrypt -d install.earthran.com --keylength ec-256 -w /var/www/earthran-acme
/root/.acme.sh/acme.sh --install-cert -d install.earthran.com --ecc \
  --key-file /etc/nginx/ssl/earthran/key.pem \
  --fullchain-file /etc/nginx/ssl/earthran/fullchain.pem \
  --reloadcmd 'nginx -t && systemctl reload nginx'
cp /etc/nginx/sites-available/earthran /etc/nginx/sites-available/earthran.http-backup
cp deploy/earthran.nginx.conf /etc/nginx/sites-available/earthran
if ! nginx -t; then
  cp /etc/nginx/sites-available/earthran.http-backup /etc/nginx/sites-available/earthran
  echo 'TLS site validation failed; HTTP configuration restored.'; exit 1
fi
systemctl reload nginx
curl -fsS https://install.earthran.com/api/health
printf '\nEarthran ready. Create an account next.\n'
