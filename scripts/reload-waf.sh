#!/usr/bin/env bash
# Validate the nginx + ModSecurity configuration (including config/waf/*.conf)
# and reload nginx only if it is valid. On an error nginx keeps serving with
# the previous configuration.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "Checking WAF configuration..."
if ! docker compose exec -T waf nginx -t; then
  echo >&2
  echo "WAF configuration is INVALID. Nothing was reloaded; the WAF keeps running with the previous rules." >&2
  exit 1
fi

docker compose exec -T waf nginx -s reload
echo "WAF reloaded."
