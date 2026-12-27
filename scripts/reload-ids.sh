#!/usr/bin/env bash
# Test config/suricata/local.rules and, only if every rule loads, tell the
# running Suricata to reload its rules. No other lab service is restarted.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "Testing local IDS rules..."
if ! docker compose exec -T ids sh /etc/suricata-lab/test-rules.sh; then
  echo >&2
  echo "local.rules has an ERROR (see the lines starting with E: above)." >&2
  echo "Nothing was reloaded; Suricata keeps running with the previous rules." >&2
  exit 1
fi

response=$(docker compose exec -T ids suricatasc -c reload-rules)
echo "$response"
if ! grep -q '"return": *"OK"' <<<"$response"; then
  echo >&2
  echo "Suricata did NOT reload its rules (see the message above)." >&2
  exit 1
fi
echo "IDS rules reloaded."
