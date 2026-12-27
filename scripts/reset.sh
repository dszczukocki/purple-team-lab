#!/usr/bin/env bash
# Clear the collected evidence and start the lab again with a clean log store.
# Keeps every detection you built. See docs/persistence-and-reset.md.
#
# Usage: scripts/reset.sh [-y|--yes]
#   -y, --yes   do not ask for confirmation (for scripts and automation)
set -euo pipefail

usage() {
  sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'
}

assume_yes=false
for arg in "$@"; do
  case "$arg" in
    -y | --yes) assume_yes=true ;;
    -h | --help) usage; exit 0 ;;
    *) echo "Unknown option: $arg" >&2; usage >&2; exit 2 ;;
  esac
done

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo_root"
if [[ ! -f compose.yaml ]]; then
  echo "compose.yaml not found in $repo_root; refusing to continue." >&2
  exit 1
fi

echo "This reset will REMOVE the collected evidence:"
echo "  data/loki    log store (everything searchable in Grafana)"
echo "  data/logs    raw WAF, access and IDS log files"
echo "  data/alloy   log shipper positions (must match the log files)"
echo
echo "It will KEEP:"
echo "  data/grafana          alert rules, dashboards and settings you made in the Grafana UI"
echo "  data/suricata-rules   cached ET Open rules (avoids a re-download)"
echo "  config/               all rule files and configuration (WAF, IDS, Alloy, provisioning)"
echo
echo "Juice Shop challenge progress is also lost. Save your continue code first (see docs/persistence-and-reset.md)."
echo "The lab is stopped first and started again afterwards."
echo

if [[ "$assume_yes" != true ]]; then
  # No input (for example no terminal) counts as "no".
  read -r -p "Type 'yes' to reset: " answer || answer=""
  if [[ "$answer" != "yes" ]]; then
    echo "Reset cancelled. Nothing was changed."
    exit 0
  fi
fi

echo "Stopping the lab..."
docker compose down

# The current directory is the repository root (checked above).
echo "Removing evidence..."
rm -rf ./data/loki
echo "  removed data/loki"
rm -rf ./data/logs
echo "  removed data/logs"
rm -rf ./data/alloy
echo "  removed data/alloy"

echo "Starting the lab..."
docker compose up -d

echo
echo "Reset complete. Kept: data/grafana data/suricata-rules config/"
