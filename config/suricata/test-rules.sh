#!/bin/sh
# Test config/suricata/local.rules in a separate Suricata process (-T), without
# touching the running IDS. Uses the running IDS's config (with the lab's
# HOME_NET, written by start.sh) but loads only local.rules (-S). Exits
# non-zero if any rule fails to load.
set -eu
mkdir -p /tmp/suricata-test
exec suricata -T -k none \
  -c /tmp/suricata-lab.yaml \
  -S /etc/suricata-lab/local.rules \
  -l /tmp/suricata-test
