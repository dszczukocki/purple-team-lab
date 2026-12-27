#!/bin/sh
# Entry point of the lab's Suricata container. It runs inside the waf
# container's network namespace (network_mode: service:waf), so it can see
# both of nginx's interfaces. It captures on the one that carries the frontend
# subnet, found through the routing table, so the result does not depend on
# the order Docker attaches networks in (eth0/eth1).
set -eu

: "${FRONTEND_SUBNET:?FRONTEND_SUBNET must be set, e.g. 172.30.1.0/24}"
: "${FRONTEND_GATEWAY:?FRONTEND_GATEWAY must be set, e.g. 172.30.1.1}"

# Requests from the Mac arrive with the frontend gateway as source address, so
# the gateway must be outside HOME_NET for the Mac to count as external.
HOME_NET="[$FRONTEND_SUBNET,!$FRONTEND_GATEWAY]"

# The lab's main config: the image's suricata.yaml with only HOME_NET changed.
# (Not --set: a live rule reload re-reads the config files but not --set
# options. Not an include: an include replaces the whole "vars" section.)
# test-rules.sh uses the same file.
LAB_CONF=/tmp/suricata-lab.yaml
sed -E "s|^([[:space:]]*)HOME_NET:.*|\1HOME_NET: \"$HOME_NET\"|" /etc/suricata/suricata.yaml > "$LAB_CONF"
if [ "$(grep -cF "HOME_NET: \"$HOME_NET\"" "$LAB_CONF")" -ne 1 ]; then
  echo "lab: ERROR could not set HOME_NET in $LAB_CONF (expected exactly one HOME_NET line)" >&2
  exit 1
fi
echo "lab: HOME_NET=$HOME_NET"

# /proc/net/route stores destinations as little-endian hex (172.30.1.0 -> 00011EAC).
net_addr=${FRONTEND_SUBNET%/*}
IFS=. read -r o1 o2 o3 o4 <<EOF
$net_addr
EOF
dest_hex=$(printf '%02X%02X%02X%02X' "$o4" "$o3" "$o2" "$o1")
iface=$(awk -v dest="$dest_hex" 'NR > 1 && $2 == dest { print $1; exit }' /proc/net/route)

if [ -z "$iface" ]; then
  echo "lab: ERROR no interface has a route to $FRONTEND_SUBNET. Routing table:" >&2
  cat /proc/net/route >&2
  exit 1
fi
echo "lab: capturing on interface $iface (route to $FRONTEND_SUBNET)"

# ET Open rules are cached in /var/lib/suricata (bind-mounted from data/suricata-rules).
if [ -s /var/lib/suricata/rules/suricata.rules ]; then
  echo "lab: using cached ET Open rules from /var/lib/suricata/rules (no download)"
else
  echo "lab: no cached rules, downloading ET Open with suricata-update (needs internet)"
  suricata-update --no-test
fi

rm -f /var/run/suricata/suricata-command.socket

# -k none: Docker's veth interfaces often carry packets with offloaded
# (unset) checksums; validating them would make Suricata drop the streams.
# The rule files are set in lab.yaml (see there for why).
exec suricata -c "$LAB_CONF" -i "$iface" -k none \
  --include /etc/suricata-lab/lab.yaml \
  -l /var/log/suricata
