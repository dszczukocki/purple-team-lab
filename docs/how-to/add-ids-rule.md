# Add an IDS rule

The network IDS is Suricata with the Emerging Threats Open (ET Open) rules.
Suricata runs in the network namespace of the `waf` container. It monitors the interface that receives the requests from your Mac. A perimeter IDS in a company network monitors incoming traffic in the same way.

Terms such as "IDS rule" and "IDS alert" have one meaning in these documents. See the [glossary](../glossary.md).

| Item | Location |
|---|---|
| Your IDS rules | `config/suricata/local.rules` (in the container: `/etc/suricata-lab/local.rules`) |
| Reload command | `scripts/reload-ids.sh` |
| ET Open rules (cache) | `data/suricata-rules/rules/suricata.rules`. Suricata downloads them at the first start only. |
| IDS alerts and other events | Eve log: `data/logs/suricata/eve.json`. Loki: `{layer="ids"}`. IDS alerts only: `{layer="ids", event_type="alert"}` |
| Suricata engine log | `data/logs/suricata/suricata.log` |

## How HOME_NET works in this lab

Most ET Open rules have the direction `$EXTERNAL_NET any -> $HOME_NET any`. This means: traffic from outside into your network.

- Docker Desktop changes the source address of requests from your Mac to the gateway of the frontend network, `172.30.1.1`.
- For this reason, `HOME_NET` is the frontend network **without that gateway**: `[172.30.1.0/24,!172.30.1.1]`.
- `config/suricata/start.sh` makes this value from the subnet and the gateway at the top of `compose.yaml` (`x-frontend-subnet`, `x-frontend-gateway`). At start, the script writes the value to the container log. To see it, run `docker compose logs ids | grep HOME_NET`.
- `EXTERNAL_NET` is all addresses that are not in `HOME_NET`. It contains `172.30.1.1`, so Suricata sees your Mac as an external client.

> [!WARNING]
> Do not put the gateway into `HOME_NET`. Suricata's default `HOME_NET` (all private ranges: `10/8`, `172.16/12`, `192.168/16`) contains it, and the full frontend subnet contains it too. With such a value, Suricata sees your Mac as internal, and most ET Open rules never match. Suricata shows no error.

- If you change the subnet or the gateway, run `docker compose down && docker compose up -d`. This deletes the networks and makes them again with the new values.

Write your IDS rules in the same direction: `$EXTERNAL_NET any -> $HOME_NET any`.

## 1. Write the IDS rule

Obey these conditions for each IDS rule that you write:

- Use a SID from 1000000 to 1999999. This range is for local rules.
- When you change an IDS rule, increase its `rev` value by 1.

Procedure:

1. Open `config/suricata/local.rules`.
2. Find this example IDS rule. The file already contains it, so do not add it again. A second IDS rule with the same SID stops the reload.

   ```
   alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"LAB test marker in URI"; flow:established,to_server; http.uri; content:"lab-ids-test"; classtype:misc-activity; sid:1000001; rev:1;)
   ```

3. Add your own IDS rules after the example. Give each IDS rule a new SID.

## 2. Reload

1. Run the reload script:

   ```bash
   scripts/reload-ids.sh
   ```

The script does these steps:

1. It tests `local.rules` in a separate Suricata process.
2. If an IDS rule does not load, the script shows the error (lines that start with `E:`) and stops. The running Suricata continues to use the previous IDS rules.
3. If the test is successful, the script tells the running Suricata to reload its IDS rules (`suricatasc -c reload-rules`). No container restarts.

## 3. Verify

1. Send a request with the test marker:

   ```bash
   curl -s -o /dev/null 'http://127.0.0.1:8080/rest/products/search?q=lab-ids-test'
   ```

2. Show the last IDS alert:

   ```bash
   jq -c 'select(.event_type=="alert") | {sid: .alert.signature_id, sig: .alert.signature, src: .src_ip}' data/logs/suricata/eve.json | tail -n 1
   ```

   The output shows `"sid":1000001`.
3. In Grafana **Explore**, run this query:

   ```logql
   {layer="ids", event_type="alert"} | json | alert_signature_id = 1000001
   ```

## 4. Recognize a syntax error

> [!CAUTION]
> Suricata accepts a number of errors without a message. For example, it accepts an IDS rule that has no closing `)` at its end. An IDS rule that loads is not always correct. Always do the verification in step 3.

1. In your IDS rule, add `nosuchkeyword;` before `classtype:`. This keyword does not exist.
2. Run `scripts/reload-ids.sh`.

   The script shows `E: detect-parse: unknown rule keyword 'nosuchkeyword'.`, the full IDS rule with its file and line, and a message that it did not reload.
   `docker compose ps` shows that `ids` continues to run. Suricata continues to use the previous version of your IDS rules.
3. Remove `nosuchkeyword;`.
4. Run `scripts/reload-ids.sh` again.

## Start time

At start, Suricata loads the full ET Open rule set. In the lab on an Apple Silicon Mac, this took approximately 20 seconds. Suricata keeps its compiled pattern databases in `data/suricata-rules/cache`, so the subsequent starts are faster. Suricata is ready when its engine log (`data/logs/suricata/suricata.log`) shows `Engine started`.

## References

- IDS rule format and HTTP keywords (`http.uri`, `http.method`, `http.user_agent`, `http.request_body`, ...): the Suricata user guide, chapter "Rules".
- To download new ET Open rules:
  1. Delete `data/suricata-rules/rules/suricata.rules`.
  2. Run `docker compose restart ids`. Suricata downloads a new copy. This needs internet access.
