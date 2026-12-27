# Glossary

The lab documentation uses each term below with **one meaning only**. The documentation follows the principles of ASD-STE100 (Simplified Technical English): one word for one meaning, short sentences, active voice, and one instruction for each step.

## The lab

| Term | Meaning |
|---|---|
| **lab** | All the containers that `compose.yaml` starts. |
| **target** | Juice Shop, the vulnerable web shop that you attack. |
| **proxy** | The `waf` container: nginx with ModSecurity. It is the only entry point to the target (`http://127.0.0.1:8080`). |
| **layer** | One source of security data. The lab has four layers: `waf`, `ids`, `access` and `app`. Each layer is a Loki label value (`{layer="..."}`). |
| **telemetry** | All the log data that the lab collects from the four layers. |
| **evidence** | Data in a log that shows an attack. |
| **normal browsing** | The procedure in the [gap catalogue](gap-catalogue.md#normal-browsing) that uses the shop as a typical customer. You use it to find false positives. |

## Logs

| Term | Meaning |
|---|---|
| **access log** | The nginx log, one JSON line for each request. File: `data/logs/nginx/access.log`. Loki: `{layer="access"}`. |
| **error log** | The nginx error log. ModSecurity writes one line for each WAF match to it. File: `data/logs/waf/error.log`. Loki: `{layer="waf", log="error"}`. |
| **audit log** | The ModSecurity audit log, one JSON entry for each audited transaction. File: `data/logs/waf/audit.log`. Loki: `{layer="waf", log="audit"}`. |
| **eve log** | The Suricata output, one JSON line for each event. File: `data/logs/suricata/eve.json`. Loki: `{layer="ids"}`. |
| **app log** | The console output of Juice Shop. Loki: `{layer="app"}`. |

## Rules and results

Do not use "rule" alone. Always say which type of rule.

| Term | Meaning | Result when it matches |
|---|---|---|
| **WAF rule** | A ModSecurity `SecRule`: a CRS rule, or your rule in `config/waf/custom-rules.conf`. "WAF custom rule" means your WAF rule. | **WAF match**: one line in the error log. |
| **IDS rule** | A Suricata rule (signature): an ET Open rule, or your rule in `config/suricata/local.rules`. | **IDS alert**: one `event_type="alert"` line in the eve log. |
| **alert rule** | A Grafana alert rule: an alert query, a condition and an evaluation interval. | **alert**: the alert rule is in the **Firing** state. |
| **Sigma rule** | A vendor-neutral rule format. You convert a Sigma rule to LogQL. | None. A Sigma rule does not run in the lab. |

**alert** means only a Grafana alert. A Suricata result is always an **IDS alert**.

| Term | Meaning |
|---|---|
| **detection** | A WAF rule, IDS rule or alert rule that finds an attack. |
| **log query** | A LogQL query that shows log lines, for example `{layer="access"} \| json`. |
| **metric query** | A LogQL query that gives numbers, for example `sum(count_over_time(...))`. An alert rule needs a metric query. |
| **alert query** | The metric query of an alert rule. |
| **Firing** | The state of an alert rule when its condition is true. |
| **Normal** | The state of an alert rule when its condition is false. |
| **No Data** | The state of an alert rule when its query gives no result. See [Add an alert rule](how-to/add-alert.md#a-make-an-alert-rule-in-the-ui), step 10. |

## Coverage

| Term | Meaning |
|---|---|
| **detected** | A layer records evidence specific to the attack, and an alert rule fires on it. The coverage matrix shows the result with the baseline alert rules only. |
| **partial** | A layer records evidence specific to the attack, but no alert rule uses it. |
| **not detected** | No data in the layer makes the attack request different from normal use. |
| **gap** | An attack (one row of the coverage matrix) that no layer detects. The [coverage guide](coverage-guide.md#gap-types) gives the four gap types. |
| **false positive** | A WAF match, IDS alert or alert that occurs during normal browsing. |
| **tune** | Change a WAF rule, IDS rule or alert rule so that it causes fewer false positives. |
| **baseline** | The alert rules, dashboard and WAF/IDS settings that the lab has before you change them. |

## Actions

| Term | Meaning |
|---|---|
| **reload** | Load changed WAF rules or IDS rules into the running container, with `scripts/reload-waf.sh` or `scripts/reload-ids.sh`. The container does not stop. |
| **restart** | Stop and start a container with `docker compose restart <service>`. The container keeps its settings from `compose.yaml`. |
| **recreate** | Delete a container and make a new one from `compose.yaml`. `docker compose up -d` recreates each container whose settings changed. `docker compose down && docker compose up -d` recreates all containers and networks. Necessary after a change to `compose.yaml`. The data in `data/` stays. |
| **reset** | Delete all collected log data with `scripts/reset.sh`. See [Persistence and reset](persistence-and-reset.md). |
| **verify** | Do the attack again. Make sure that the expected WAF match, IDS alert or alert occurs. |
