# Persistence and reset

The principle of this lab: **a reset deletes the evidence and keeps your detections.**

Terms such as "reset", "restart" and "reload" have one meaning in these documents. See the [glossary](glossary.md).

## Locations of the lab data

The lab keeps all its data in visible folders in the repository. It does not use Docker volumes.

| Data | Location | Stays after `down` / `up` | Stays after `down -v` | Deleted by `scripts/reset.sh` |
|---|---|---|---|---|
| Log store (all data that you can search in Grafana) | `data/loki` | yes | yes | **yes** |
| Raw log files (WAF, access, IDS) | `data/logs` | yes | yes | **yes** |
| Alloy read positions | `data/alloy` | yes | yes | **yes** |
| Alert rules, dashboards and settings that you made in the Grafana UI | `data/grafana` | yes | yes | no |
| ET Open rules (cache) | `data/suricata-rules` | yes | yes | no |
| Your WAF rules, IDS rules and configuration | `config/` (tracked by git) | yes | yes | **never** |
| Juice Shop challenge progress | in the Juice Shop container | no | no | **yes** (see below) |

`docker compose down -v` deletes *named volumes*. The lab has no named volumes: each folder above is a bind mount. For this reason, `down -v` has the same effect as `down`.

Git ignores `data/`. Git tracks `config/`.

## Reset

1. Run the reset script:

   ```bash
   scripts/reset.sh
   ```

2. Read the list of data that the script deletes and keeps.
3. Type `yes` to continue. All other input stops the script, and the script changes nothing.

The script then does these steps:

1. It stops the lab (`docker compose down`).
2. It deletes `data/loki`, `data/logs` and `data/alloy`.
3. It starts the lab again (`docker compose up -d`).

After the reset, Grafana shows no log entries from before the reset. Your alert rules, dashboards, WAF rules and IDS rules continue to work.

To use the script without the question (for example in automation):

```bash
scripts/reset.sh --yes
```

Do a reset in these conditions:

- The log store is slow or full after a large scan. A ZAP active scan makes many log entries.
- You want to do an exercise again with an empty dashboard.

## Juice Shop challenge progress

At each start, Juice Shop deletes its database and makes a new one. For this reason, **each restart and each reset of the lab deletes your challenge progress**. In this lab, `docker compose restart juice-shop` changed the score board from 6 solved challenges to 0.

A *continue code* can restore your progress. A continue code is a short text that identifies your solved challenges. You can use it in three ways:

1. **Automatically, from the browser.**
   - Each time you solve a challenge, the shop keeps the current continue code in a cookie (`continueCode`).
   - If a shop tab is **open during the restart**, the tab connects to the new server and uses the cookie to restore your progress. It shows "Your previous hacking progress has been restored automatically."
   - If no shop tab is open, the shop does not restore your progress automatically.
   - _We did not test this method in the lab. The description comes from the front-end code of the shop._
2. **With a backup file.**
   1. Before the restart, open the additional settings on the score board. Select **File Based Backups > Save Backup**.
   2. After the restart, select **Restore Backup**.

   _We did not test this method in the lab._
3. **With curl** (tested).
   1. Before the restart or reset, save the code:

      ```bash
      mkdir -p scratch     # ignored by git
      curl -s http://127.0.0.1:8080/rest/continue-code | jq -r .continueCode > scratch/continue-code.txt
      ```

   2. After the restart or reset, apply the code:

      ```bash
      curl -s -X PUT "http://127.0.0.1:8080/rest/continue-code/apply/$(cat scratch/continue-code.txt)"
      ```

      The response is similar to `{"data":"16 solved challenges have been restored."}`.

The continue code only marks challenges as solved on the score board. It does not restore the logs and alerts of the original attacks. A reset deletes these logs on purpose.

## Review your rule changes with git

All WAF rules, IDS rules and configuration files are in `config/`, and git tracks them. Real teams call this practice "detection as code".

```bash
git status config/                                  # which rule files you changed
git diff config/                                    # what you changed
git add config/ && git commit -m "Detect basket IDOR"   # keep a change
git checkout -- config/suricata/local.rules         # remove uncommitted changes to one file
```

After you remove a change, reload or restart the container that uses the file:

| Changed file | Command |
|---|---|
| `config/waf/*` | `scripts/reload-waf.sh` |
| `config/nginx/*` | `docker compose restart waf` (this restarts `ids` too) |
| `config/suricata/local.rules` | `scripts/reload-ids.sh` |
| `config/suricata/lab.yaml`, `config/suricata/start.sh` | `docker compose restart ids` |
| `config/alloy/*` | `docker compose restart alloy` |
| `config/loki/*` | `docker compose restart loki` |
| `config/grafana/*` | `docker compose restart grafana` |

Git does **not** contain the alert rules and dashboards that you made in the Grafana UI. To keep them in git, export them to files. See [Add an alert rule](how-to/add-alert.md#b-turn-a-ui-alert-rule-into-a-file).

## Start again with a new lab

This procedure also deletes your Grafana UI work and the ET Open cache. Use it, for example, before you give the laptop to the next trainee.

> [!WARNING]
> `git checkout -- config/` deletes all rule changes that you did not commit. You cannot restore them.

```bash
docker compose down
rm -rf data/loki data/logs data/alloy data/grafana data/suricata-rules
git checkout -- config/      # deletes rule changes that you did not commit
docker compose up -d
```

The rule changes that you **committed** stay. To go back to the original WAF rules, IDS rules and configuration of the lab:

1. Find the commit that you started from with `git log config/`.
2. Run `git checkout <commit> -- config/`. This changes only the files in `config/`. Your branch does not change.
