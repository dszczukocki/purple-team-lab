# Add an alert rule

An alert rule is a Grafana rule that runs a LogQL query on Loki one time each minute. When its condition is true, the alert rule goes to the **Firing** state. That is an alert.
Terms such as "alert rule" and "alert" have one meaning in these documents. See the [glossary](../glossary.md).

You can make an alert rule in two ways. Make it in the Grafana UI first. Then save the alert rules that you want to keep as files.

| | Grafana UI | File (provisioning) |
|---|---|---|
| Location | Grafana database, `data/grafana` | `config/grafana/provisioning/alerting/*.yaml`, tracked by git |
| You can change it in the UI | Yes | No. The UI shows it as "Provisioned". |
| Stays after `scripts/reset.sh` | Yes | Yes |
| You can review it with git | No | Yes |

The baseline alert rules are in `config/grafana/provisioning/alerting/baseline-alerts.yaml`. Do not change that file. Put your files in the same folder.

## A. Make an alert rule in the UI

> [!NOTE]
> Grafana opens a new alert rule in a simple editor. In the simple editor, the condition is one row below the query. If you set **Advanced options** to on, the editor shows the same condition as two expressions: **Reduce** (Last) and **Threshold** (Is above 0). You need **Advanced options** only for an alert rule with more than one query, for example G14 in the gap catalogue. _We did not check the exact names in this editor in the Grafana version of the lab._

1. Open Grafana at <http://127.0.0.1:3000>.
2. Go to **Alerting > Alert rules > New alert rule**.
3. In the query section, select the data source **Loki**.
4. Set the editor to **Code**.
5. Type a metric query. For example:

   ```logql
   sum(count_over_time({layer="access"} | json | uri =~ ".*lab-alert-test.*" [5m]))
   ```

6. Set the condition to **Last** value **Is above 0**.
7. In **Folder**, select or make your own folder, for example `Trainee`.
8. In **Evaluation group**, make a new group with an interval of 1m.
9. Set **Pending period** to `0s`.
10. In the no-data and error settings, set **Alert state if no data** to **Normal**.

    When no log line matches, the query gives no result. With the default setting, the alert rule then goes to **No Data** in place of **Normal**. The baseline alert rules use the same setting (`noDataState: OK` in `baseline-alerts.yaml`). _We did not check the exact names of this setting in the Grafana version of the lab._

11. Save the alert rule.
12. Send a request that makes the condition true:

    ```bash
    curl -s -o /dev/null 'http://127.0.0.1:8080/?x=lab-alert-test'
    ```

13. Go to **Alerting > Alert rules**. In 1 to 2 minutes, the alert rule goes to **Firing**.

### Make a copy of a baseline alert rule

You cannot change a baseline alert rule. To make a version that you can change:

1. Go to **Alerting > Alert rules**.
2. Open the baseline alert rule.
3. Select **More > Duplicate**.
4. Save the copy in your own folder.

You can change the copy. The original does not change.

## B. Turn a UI alert rule into a file

> [!IMPORTANT]
> A provisioned alert rule and a UI alert rule cannot have the same `uid`. Step 3 prevents this conflict. If you keep the UI alert rule, the note in step 2 prevents it.

1. Export the alert rule. Use one of these two methods:
   - In the UI:
     1. Go to **Alerting > Alert rules**.
     2. Open your alert rule.
     3. Select **More > Export**. (You can also select **Export** on its folder or group.)
     4. Select **YAML**.
     5. Download the file.
   - On the command line, with the Grafana provisioning API:

     > [!NOTE]
     > The UID of the alert rule is the part of its URL between `/alerting/grafana/` and `/view`. curl asks for your Grafana password, so the password does not go into your shell history. With `-f`, curl writes no file when Grafana sends an error (for example after an incorrect password).

     ```bash
     curl -fsS -u admin 'http://127.0.0.1:3000/api/v1/provisioning/alert-rules/<uid>/export?format=yaml' \
       -o config/grafana/provisioning/alerting/<your-name>.yaml
     ```

2. If you used the UI, save the file as `config/grafana/provisioning/alerting/<your-name>.yaml`. The file gives the folder by its title (for example `folder: Trainee`). If the folder does not exist, Grafana makes it.

   > [!NOTE]
   > To keep the UI alert rule, change the `uid:` and the `title:` in the file, and do not do step 3. Without a new title, two alert rules with the same title fire.

3. Delete the UI alert rule in Grafana.
4. Restart Grafana, so that Grafana reads the new file:

   ```bash
   docker compose restart grafana
   ```

5. Go to **Alerting > Alert rules**. Make sure that the alert rule shows again, with the mark **Provisioned**.
6. Add the file to git: `git add config/grafana/provisioning/alerting/<your-name>.yaml`.

In each new lab, for example after you delete `data/grafana`, Grafana uses the file to make the alert rule.

_Verification status:_ on 2026-11-22, a Grafana with no database and the provisioning folder of this lab loaded an exported alert rule as **Provisioned**. It made the folder, and the alert rule fired at the first evaluation after the test request. That export used the endpoint of the Grafana UI, `/api/ruler/grafana/api/v1/export/rules`. We did not test the provisioning endpoint above or the menu item **More > Export** in this lab.

## C. Write the file manually

1. Make your own file in `config/grafana/provisioning/alerting/`.
2. Copy these lines from `baseline-alerts.yaml` into your file:
   - the lines from `apiVersion: 1` to `rules:` (the file header and the group)
   - one alert rule block, from `- uid:` to the end of its `labels:`
3. Change these values:
   - `uid`: a value that no other alert rule has, for example `trainee-basket-idor`
   - `title`
   - `folder` and the group `name`: use your own values, not `Baseline`
   - the `expr` of query `A`
   - `labels.origin`, for example `trainee`
   - `annotations.summary` and `annotations.description`: the copied text is about SQL injection
4. Restart Grafana (`docker compose restart grafana`).
5. If Grafana does not accept the file, run `docker compose logs grafana | grep -i provisioning` to see the cause.

## Write good alert queries

- Use a **metric query** (`count_over_time`, `sum by (...)`). The condition needs a number.
- Write the query in this sequence: first the labels (`{layer="waf", log="error"}`), then the line filters (`|=`, `|~`), then the parser (`| json`). A line filter before the parser makes a query faster on a large log volume. In this lab, the log volume is small, so the access log queries of the gap catalogue do not use line filters.
- Find false positives before you use the alert rule. Run the query over a period of normal browsing.
- In this lab, Grafana evaluates each alert rule one time each minute, over the last 5 minutes. The alert rule goes to **Firing** 1 to 2 minutes after the attack.
