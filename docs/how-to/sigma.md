# Write Sigma rules

> _Not verified:_ nobody has run `sigma convert` for this guide yet. The converted query below is the **expected** output. If your output is different, use your output.

[Sigma](https://sigmahq.io) is a vendor-neutral format for log-based detections.
You write a Sigma rule one time, in YAML. Then you convert it to the query language of a SIEM: LogQL for this lab, or Splunk SPL, Elastic, Microsoft Sentinel KQL and other languages at work.
The gap catalogue gives each log-based detection as a Sigma rule and a LogQL alert query. The alert query is a log query in a `count_over_time` function (see below). We wrote the alert queries of the catalogue manually and verified them in the lab.

Terms such as "Sigma rule" and "alert rule" have one meaning in these documents. See the [glossary](../glossary.md).

## Install the Sigma CLI (on your Mac, not in the lab)

> [!CAUTION]
> Do not use `sigma plugin install loki` with uv. That command uses pip, and a uv tool environment has no pip. If you use pipx and not uv, run `pipx install sigma-cli`, then `sigma plugin install loki`, and go to step 2.

1. Install the CLI and the Loki backend together as one isolated tool with `uv`. If necessary, uv also installs a correct Python version.

   ```bash
   brew install uv
   uv tool install sigma-cli --with pysigma-backend-loki
   ```

2. Make sure that the installation is correct:

   ```bash
   sigma version
   sigma list targets      # the list must contain "loki"
   ```

## Tell the converter the location of the data

A Sigma rule gives a log *source*, for example "web server logs". The Loki backend must know which Loki stream that is, and how to parse its lines.
In this lab, set these two custom attributes at the top level of the Sigma rule:

| Attribute | Value | Meaning |
|---|---|---|
| `logsource_loki_selection` | `'{layer="access"}'` | The Loki stream selector |
| `loki_parser` | `json` | The parser that makes fields from the log line |

The field names in the Sigma rule are the field names in the log line:

- Access log: `uri`, `method`, `status`, `user_agent` (see [Add a log field](add-log-field.md)).
- Eve log: `alert_signature`, `src_ip` and the other fields. The parser joins nested field names with `_`.

## Example

1. Save this Sigma rule as `scratch/sigma/lab-union-sqli.yml`. Git ignores the `scratch/` folder. To keep your Sigma rules in git, use a tracked folder, for example `sigma/`.

   ```yaml
   title: Lab - SQL UNION keyword in request URI
   id: 5d6f3b2e-8c1a-4f4e-9a57-2c0e2b7d9a11
   status: experimental
   description: Detects requests whose URI contains a UNION SELECT, as used in Juice Shop's User Credentials challenge.
   logsource:
     category: webserver
     product: purple-team-lab
   logsource_loki_selection: '{layer="access"}'
   loki_parser: json
   detection:
     selection:
       uri|contains|all:
         - 'union'
         - 'select'
     condition: selection
   falsepositives:
     - Product searches that contain both words
   level: high
   ```

2. Convert the Sigma rule:

   ```bash
   sigma convert -t loki --without-pipeline scratch/sigma/lab-union-sqli.yml
   ```

   Expected output (not verified):

   ```logql
   {layer="access"} | json | uri=~`(?i).*union.*` and uri=~`(?i).*select.*`
   ```

3. The converter gives a **log query**. A log query shows the lines that match. An alert rule needs a **metric query**, which counts the lines. Put the log query into `count_over_time`:

   ```logql
   sum(count_over_time({layer="access"} | json | uri=~`(?i).*union.*` and uri=~`(?i).*select.*` [5m]))
   ```

4. Use this metric query as query `A` of a new alert rule. See [Add an alert rule](add-alert.md).
5. Send the UNION attack of the Juice Shop challenge "User Credentials":

   ```bash
   curl -s -o /dev/null "http://127.0.0.1:8080/rest/products/search?q=qwert'))%20UNION%20SELECT%20id,email,password,'4','5','6','7','8','9'%20FROM%20Users--"
   ```

6. Make sure that the alert rule goes to **Firing** in 1 to 2 minutes.

## Notes

- The access log contains the URI as the client sent it, with URL encoding (`%20UNION%20SELECT`). The `contains` modifier finds the two words. A Sigma rule that searches for `UNION SELECT` with a space does not find them.
- Three Sigma rules in the gap catalogue (G01, G02, G14) are **correlation rules** (`event_count`, `value_count`, `temporal`). Not all backends can convert all correlation types. If `sigma convert` does not accept a correlation rule, convert its base rules only. Then use the **Alert query** of the catalogue entry for the count.
- `--without-pipeline` means "no field mapping". In a real SIEM, you use the processing pipeline of the backend. The pipeline changes the standard Sigma field names (`cs-uri-query`, `c-useragent`, ...) to the field names of your logs.

## Real-world equivalent

You can convert the same Sigma rule with a different backend (`-t splunk`, `-t esql`, `-t kusto`, ...). The result is a saved search or an analytics rule in the SIEM of your team.
Many teams keep their Sigma rules in git and convert them automatically in CI. This is the same "detection as code" procedure that you use in this lab.
