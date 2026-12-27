# Add a WAF custom rule

The proxy uses nginx with ModSecurity v3 and the OWASP Core Rule Set (CRS) at paranoia level 1.
The ModSecurity engine is in **DetectionOnly** mode. A WAF rule that matches writes a WAF match to the logs. It does not block the request.
You write your WAF rules in one file. nginx loads this file after the CRS.

Terms such as "WAF rule" and "WAF match" have one meaning in these documents. See the [glossary](../glossary.md).

| Item | Location |
|---|---|
| Your WAF rules | `config/waf/custom-rules.conf` (in the container: `/etc/modsecurity.d/lab/custom-rules.conf`) |
| Reload command | `scripts/reload-waf.sh` |
| WAF matches (one line for each match) | Error log: `data/logs/waf/error.log`. Loki: `{layer="waf", log="error"}` |
| Audited transactions (JSON) | Audit log: `data/logs/waf/audit.log`. Loki: `{layer="waf", log="audit"}` |

## 1. Write the WAF rule

Obey these conditions for each WAF rule that you write:

- Use an ID from 10000 to 99999. The CRS uses IDs from 900000 to 999999.
- Use the actions `pass,log,auditlog`. The engine does not block in DetectionOnly mode. Even with `deny`, the engine only writes a log entry. `pass` shows clearly that the WAF rule does not block.
- If the WAF rule examines the request body, use `phase:2`.

Procedure:

1. Open `config/waf/custom-rules.conf`.
2. Find this example WAF rule. The file already contains it, so do not add it again. A second WAF rule with the same ID makes the configuration not valid.

   ```
   SecRule ARGS "@contains lab-waf-test" \
       "id:10001,\
       phase:2,\
       pass,\
       log,\
       auditlog,\
       msg:'LAB: test marker in a request argument',\
       tag:'lab-custom',\
       severity:'NOTICE'"
   ```

3. Add your own WAF rules after the example. Give each WAF rule a new ID.

## 2. Reload

1. Run the reload script:

   ```bash
   scripts/reload-waf.sh
   ```

The script first runs `nginx -t` to examine the configuration. If a WAF rule is not valid, the script shows the error and stops. The proxy continues to use the previous WAF rules.

## 3. Verify

1. Send a request that contains the test marker:

   ```bash
   curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:8080/rest/products/search?q=lab-waf-test'
   ```

   The response is `200`. The proxy does not block the request.
2. Find the WAF match in the error log:

   ```bash
   grep 'id "10001"' data/logs/waf/error.log | tail -n 1
   ```

3. In Grafana, open **Explore**.
4. Select the data source **Loki**.
5. Run this query:

   ```logql
   {layer="waf", log="error"} |= `id "10001"`
   ```

   The WAF match shows in less than 1 minute. It also shows in the **Top WAF rules** panel of the baseline dashboard.

## 4. Recognize a syntax error

> [!CAUTION]
> ModSecurity accepts a number of errors without a message. For example, it accepts a WAF rule that has no closing `"` at its end. A WAF rule that loads is not always correct. Always do the verification in step 3.

1. Change the last line of your WAF rule to `severity:'NOTICE',nosuchaction"`. The action `nosuchaction` does not exist.
2. Run `scripts/reload-waf.sh`.

   The script shows an `nginx: [emerg]` error with the file, line and column (`Expecting an action, got: nosuchaction`). Then it shows `WAF configuration is INVALID. Nothing was reloaded`.
   The target at <http://127.0.0.1:8080> continues to work. The proxy continues to use the previous version of your WAF rules.
3. Remove `,nosuchaction`.
4. Run `scripts/reload-waf.sh` again.

## 5. Tune a false positive

A false positive is a WAF match during normal browsing. In this lab, three CRS rules cause false positives: 920350, 932260 and 911100 (see the [coverage guide](../coverage-guide.md#coverage-matrix)).

ModSecurity runs all WAF rules of phase 1 before all WAF rules of phase 2. In one phase, it runs the WAF rules in load order. nginx loads `custom-rules.conf` **after** the CRS. This decides which exclusions work in this file:

| Type of exclusion | Example | Works in `custom-rules.conf` |
|---|---|---|
| Configure-time. It changes the CRS when nginx loads it. | `SecRuleRemoveById 920350` | **Yes** |
| | `SecRuleUpdateTargetById 932260 "!<VARIABLE>"` | **Yes** |
| Runtime, for a CRS rule of a **later** phase. A WAF rule with a `ctl:` action changes the CRS for one request. | `SecRule REQUEST_FILENAME "@streq /rest/user/whoami" "id:10050,phase:1,pass,nolog,ctl:ruleRemoveById=932260"` (932260 is a phase 2 rule) | **Yes.** Your phase 1 WAF rule runs before all phase 2 rules. |
| Runtime, for a CRS rule of the **same** phase. | `SecRule REQUEST_FILENAME "@streq /" "id:10051,phase:1,pass,nolog,ctl:ruleRemoveById=920350"` (920350 is a phase 1 rule) | **No.** When your WAF rule runs, the CRS rule has already matched. ModSecurity shows no error, and the exclusion has no effect. |

The CRS documentation shows many runtime exclusions. They work for all CRS rules only in a file that nginx loads **before** the CRS. This lab does not have such a file. _We did not test the runtime exclusions in this table in the lab._

To find the phase of a CRS rule, search for its ID in the CRS files:

```bash
docker compose exec waf grep -Rn -A 1 'id:932260' /etc/modsecurity.d/ /opt/owasp-crs/rules/
```

The line after the ID shows the phase, for example `phase:2`. `-R` follows symbolic links. We did not check which of the two folders contains the CRS in this image.

Example: remove the false positive of rule 920350.

> [!NOTE]
> When you remove rule 920350, the audit log changes too. Read [M01](../gap-catalogue.md#m01-passwords-in-the-waf-audit-log-logging-misconfiguration) before or after this exercise.

1. Count the WAF matches of rule 920350:

   ```bash
   grep -c 'id "920350"' data/logs/waf/error.log
   ```

2. Add these lines to the end of `config/waf/custom-rules.conf`:

   ```
   # 920350 matches every request, because the lab is reached as 127.0.0.1.
   SecRuleRemoveById 920350
   ```

3. Run `scripts/reload-waf.sh`.
4. Do the normal browsing.
5. Count the WAF matches of rule 920350 again. The number must be the same as in step 1.

Remove the smallest possible part of a CRS rule:

- `SecRuleRemoveById 932260` removes the full command-injection rule for all requests.
- `SecRuleUpdateTargetById` removes only one variable from the CRS rule. Use it when only one variable causes the false positive.
- To find the variable, read the text `found within <VARIABLE>` of the WAF match in `data/logs/waf/error.log`. Write that variable after the `!`.

## References

- Variables (`ARGS`, `REQUEST_URI`, `REQUEST_HEADERS:User-Agent`, `REQUEST_BODY`, ...) and operators (`@rx`, `@contains`, `@pm`, ...): the ModSecurity v3 reference manual.
- To see which CRS rules matched a request, read the `[id "..."]` values in `data/logs/waf/error.log`.
- Git tracks your WAF rule file. `git diff config/waf/` shows your changes. `git checkout -- config/waf/custom-rules.conf` removes them.
