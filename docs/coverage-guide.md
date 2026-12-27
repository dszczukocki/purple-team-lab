# Detection coverage guide

> **Status:** we did the attacks of the coverage matrix in the lab on 2026-11-22. We verified the alert query of each catalogue entry on the same day. The catalogue shows the parts that we did not verify (the second WAF rule of G13, and M01: the log content and the fixes). Nobody has converted the Sigma rules with the Sigma CLI yet.

This guide is course material. It is not a secret answer key. You can read all of it, including the procedures that close each gap.
We recommend this sequence:

1. Do the attack.
2. Examine Grafana yourself.
3. Compare your result with the matrix.

Terms such as "WAF match", "IDS alert", "alert rule" and "alert" have one meaning in these documents. See the [glossary](glossary.md).

## The layers

| Layer | Loki label | Data |
|---|---|---|
| WAF (ModSecurity + OWASP CRS, paranoia level 1, DetectionOnly) | Error log: `{layer="waf", log="error"}`, one line for each WAF match. Audit log: `{layer="waf", log="audit"}`, one JSON entry for each audited transaction. | Requests and responses that match a CRS rule or your WAF rule |
| Network IDS (Suricata + ET Open) | `{layer="ids"}`. IDS alerts: `{layer="ids", event_type="alert"}` | IDS alerts on traffic to the proxy, and HTTP and flow metadata |
| Access log (nginx) | `{layer="access"}` | Each request: time, method, URI with query, status, size, duration, user agent |
| Application (Juice Shop output) | `{layer="app"}` | All output of Juice Shop: start, errors, solved challenges |

## Baseline alert rules and their timing

| Alert rule | Fires on | Query |
|---|---|---|
| Baseline: SQL injection (WAF) | each WAF match of a CRS rule 942xxx | `config/grafana/provisioning/alerting/baseline-alerts.yaml` |
| Baseline: Cross-site scripting (WAF) | each WAF match of a CRS rule 941xxx | same file |

Grafana evaluates each alert rule one time each minute, over the last 5 minutes.

- The alert rule goes to **Firing** at the first evaluation after Loki receives the WAF match. This is 1 to 2 minutes after the attack.
- The alert rule returns to **Normal** 5 to 6 minutes after the last attack request.

## Gap types

Each matrix row with no "detected" cell has one of these gap types.

| Gap type | Meaning | How to close it |
|---|---|---|
| **Rule gap** | A layer already has the evidence. The evidence is in a log, or the WAF or the IDS examines it (for example a JSON request body or a header). But no WAF rule, IDS rule or alert rule uses it. | Write a WAF rule, an IDS rule or an alert rule. You do not need a new data source. |
| **Telemetry gap** | It is possible to detect the attack, but no log contains the necessary field or event. | First add the data (a new log field or log source). Then write the WAF rule, IDS rule or alert rule. |
| **Application gap** | Only the application knows that the request is malicious, for example that user A reads the basket of user B. The proxy and the network see a normal, correct request. | The application must send a security event (audit log). Sometimes you can make an approximation at the proxy. |
| **Accepted blind spot** | The server side cannot see the attack, for example an attack that runs fully in the browser of the victim. | We document and accept it. The gap catalogue has no entry for it. |

## Coverage matrix

The lab used the image versions in `compose.yaml` (CRS at paranoia level 1). The ET Open rules change over time, so a newer download of ET Open can give slightly different IDS results.

We did each named challenge in the lab. Each cell shows the result, not an expectation.

Status values (see the [glossary](glossary.md#coverage)):

- **detected**: the layer has evidence specific to the attack, and an alert rule fires on it. The matrix shows the result with the baseline alert rules only.
- **partial**: the layer has evidence specific to the attack, but no alert rule uses it.
- **not detected**: no data in the layer makes the attack request different from normal use.

> [!NOTE]
> The IDS cell of "Login Admin" also gives the result of a second attack. The IDS does not detect the single SQL injection request of the challenge. It detects a sqlmap scan with the same aim.

CRS rule 920350 ("Host header is a numeric IP address") matches each request to `127.0.0.1`. It is a false positive and is not evidence of an attack (see the false positives below the matrix).

| Juice Shop category | Challenge | WAF | IDS | Access/app logs | Baseline alert rule | Gap type | Catalogue entry |
|---|---|---|---|---|---|---|---|
| Broken Access Control | View Basket | not detected | not detected | not detected | none | application | [G01](gap-catalogue.md#g01-reading-another-users-basket-application-gap) |
| Broken Anti Automation | CAPTCHA Bypass | not detected | not detected | partial: many feedback requests in a short time | none | rule | [G02](gap-catalogue.md#g02-captcha-bypass-by-automation-rule-gap) |
| Broken Authentication | Password Strength | not detected | not detected | not detected | none | application | [G03](gap-catalogue.md#g03-login-with-a-weak-admin-password-application-gap) |
| Cryptographic Issues | Forged Coupon | not detected (see 911100 below) | not detected | not detected: the forged coupon is in the URI, but with z85 encoding it has the same format as a real coupon | none | application | [G04](gap-catalogue.md#g04-forged-coupon-application-gap) |
| Improper Input Validation | Zero Stars | not detected | not detected | not detected | none | rule (the WAF parses the JSON body) | [G05](gap-catalogue.md#g05-zero-star-feedback-rule-gap) |
| Injection | Login Admin | **detected**: 942100 | not detected (a sqlmap scan causes `ET SCAN Sqlmap SQL Injection Scan`) | not detected | **Baseline: SQL injection (WAF)** | none | none |
| Insecure Deserialization | Blocked RCE DoS | partial: 934160 Node.js DoS | not detected | partial: status 500, error `Infinite loop detected` | none | rule | [G06](gap-catalogue.md#g06-blocked-rce-dos-rule-gap) |
| Miscellaneous | Security Policy | not detected | not detected | partial: request for `/.well-known/security.txt` | none | rule | [G07](gap-catalogue.md#g07-securitytxt-read-rule-gap) |
| Observability Failures | Exposed Metrics | not detected | not detected | partial: request for `/metrics` | none | rule | [G08](gap-catalogue.md#g08-exposed-metrics-rule-gap) |
| Security Misconfiguration | Error Handling | not detected | not detected | partial: status 500 and stack trace | none | rule | [G09](gap-catalogue.md#g09-unhandled-server-errors-rule-gap) |
| Security through Obscurity | Privacy Policy Inspection | not detected | not detected | partial: request for the hidden path | none | rule | [G10](gap-catalogue.md#g10-hidden-path-requested-rule-gap) |
| Sensitive Data Exposure | Confidential Document | not detected | not detected | partial: download of `/ftp/acquisitions.md` | none | rule | [G11](gap-catalogue.md#g11-confidential-document-download-rule-gap) |
| Unvalidated Redirects | Allowlist Bypass | not detected | not detected | partial: `to=` redirect URL that is not on the allowlist | none | rule | [G12](gap-catalogue.md#g12-open-redirect-allowlist-bypass-rule-gap) |
| Vulnerable Components | Unsigned JWT | not detected (see 932260 below) | not detected | not detected | none | rule (the WAF sees the `Authorization` header) | [G13](gap-catalogue.md#g13-unsigned-jwt-rule-gap) |
| XSS (reflected) | Reflected XSS | **detected**: 941160, 941170, 941210, 941390 | not detected | partial: encoded payload in the URI | **Baseline: Cross-site scripting (WAF)** | none | none |
| XSS (DOM) | DOM XSS | not detected | not detected | not detected | none | blind spot: the payload stays in the URL fragment in the browser. The server never receives it. | none |
| XXE | XXE Data Access | not detected: the WAF does not examine the content of uploaded files | partial: three XXE IDS alerts on the request, and `ET ATTACK_RESPONSE Possible /etc/passwd via HTTP` on the response | partial: the error message of the app contains the XML payload | none | rule | [G14](gap-catalogue.md#g14-successful-xxe-file-disclosure-rule-gap) |

**False positives.** Three CRS rules match during normal browsing. Their WAF matches are not evidence of an attack:

- **920350** "Host header is a numeric IP address" matches **each** request, because you use the address `127.0.0.1`. Because a WAF rule matched, the WAF also writes **each** transaction to the audit log. This is important for [M01](gap-catalogue.md#m01-passwords-in-the-waf-audit-log-logging-misconfiguration).
- **932260** "Remote Command Execution: Direct Unix Command Execution" matches **each** request to `/rest/user/whoami`, because the path contains the Unix command `whoami`. It also matches the unsigned JWT attack, but only because of the path.
- **911100** "Method is not allowed by policy" matches **each** PUT request (for example a change of a basket quantity, or a coupon), because the CRS default policy does not allow PUT. It also matches the forged coupon, but only because of the method.

A good first WAF exercise is to tune these false positives (see [Tune a false positive](how-to/add-waf-rule.md#5-tune-a-false-positive)).

## Gap catalogue

The **[gap catalogue](gap-catalogue.md)** has one entry for each gap, except the accepted blind spot.
It also has one entry of a different type: **[M01](gap-catalogue.md#m01-passwords-in-the-waf-audit-log-logging-misconfiguration)**, a logging misconfiguration that we made as an exercise. The telemetry of the lab collects passwords and session tokens. You must find this problem and fix it. Security logging itself can cause a data leak.

Each entry follows the purple team loop: **attack → evidence in each layer → change → reload or restart → verify the alert → find false positives with normal browsing.**

Use the templates below for your own entries, for example for a gap in a challenge that is not in the matrix.

### Entry template (rule gaps and telemetry gaps)

```markdown
### <ID>: <short name>  (<rule gap | telemetry gap>)

**Category / challenge:** <Juice Shop category> / <challenge name>

**Reproduce:** the exact steps or curl commands against http://127.0.0.1:8080

**Evidence in each layer:**
- WAF: ...
- IDS: ...
- Access log: ...
- App: ...

**Change:** numbered steps: what to change, in which file, with the content to add. For a telemetry gap: first the new log field or source, then the WAF rule, IDS rule or alert rule. Include the alert query (a log query in `count_over_time`, verified in the lab).

**Sigma rule:** the Sigma rule.

**Reload or restart:** the command (scripts/reload-waf.sh, scripts/reload-ids.sh, docker compose restart alloy|grafana, ...), or "not necessary".

**Verify:** do the attack. The alert rule <title> goes to Firing in 1 to 2 minutes.

**False-positive check:** do the normal browsing (see the gap catalogue). The alert rule stays Normal.

**What it misses:** the attack variants that the change does not detect.

**Side effect** (optional): costs or new risks of the change.

**Improve it** (optional): changes that make the detection better.

**Real-world equivalent:** for example "a SIEM rule on API gateway logs", "a WAF custom rule on the CDN", "an IDS signature on the perimeter sensor".
```

### Entry template (application gaps)

```markdown
### <ID>: <short name>  (application gap)

**Category / challenge:** ...

**Reproduce:** ...

**Why the WAF, the IDS and the access log cannot see it:** ...

**Security event that the application must send:** event name, fields (user, object, action, result) and the log that must receive it.

**Approximation at the proxy (if possible):** what the access log or the WAF can show. Numbered steps, with the alert query.

**Sigma rule:** the Sigma rule of the approximation.

**Reload or restart:** the command, or "not necessary".

**Verify:** do the attack. The alert rule <title> goes to Firing in 1 to 2 minutes.

**False-positive check:** do the normal browsing (see the gap catalogue). The alert rule stays Normal.

**What it misses:** what the approximation cannot see. Write it clearly.

**Side effect** (optional): costs or new risks of the change.

**Improve it** (optional): changes that make the detection better.

**Real-world equivalent:** for example "an application audit event in the SIEM", "an authorization-failure metric in the API gateway".
```

## Path to full coverage

To detect all Juice Shop categories except the accepted blind spot, close these 14 gaps. With the baseline alert rules for SQL injection and reflected XSS, you then cover all 16 categories with the challenges in the matrix. (The matrix has 17 rows, because XSS has two rows: reflected and DOM.)

| Gap | Category | Gap type | Necessary change | Entry |
|---|---|---|---|---|
| G01 | Broken Access Control | application | Audit event in the application. Lab approximation: alert rule on more than one basket ID | [G01](gap-catalogue.md#g01-reading-another-users-basket-application-gap) |
| G02 | Broken Anti Automation | rule | Alert rule on the access log (rate) | [G02](gap-catalogue.md#g02-captcha-bypass-by-automation-rule-gap) |
| G03 | Broken Authentication | application | Login event in the application. Lab approximation: WAF rule + alert rule | [G03](gap-catalogue.md#g03-login-with-a-weak-admin-password-application-gap) |
| G04 | Cryptographic Issues | application | Coupon event in the application. Lab approximation: WAF rule on the response + alert rule | [G04](gap-catalogue.md#g04-forged-coupon-application-gap) |
| G05 | Improper Input Validation | rule | WAF rule on the JSON body + alert rule | [G05](gap-catalogue.md#g05-zero-star-feedback-rule-gap) |
| G06 | Insecure Deserialization | rule | Alert rule on WAF matches (934xxx) | [G06](gap-catalogue.md#g06-blocked-rce-dos-rule-gap) |
| G07 | Miscellaneous | rule | Alert rule on the access log | [G07](gap-catalogue.md#g07-securitytxt-read-rule-gap) |
| G08 | Observability Failures | rule | Alert rule on the access log | [G08](gap-catalogue.md#g08-exposed-metrics-rule-gap) |
| G09 | Security Misconfiguration | rule | Alert rule on the access log (5xx) | [G09](gap-catalogue.md#g09-unhandled-server-errors-rule-gap) |
| G10 | Security through Obscurity | rule | Alert rule on the access log (honeytoken path) | [G10](gap-catalogue.md#g10-hidden-path-requested-rule-gap) |
| G11 | Sensitive Data Exposure | rule | Alert rule on the access log | [G11](gap-catalogue.md#g11-confidential-document-download-rule-gap) |
| G12 | Unvalidated Redirects | rule | Alert rule on the access log (allowlist) | [G12](gap-catalogue.md#g12-open-redirect-allowlist-bypass-rule-gap) |
| G13 | Vulnerable Components | rule | WAF rule on the `Authorization` header + alert rule | [G13](gap-catalogue.md#g13-unsigned-jwt-rule-gap) |
| G14 | XXE | rule | Alert rule that joins two IDS alerts for each connection | [G14](gap-catalogue.md#g14-successful-xxe-file-disclosure-rule-gap) |

The accepted blind spot is **XSS (DOM)**. It has no entry. The payload stays in the browser, and no layer of the lab receives it. Only browser telemetry, for example Content Security Policy violation reports, can see it.

Conclusions:

- **No telemetry gap** remains. The WAF parses JSON bodies and headers, so you can close each rule gap with the data that the lab already has. The application gaps need data that only the application has. Their lab approximations work only because the lab has only one user.
- Most gaps are **rule gaps on the access log**. The most important skill is to write good alert rules on the access log, with allowlists, so that normal browsing causes no alert.
- Three CRS rules cause **false positives** during normal browsing (920350, 932260 and 911100, see the coverage matrix). To tune them is the WAF part of this work.

## Related documents

- [Glossary](glossary.md)
- [Add an IDS rule](how-to/add-ids-rule.md)
- [Add a WAF custom rule](how-to/add-waf-rule.md)
- [Add a log field or log source](how-to/add-log-field.md)
- [Add an alert rule](how-to/add-alert.md)
- [Write Sigma rules](how-to/sigma.md)
