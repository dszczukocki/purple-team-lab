# Gap catalogue

This catalogue has one entry for each gap in the [coverage matrix](coverage-guide.md#coverage-matrix), except the accepted blind spot. It also has one logging misconfiguration ([M01](#m01-passwords-in-the-waf-audit-log-logging-misconfiguration)).
Each entry follows the purple team loop: **attack → evidence in each layer → change → reload or restart → verify the alert → find false positives with normal browsing.**

Each gap entry has these sections, in this sequence: Reproduce, Evidence in each layer, Change, Sigma rule, Reload or restart, Verify, False-positive check, What it misses, Real-world equivalent.

- An application gap (G01, G03, G04) has "Why the WAF, the IDS and the access log cannot see it" in place of "Evidence in each layer". It has "Security event that the application must send" and "Approximation at the proxy" in place of "Change".
- G04, G08 and G13 have an optional section after "What it misses": **Side effect** or **Improve it**.
- M01 is not a gap. It has its own sections.

Terms such as "WAF match", "IDS alert", "alert rule" and "alert" have one meaning in these documents. See the [glossary](glossary.md).

## Before you start

- Make each alert rule with the procedure in [Add an alert rule](how-to/add-alert.md), section A. Use these settings:
  - data source **Loki**, editor **Code**
  - your own folder, for example `Trainee`
  - an evaluation group with an interval of **1m**
  - pending period **0s**
  - **Alert state if no data**: **Normal**. Without this setting, an alert rule without matching log lines goes to **No Data**, not to **Normal**.
  - condition: **Last** value **Is above** the number in the entry, if the entry does not give a different condition
- Add each WAF rule to the end of `config/waf/custom-rules.conf` (see [Add a WAF custom rule](how-to/add-waf-rule.md)).
- After each change to a WAF rule, run `scripts/reload-waf.sh`.
- Each alert rule counts over a time window, 5 minutes in most entries. Do the false-positive check **before** the attack, or wait until the attack is older than the time window.
- Each entry gives a Sigma rule (see [Write Sigma rules](how-to/sigma.md)) and an **alert query**. The alert query is the LogQL that we verified in the lab.

> [!NOTE]
> Nobody has converted the Sigma rules with `sigma convert -t loki` yet. They are sketches. Use the **alert query**.

## Normal browsing

Each entry uses this procedure for the false-positive check. Use a browser at <http://127.0.0.1:8080>, as one user:

1. Open the shop.
2. Search for "apple".
3. Open a product and its reviews.
4. Log in, for example as `jim@juice-sh.op` with the password `ncc-1701`.
5. Add a product to the basket.
6. Change the quantity of the product in the basket.
7. Check out with a card.
8. Open the order confirmation PDF.
9. Track the order.
10. Send one customer feedback message with a rating of 1 to 5 stars.
11. Click the GitHub link in the side menu.
12. Click the merchandise links in the side menu.

## Verification status

We verified each entry on 2026-11-22, after `scripts/reset.sh`, if the entry does not tell you differently:

- The normal browsing did not cause the alert. (We sent the requests of the shop front end with `curl`.)
- The attack caused the alert at the first evaluation after the attack.

## Entries

| ID | Category | Gap type | Change |
|---|---|---|---|
| [G01](#g01-reading-another-users-basket-application-gap) | Broken Access Control | application | approximation: more than one basket read |
| [G02](#g02-captcha-bypass-by-automation-rule-gap) | Broken Anti Automation | rule | alert rule on the access log |
| [G03](#g03-login-with-a-weak-admin-password-application-gap) | Broken Authentication | application | approximation: WAF rule, successful admin login |
| [G04](#g04-forged-coupon-application-gap) | Cryptographic Issues | application | approximation: WAF rule on the response |
| [G05](#g05-zero-star-feedback-rule-gap) | Improper Input Validation | rule | WAF rule on the JSON body |
| [G06](#g06-blocked-rce-dos-rule-gap) | Insecure Deserialization | rule | alert rule on WAF matches 934xxx |
| [G07](#g07-securitytxt-read-rule-gap) | Miscellaneous | rule | alert rule on the access log |
| [G08](#g08-exposed-metrics-rule-gap) | Observability Failures | rule | alert rule on the access log |
| [G09](#g09-unhandled-server-errors-rule-gap) | Security Misconfiguration | rule | alert rule on the access log |
| [G10](#g10-hidden-path-requested-rule-gap) | Security through Obscurity | rule | alert rule on the access log (honeytoken) |
| [G11](#g11-confidential-document-download-rule-gap) | Sensitive Data Exposure | rule | alert rule on the access log |
| [G12](#g12-open-redirect-allowlist-bypass-rule-gap) | Unvalidated Redirects | rule | alert rule on the access log |
| [G13](#g13-unsigned-jwt-rule-gap) | Vulnerable Components | rule | WAF rule on the `Authorization` header |
| [G14](#g14-successful-xxe-file-disclosure-rule-gap) | XXE | rule | alert rule that joins two IDS alerts |
| [M01](#m01-passwords-in-the-waf-audit-log-logging-misconfiguration) | (lab telemetry) | logging misconfiguration | find and fix: passwords and session tokens in Loki |

---

### G01: Reading another user's basket (application gap)

**Category / challenge:** Broken Access Control / View Basket (`basketAccessChallenge`)

**Reproduce:** log in as jim, read his own basket (number 2), then read basket 1:

```bash
TOKEN=$(curl -s http://127.0.0.1:8080/rest/user/login -H 'Content-Type: application/json' \
  -d '{"email":"jim@juice-sh.op","password":"ncc-1701"}' | jq -r .authentication.token)
curl -s http://127.0.0.1:8080/rest/basket/2 -H "Authorization: Bearer $TOKEN"
curl -s http://127.0.0.1:8080/rest/basket/1 -H "Authorization: Bearer $TOKEN"
```

The alert rule counts different basket IDs. The read of basket 2 is the normal use. The read of basket 1 is the attack.

**Why the WAF, the IDS and the access log cannot see it:**

- The request is correct, and the response has the status 200.
- The access log shows `GET /rest/basket/1`, but not the user who sent it.
- No part of the lab knows which basket belongs to which user.
- The WAF, the IDS and the access log see a normal API request.

**Security event that the application must send:** an authorization decision for each object access. For example, after a fix of the bug: `authz.decision {user_id: 2, action: "basket.read", object_id: 1, object_owner_id: 1, result: "denied"}`. The application sends it to the log store. The alert rule is then "a `denied` decision", or "a user reads objects of other users".

**Approximation at the proxy:** in the lab, one trainee reads only their own basket. For this reason, **more than one basket ID in 5 minutes** is suspicious.

**Alert query.** Condition: Last value Is above **1**.

```logql
count(sum by (basket) (count_over_time({layer="access"} | json | method="GET" | uri=~`/rest/basket/[0-9]+` | line_format "{{.uri}}" | regexp `^/rest/basket/(?P<basket>[0-9]+)$` [5m])))
```

**Sigma rule** (correlation, type "value count"):

```yaml
title: Lab G01 - several baskets read within 5 minutes
name: lab_g01_basket_read
logsource_loki_selection: '{layer="access"}'
loki_parser: json
logsource: {category: webserver, product: purple-team-lab}
detection:
  selection:
    method: GET
    uri|re: '^/rest/basket/[0-9]+$'
  condition: selection
---
title: Lab G01 - more than one basket ID
correlation:
  type: value_count
  rules: [lab_g01_basket_read]
  timespan: 5m
  condition: {field: uri, gt: 1}
level: medium
```

**Reload or restart:** not necessary.

**Verify:** do the attack. The alert rule goes to **Firing** in 1 to 2 minutes.

**False-positive check:** in the normal browsing, the user reads only their own basket. The alert rule stays **Normal**.

**What it misses:**

- It cannot see the difference between an attacker and a trainee who logs in as two users in 5 minutes. Both cause the alert.
- With many real users, it does not work, because the proxy cannot tell the requests of one user from the requests of a different user.
- In production, you need the user identity in the access log (a telemetry change). A better solution is the application event above.

**Real-world equivalent:** an application audit log of authorization decisions in the SIEM. Or an API gateway that logs the authenticated user and the object ID, so that the SIEM can compare them.

---

### G02: CAPTCHA bypass by automation (rule gap)

**Category / challenge:** Broken Anti Automation / CAPTCHA Bypass (`captchaBypassChallenge`)

**Reproduce:** send 11 feedback messages in approximately one second. The script solves each CAPTCHA automatically:

```bash
for i in $(seq 1 11); do
  CAP=$(curl -s http://127.0.0.1:8080/rest/captcha/)
  curl -s -o /dev/null http://127.0.0.1:8080/api/Feedbacks/ -H 'Content-Type: application/json' \
    -d "$(jq -nc --argjson c "$CAP" '{captchaId:$c.captchaId, captcha:$c.answer, comment:"automated", rating:3}')"
done
```

**Evidence in each layer:**

- WAF: none (only the false positive 920350).
- IDS: none.
- Access log: 22 requests in one second, in pairs of `GET /rest/captcha/` and `POST /api/Feedbacks/`.
- App: none.

**Change:** make an alert rule on the rate of feedback requests.

**Alert query.** Condition: Last value Is above **5**.

```logql
sum(count_over_time({layer="access"} | json | method="POST" | uri=~`/api/Feedbacks/?` [1m]))
```

**Sigma rule** (correlation, type "event count"):

```yaml
title: Lab G02 - feedback post
name: lab_g02_feedback_post
logsource_loki_selection: '{layer="access"}'
loki_parser: json
logsource: {category: webserver, product: purple-team-lab}
detection:
  selection:
    method: POST
    uri|re: '^/api/Feedbacks/?$'
  condition: selection
---
title: Lab G02 - more than 5 feedback posts per minute
correlation:
  type: event_count
  rules: [lab_g02_feedback_post]
  timespan: 1m
  condition: {gt: 5}
level: medium
```

**Reload or restart:** not necessary. Grafana evaluates a new alert rule at the next interval.

**Verify:** do the attack. The alert rule goes to **Firing** at the next evaluation. The time window is only 1 minute. Examine the alert rule in the first 2 minutes after the attack.

**False-positive check:** the normal browsing sends one feedback message. The alert rule stays **Normal**.

**What it misses:** a slow attack with 5 or fewer feedback messages each minute.

**Real-world equivalent:** a rate limit or a bot detection rule on the API gateway or CDN (requests for each client and endpoint), with an alert in the SIEM. In production, you also group by client (IP address, session or user). The lab cannot do this, because all requests come from the Docker gateway address.

---

### G03: Login with a weak admin password (application gap)

**Category / challenge:** Broken Authentication / Password Strength (`weakPasswordChallenge`)

**Reproduce:**

```bash
curl -s http://127.0.0.1:8080/rest/user/login -H 'Content-Type: application/json' \
  -d '{"email":"admin@juice-sh.op","password":"admin123"}'
```

**Why the WAF, the IDS and the access log cannot see it:** this is a normal, successful login with correct credentials. The access log does not contain the request body. Only the application can know that `admin123` is a weak password.

**Security event that the application must send:** `auth.login {user_id, role: "admin", result: "success", mfa: false, password_compromised: true}`. At login (or at the next password change), the application compares the password with a list of breached passwords. Alert rules: an admin login without MFA, or a login with a known breached password.

**Approximation at the proxy:** the WAF parses the JSON body and sees the response status. For this reason, it can mark **each successful login to the admin account** for a check.

> [!WARNING]
> Do not match the password in a WAF rule. The WAF writes the matched value to its log, and a log must never contain passwords. (The lab already logs passwords in a different location. Exercise [M01](#m01-passwords-in-the-waf-audit-log-logging-misconfiguration) shows where.)

1. Add this WAF rule to `config/waf/custom-rules.conf`:

   ```
   SecRule REQUEST_FILENAME "@streq /rest/user/login" \
       "id:10103,phase:3,pass,log,auditlog,msg:'LAB G03: successful login to the admin account',tag:'lab-gap',severity:'WARNING',chain"
       SecRule RESPONSE_STATUS "@streq 200" "chain"
           SecRule ARGS:json.email "@streq admin@juice-sh.op" "t:lowercase"
   ```

2. Run `scripts/reload-waf.sh`.
3. Make the alert rule. Condition: Last value Is above **0**.

   ```logql
   sum(count_over_time({layer="waf", log="error"} |= "ModSecurity:" |= `[id "10103"]` [5m]))
   ```

**Sigma rule:**

```yaml
title: Lab G03 - successful admin login
logsource_loki_selection: '{layer="waf", log="error"}'
logsource: {product: modsecurity, service: purple-team-lab}
detection:
  keywords:
    - '[id "10103"]'
  condition: keywords
level: medium
```

**Reload or restart:** step 2 of the approximation.

**Verify:** do the attack. The alert rule goes to **Firing** in 1 to 2 minutes.

**False-positive check:** do the normal browsing as jim. The alert rule stays **Normal**.

**What it misses:**

- It does not know if the password is weak.
- It causes an alert at **each** admin login. For this reason, it is useful only where admin logins are rare and a person examines each one.
- It does not see the admin login by SQL injection. The baseline alert rule for SQL injection detects that login.

**Real-world equivalent:** the sign-in log of the identity provider in the SIEM (for example "privileged account sign-in without MFA"), and a breached-password check in the login procedure.

---

### G04: Forged coupon (application gap)

**Category / challenge:** Cryptographic Issues / Forged Coupon (`forgedCouponChallenge`)

**Reproduce:** a coupon is the z85 encoding of `<MMMYY>-<discount>`, for example `NOV26-99`. Make a forged coupon for the current month and apply it to your basket. The script needs Python 3.13 or newer (for `base64.z85encode`).

```bash
LOGIN=$(curl -s http://127.0.0.1:8080/rest/user/login -H 'Content-Type: application/json' \
  -d '{"email":"jim@juice-sh.op","password":"ncc-1701"}')
TOKEN=$(jq -r .authentication.token <<<"$LOGIN"); BID=$(jq -r .authentication.bid <<<"$LOGIN")
COUPON=$(python3 -c 'import base64,sys; print(base64.z85encode(sys.argv[1].encode()).decode())' "$(LC_ALL=C date -u +%b%y | tr a-z A-Z)-99")
curl -s -X PUT "http://127.0.0.1:8080/rest/basket/$BID/coupon/$(jq -rn --arg c "$COUPON" '$c|@uri')" -H "Authorization: Bearer $TOKEN"
```

The response is `{"discount":99}`. To solve the challenge, check out with the coupon (in the shop, or with `POST /rest/basket/<id>/checkout`).

**Why the WAF, the IDS and the access log cannot see it:**

- The coupon is in the URL, but z85-encoded. A forged coupon has the same format as a real coupon.
- Only the application knows which campaigns exist and their discounts.
- The 99% discount is only in the response body. The access log does not contain the response body.
- The WAF writes a WAF match for CRS 911100 "Method is not allowed by policy". But 911100 matches each PUT request, including a change of a basket quantity. For this reason, this WAF match is a false positive, not evidence of the attack.

**Security event that the application must send:** `coupon.applied {user_id, basket_id, campaign, discount, result: "accepted"|"rejected"}`. The alert rule: a discount that is larger than the largest campaign discount, or a coupon for a campaign that is not in the campaign list.

**Approximation at the proxy:** the WAF can read the JSON response and mark a coupon with a discount of **80 percent or more**. The image already gives response bodies to the WAF, but only for `text/plain`, `text/html` and `text/xml`.

1. Add these lines to `config/waf/custom-rules.conf`. The first directive adds `application/json` to the list. It does not replace the list.

   ```
   # Also buffer JSON responses so RESPONSE_BODY is available to rules.
   SecResponseBodyMimeType application/json

   SecRule REQUEST_FILENAME "@rx ^/rest/basket/[0-9]+/coupon/" \
       "id:10104,phase:4,pass,log,auditlog,msg:'LAB G04: coupon with 80 percent or more discount accepted',tag:'lab-gap',severity:'CRITICAL',chain"
       SecRule RESPONSE_BODY "@rx \"discount\"\s*:\s*(8[0-9]|9[0-9]|100)\b" "t:none"
   ```

2. Run `scripts/reload-waf.sh`.
3. Make the alert rule. Condition: Last value Is above **0**.

   ```logql
   sum(count_over_time({layer="waf", log="error"} |= "ModSecurity:" |= `[id "10104"]` [5m]))
   ```

**Sigma rule:**

```yaml
title: Lab G04 - coupon with a very high discount accepted
logsource_loki_selection: '{layer="waf", log="error"}'
logsource: {product: modsecurity, service: purple-team-lab}
detection:
  keywords:
    - '[id "10104"]'
  condition: keywords
level: high
```

**Reload or restart:** step 2 of the approximation.

**Verify:** do the attack. The alert rule goes to **Firing** in 1 to 2 minutes.

**False-positive check:** do the normal browsing (without a coupon). The alert rule stays **Normal**.

**What it misses:** forged coupons with a believable discount, for example 20 percent.

**Side effect:** the WAF now examines each JSON response. This uses more CPU. The CRS response rules (95xxxx) now examine API responses too. During the verification, the normal browsing caused no new 95xxxx WAF matches.

**Real-world equivalent:** a business-logic audit event of the shop (coupon or price-override events) in the SIEM, or a fraud rule in the payment or order system.

---

### G05: Zero-star feedback (rule gap)

**Category / challenge:** Improper Input Validation / Zero Stars (`zeroStarsChallenge`)

**Reproduce:** send a feedback message with `rating: 0`. The UI does not allow this value.

```bash
CAP=$(curl -s http://127.0.0.1:8080/rest/captcha/)
curl -s http://127.0.0.1:8080/api/Feedbacks/ -H 'Content-Type: application/json' \
  -d "$(jq -nc --argjson c "$CAP" '{captchaId:$c.captchaId, captcha:$c.answer, comment:"zero", rating:0}')"
```

**Evidence in each layer:**

- WAF: none (only the false positive 920350). The WAF parses the JSON body, but no WAF rule examines the rating.
- IDS: none.
- Access log: `POST /api/Feedbacks/` 201, the same as each feedback message. The rating is in the body, and the access log does not contain the body.
- App: none.

**Change:** the WAF parses JSON request bodies. Each field is available as `ARGS:json.<field>`, so a WAF rule can examine the rating.

1. Add this WAF rule to `config/waf/custom-rules.conf`:

   ```
   SecRule REQUEST_FILENAME "@rx ^/api/Feedbacks/?$" \
       "id:10105,phase:2,pass,log,auditlog,msg:'LAB G05: feedback rating outside 1-5',tag:'lab-gap',severity:'WARNING',chain"
       SecRule ARGS:json.rating "!@rx ^[1-5]$" "t:none"
   ```

2. Run `scripts/reload-waf.sh`.
3. Make the alert rule. Condition: Last value Is above **0**.

   ```logql
   sum(count_over_time({layer="waf", log="error"} |= "ModSecurity:" |= `[id "10105"]` [5m]))
   ```

**Sigma rule:**

```yaml
title: Lab G05 - feedback rating outside 1-5
logsource_loki_selection: '{layer="waf", log="error"}'
logsource: {product: modsecurity, service: purple-team-lab}
detection:
  keywords:
    - '[id "10105"]'
  condition: keywords
level: low
```

**Reload or restart:** step 2 of the change.

**Verify:** do the attack. The alert rule goes to **Firing** in 1 to 2 minutes.

**False-positive check:** the normal browsing sends a feedback message with 1 to 5 stars. The alert rule stays **Normal**.

**What it misses:** a rating that the shop sends in a different field or format, for example as a text value in a different endpoint.

**Real-world equivalent:** request schema validation in the API gateway (an OpenAPI schema that requires a `rating` from 1 to 5). The gateway logs each validation failure, and the SIEM makes an alert.

---

### G06: Blocked RCE DoS (rule gap)

**Category / challenge:** Insecure Deserialization / Blocked RCE DoS (`rceChallenge`)

**Reproduce:** log in first (`$TOKEN` as in G01). Then send:

```bash
curl -s http://127.0.0.1:8080/b2b/v2/orders -H 'Content-Type: application/json' -H "Authorization: Bearer $TOKEN" \
  -d '{"orderLinesData":"(function dos() { while(true); })()"}'
```

**Evidence in each layer:**

- WAF: a WAF match for CRS **934160** "Node.js DoS attack". The inbound anomaly score of the transaction is 8: 5 for 934160 (critical) and 3 for the false positive 920350 (warning). No alert rule uses the 934xxx WAF matches.
- IDS: none.
- Access log: `POST /b2b/v2/orders` 500.
- App: `Error: Infinite loop detected - reached max iterations`, with a stack trace.

**Change:** make an alert rule on the CRS rules for generic application attacks (934xxx: Node.js, Ruby, Perl and other code injection).

**Alert query.** Condition: Last value Is above **0**.

```logql
sum(count_over_time({layer="waf", log="error"} |= "ModSecurity:" |~ `\[id "934[0-9]+"\]` [5m]))
```

**Sigma rule:**

```yaml
title: Lab G06 - CRS generic application attack (934xxx)
logsource_loki_selection: '{layer="waf", log="error"}'
logsource: {product: modsecurity, service: purple-team-lab}
detection:
  keywords:
    - '[id "934'
  condition: keywords
level: high
```

**Reload or restart:** not necessary.

**Verify:** do the attack. The alert rule goes to **Firing** in 1 to 2 minutes.

**False-positive check:** do the normal browsing. The alert rule stays **Normal**.

**What it misses:** code injection that the 934xxx WAF rules at paranoia level 1 do not recognize, for example obfuscated or encoded code. The alert rule also fires on other attacks in the 934 range, for example SSRF (934110, 934120). Read the `msg` of the WAF match before you start an investigation.

**Real-world equivalent:** a SIEM rule on WAF matches, grouped by CRS rule family. The baseline alert rules for SQL injection and XSS use the same method.

---

### G07: security.txt read (rule gap)

**Category / challenge:** Miscellaneous / Security Policy (`securityPolicyChallenge`)

**Reproduce:**

```bash
curl -s http://127.0.0.1:8080/.well-known/security.txt
```

**Evidence in each layer:** only in the access log: `GET /.well-known/security.txt` 200.

**Change:** a request for `security.txt` is legitimate: the file is there for people to read. But it is also a frequent first step of reconnaissance. A **low-severity** alert rule gives context: when a real attack comes after it, the SOC sees where the attack started.

**Alert query.** Condition: Last value Is above **0**.

```logql
sum(count_over_time({layer="access"} | json | uri=~`/(\.well-known/)?security\.txt` [5m]))
```

**Sigma rule:**

```yaml
title: Lab G07 - security.txt read
logsource_loki_selection: '{layer="access"}'
loki_parser: json
logsource: {category: webserver, product: purple-team-lab}
detection:
  selection:
    uri|re: '^/(\.well-known/)?security\.txt$'
  condition: selection
level: informational
```

**Reload or restart:** not necessary.

**Verify:** send the request. The alert rule goes to **Firing** in 1 to 2 minutes.

**False-positive check:** the normal browsing does not request `security.txt`. The alert rule stays **Normal**. Security researchers cause this alert. For this reason, its level is informational.

**What it misses:** a LogQL regex must match the full value. For this reason, `/security.txt?x=1` does not match. Variants with a different letter case or with percent encoding do not match either (see "What it misses" in [G08](#g08-exposed-metrics-rule-gap)).

**Real-world equivalent:** a low-severity "reconnaissance" rule in the SIEM on web server or CDN logs. The SOC uses it for correlation. It does not send a notification to a person.

---

### G08: Exposed metrics (rule gap)

**Category / challenge:** Observability Failures / Exposed Metrics (`exposedMetricsChallenge`)

**Reproduce:**

```bash
curl -s http://127.0.0.1:8080/metrics
```

**Evidence in each layer:** only in the access log: `GET /metrics` 200. The access log does not contain the response (Prometheus metrics about the server).

**Change:** a monitoring endpoint must not be available through the public entry point. Make an alert rule for each request to it.

**Alert query.** Condition: Last value Is above **0**.

```logql
sum(count_over_time({layer="access"} | json | uri=~`/metrics(\?.*)?` [5m]))
```

**Sigma rule:**

```yaml
title: Lab G08 - metrics endpoint read through the public entry point
logsource_loki_selection: '{layer="access"}'
loki_parser: json
logsource: {category: webserver, product: purple-team-lab}
detection:
  selection:
    uri|re: '^/metrics(\?.*)?$'
  condition: selection
level: medium
```

**Reload or restart:** not necessary.

**Verify:** send the request. The alert rule goes to **Firing** in 1 to 2 minutes.

**False-positive check:** the normal browsing does not request `/metrics`. The alert rule stays **Normal**.

**What it misses:** the access log contains the URI as the client sent it, before decoding. By default, Express (the Juice Shop server) ignores the letter case of paths. For these two reasons, `/Metrics` or `/%6detrics` can open the same endpoint, but the regex does not match them. _We did not test these variants in the lab._ G10, G11 and G12 have the same limit.

**Improve it:**

- For the letter case, add `(?i)` to the regex.
- For the encoding, log the decoded path (`$uri`) as an additional field (see [Add a log field](how-to/add-log-field.md)). Then match on that field.

**Real-world equivalent:** a SIEM rule on the load balancer or API gateway log, for internal paths (`/metrics`, `/actuator`, `/debug`) that receive requests from outside. The fix: make these paths available on an internal port only.

---

### G09: Unhandled server errors (rule gap)

**Category / challenge:** Security Misconfiguration / Error Handling (`errorHandlingChallenge`)

**Reproduce:**

```bash
curl -s http://127.0.0.1:8080/rest/qwertz
```

**Evidence in each layer:**

- WAF: none.
- IDS: none.
- Access log: `GET /rest/qwertz` 500.
- App: `Error: Unexpected path: /rest/qwertz`, with a full stack trace. The shop sends the stack trace to the client too.

**Change:** make an alert rule on server errors. Attackers cause errors to learn about the software. Also, errors often come after an injection attempt.

**Alert query.** Condition: Last value Is above **0**.

```logql
sum(count_over_time({layer="access"} | json | status >= 500 [5m]))
```

**Sigma rule:**

```yaml
title: Lab G09 - server error returned to a client
logsource_loki_selection: '{layer="access"}'
loki_parser: json
logsource: {category: webserver, product: purple-team-lab}
detection:
  selection:
    status|gte: 500
  condition: selection
level: low
```

**Reload or restart:** not necessary.

**Verify:** send the request. The alert rule goes to **Firing** in 1 to 2 minutes. The G06 attack (status 500) also causes this alert.

**False-positive check:** do the normal browsing. The alert rule stays **Normal**. A frequent false positive is a checkout with the **wallet** when the wallet does not have enough money. In this Juice Shop version, the response to that checkout has the status 500. In production, set a higher threshold (for example more than 5 for each minute) or group by path.

**What it misses:** errors that the application sends with a status lower than 500, for example status 200 with an error message in the body.

**Real-world equivalent:** an error-rate alert in the APM or log platform (5xx rate for each endpoint). It goes to the operations team and to the SOC.

---

### G10: Hidden path requested (rule gap)

**Category / challenge:** Security through Obscurity / Privacy Policy Inspection (`privacyPolicyProofChallenge`)

**Reproduce:** the privacy policy page contains the path in its markup. Request the path:

```bash
curl -s http://127.0.0.1:8080/we/may/also/instruct/you/to/refuse/all/reasonably/necessary/responsibility
```

**Evidence in each layer:** only in the access log: the request for the hidden path (status 404 in this version).

**Change:** no link goes to this path, so it is a **honeytoken**: a normal user never requests it. A request shows that a person reads the source code of the page.

**Alert query.** Condition: Last value Is above **0**.

```logql
sum(count_over_time({layer="access"} | json | uri=~`/we/may/also/instruct/you/to/refuse/all/reasonably/necessary/responsibility.*` [5m]))
```

**Sigma rule:**

```yaml
title: Lab G10 - hidden privacy-policy path requested
logsource_loki_selection: '{layer="access"}'
loki_parser: json
logsource: {category: webserver, product: purple-team-lab}
detection:
  selection:
    uri|startswith: '/we/may/also/instruct/you/to/refuse/all/reasonably/necessary/responsibility'
  condition: selection
level: medium
```

**Reload or restart:** not necessary.

**Verify:** send the request. The alert rule goes to **Firing** in 1 to 2 minutes.

**False-positive check:** the normal browsing does not request the path. The alert rule stays **Normal**.

**What it misses:** variants of the path with a different letter case or with percent encoding (see "What it misses" in [G08](#g08-exposed-metrics-rule-gap)).

**Real-world equivalent:** honeytokens and canary URLs: paths, credentials or documents that a team makes only as traps. When a person uses one, the SIEM makes a high-confidence alert.

---

### G11: Confidential document download (rule gap)

**Category / challenge:** Sensitive Data Exposure / Confidential Document (`directoryListingChallenge`)

**Reproduce:**

```bash
curl -s http://127.0.0.1:8080/ftp/
curl -s http://127.0.0.1:8080/ftp/acquisitions.md
```

**Evidence in each layer:** only in the access log: `GET /ftp/` and `GET /ftp/acquisitions.md`, both with status 200.

**Change:** the shop front end links to only one type of file in `/ftp`: the order confirmation PDF (`/ftp/order_<id>.pdf`) after a checkout. All other requests to `/ftp`, including the directory listing, are suspicious.

**Alert query.** Condition: Last value Is above **0**.

```logql
sum(count_over_time({layer="access"} | json | uri=~`/ftp(/.*)?` | uri!~`/ftp/order_[0-9a-f-]+\.pdf` [5m]))
```

**Sigma rule:**

```yaml
title: Lab G11 - non-public file under /ftp
logsource_loki_selection: '{layer="access"}'
loki_parser: json
logsource: {category: webserver, product: purple-team-lab}
detection:
  selection:
    uri|re: '^/ftp(/.*)?$'
  filter_order_pdf:
    uri|re: '^/ftp/order_[0-9a-f-]+\.pdf$'
  condition: selection and not filter_order_pdf
level: high
```

**Reload or restart:** not necessary.

**Verify:** send the requests. The alert rule goes to **Firing** in 1 to 2 minutes.

**False-positive check:** do the normal browsing, with the checkout and the order confirmation PDF. The alert rule stays **Normal**.

**What it misses:** variants with a different letter case or with percent encoding, for example `/FTP/acquisitions.md` or `/ftp/acquisitions%2emd` (see "What it misses" in [G08](#g08-exposed-metrics-rule-gap)).

**Real-world equivalent:** data-access monitoring on file shares or object storage (for example the access logs of a storage bucket), with an allowlist of public objects, and a SIEM rule for all other objects.

---

### G12: Open redirect allowlist bypass (rule gap)

**Category / challenge:** Unvalidated Redirects / Allowlist Bypass (`redirectChallenge`)

**Reproduce:**

```bash
curl -s -o /dev/null -w '%{http_code} %{redirect_url}\n' \
  'http://127.0.0.1:8080/redirect?to=https://example.org/?pwned=https://github.com/juice-shop/juice-shop'
```

**Evidence in each layer:** only in the access log: the full `to=` redirect URL and the status 302.

**Change:** Juice Shop accepts each redirect URL that *contains* an allowed URL. The shop itself uses only eight exact redirect URLs (in the side menu and on the payment pages of the front end). Make an alert rule for each `/redirect` with a `to=` URL that is not exactly one of these eight URLs.

**Alert query.** Condition: Last value Is above **0**.

```logql
sum(count_over_time({layer="access"} | json | uri=~`/redirect\?.*` | uri!~`/redirect\?to=(https://github\.com/juice-shop/juice-shop|https://blockchain\.info/address/1AbKfgvw9psQ41NbLi8kufDQTezwG8DRZm|https://explorer\.dash\.org/address/Xr556RzuwX6hg5EGpkybbv5RanJoZN17kW|https://etherscan\.io/address/0x0f933ab9fcaaa782d0279c300d73750e1311eae6|http://shop\.spreadshirt\.com/juiceshop|http://shop\.spreadshirt\.de/juiceshop|https://www\.stickeryou\.com/products/owasp-juice-shop/794|http://leanpub\.com/juice-shop)` [5m]))
```

**Sigma rule:**

```yaml
title: Lab G12 - redirect to a target outside the allowlist
logsource_loki_selection: '{layer="access"}'
loki_parser: json
logsource: {category: webserver, product: purple-team-lab}
detection:
  selection:
    uri|startswith: '/redirect\?'
  filter_allowlist:
    uri:
      - '/redirect\?to=https://github.com/juice-shop/juice-shop'
      - '/redirect\?to=https://blockchain.info/address/1AbKfgvw9psQ41NbLi8kufDQTezwG8DRZm'
      - '/redirect\?to=https://explorer.dash.org/address/Xr556RzuwX6hg5EGpkybbv5RanJoZN17kW'
      - '/redirect\?to=https://etherscan.io/address/0x0f933ab9fcaaa782d0279c300d73750e1311eae6'
      - '/redirect\?to=http://shop.spreadshirt.com/juiceshop'
      - '/redirect\?to=http://shop.spreadshirt.de/juiceshop'
      - '/redirect\?to=https://www.stickeryou.com/products/owasp-juice-shop/794'
      - '/redirect\?to=http://leanpub.com/juice-shop'
  condition: selection and not filter_allowlist
level: medium
```

In Sigma, `?` is a wildcard for one character. For this reason, the Sigma rule escapes each `?` as `\?`.

**Reload or restart:** not necessary.

**Verify:** send the request. The alert rule goes to **Firing** in 1 to 2 minutes.

**False-positive check:** do the normal browsing, with the GitHub link and the merchandise links in the side menu. The alert rule stays **Normal**. A percent-encoded `to=` value of an allowed URL causes a false positive.

**What it misses:** a `/redirect` path with a different letter case does not cause the alert (see "What it misses" in [G08](#g08-exposed-metrics-rule-gap)).

**Real-world equivalent:** a SIEM rule on proxy or CDN logs, for redirect endpoints with a redirect URL that is not on the approved list. The fix: the application must compare redirect URLs exactly.

---

### G13: Unsigned JWT (rule gap)

**Category / challenge:** Vulnerable Components / Unsigned JWT (`jwtUnsignedChallenge`)

**Reproduce:** make a token with `"alg":"none"` and no signature, for the user `jwtn3d@juice-sh.op`:

```bash
b64url() { base64 | tr -d '=\n' | tr '/+' '_-'; }
JWT="$(printf '{"typ":"JWT","alg":"none"}' | b64url).$(printf '{"status":"success","data":{"id":99,"email":"jwtn3d@juice-sh.op"},"iat":%s}' "$(date +%s)" | b64url)."
curl -s http://127.0.0.1:8080/rest/user/whoami -H "Authorization: Bearer $JWT"
```

**Evidence in each layer:**

- WAF: a WAF match for CRS 932260 "Remote Command Execution", only because the path contains `whoami`. It matches each `/rest/user/whoami` request, so it is a false positive and not evidence of the attack.
- IDS: none.
- Access log: `GET /rest/user/whoami` 200. The access log does not contain the `Authorization` header, and it must not: the header contains credentials. (The audit log does contain it. See [M01](#m01-passwords-in-the-waf-audit-log-logging-misconfiguration).)
- App: none.

**Change:** the WAF sees the `Authorization` header. A token without a signature (`header.payload.` with no text after the last dot) is never legitimate.

1. Add this WAF rule to `config/waf/custom-rules.conf`:

   ```
   SecRule REQUEST_HEADERS:Authorization "@rx (?i)^bearer\s+[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.?$" \
       "id:10113,phase:1,pass,log,auditlog,msg:'LAB G13: JWT without signature',tag:'lab-gap',severity:'CRITICAL'"
   ```

2. WAF rule 10113 does not see a token with `"alg":"none"` and a dummy signature. Old or incorrectly configured JWT libraries accept such a token. Add a second WAF rule. It decodes the token header and examines the algorithm:

   ```
   SecRule REQUEST_HEADERS:Authorization "@rx (?i)^bearer\s+([A-Za-z0-9_-]+)\." \
       "id:10114,phase:1,pass,log,auditlog,capture,msg:'LAB G13: JWT header with alg none',tag:'lab-gap',severity:'CRITICAL',chain"
       SecRule TX:1 "@rx \"alg\"\s*:\s*\"none\"" "t:none,t:base64DecodeExt,t:lowercase"
   ```

   `base64DecodeExt` ignores characters that are not standard base64, so it decodes most base64url headers correctly. A header that contains `-` or `_` can decode incorrectly. _We verified WAF rule 10113 in the lab. We did not verify WAF rule 10114._

3. Run `scripts/reload-waf.sh`.
4. Make the alert rule. Condition: Last value Is above **0**.

   ```logql
   sum(count_over_time({layer="waf", log="error"} |= "ModSecurity:" |~ `\[id "1011[34]"\]` [5m]))
   ```

**Sigma rule:**

```yaml
title: Lab G13 - JWT without signature or with alg none
logsource_loki_selection: '{layer="waf", log="error"}'
logsource: {product: modsecurity, service: purple-team-lab}
detection:
  keywords:
    - '[id "10113"]'
    - '[id "10114"]'
  condition: keywords
level: critical
```

**Reload or restart:** step 3 of the change.

**Verify:** do the attack. The alert rule goes to **Firing** in 1 to 2 minutes.

**False-positive check:** do the normal browsing. All tokens of the normal browsing have a signature. The alert rule stays **Normal**.

**What it misses:**

- A token with `alg: none` and a dummy signature, if WAF rule 10114 does not work (we did not verify it).
- A token that the client sends in a cookie or a query parameter, not in the `Authorization` header.

**Side effect:** WAF rules 10113 and 10114 use `log`. For this reason, the error log contains the full matched token. The server accepts this unsigned token as a credential. ModSecurity v3 cannot hide the matched data (see [M01](#m01-passwords-in-the-waf-audit-log-logging-misconfiguration)).

**Real-world equivalent:** JWT validation in the API gateway. The gateway refuses `alg: none` and logs each refusal to the SIEM. The real fix: a JWT library that accepts only the expected algorithm.

---

### G14: Successful XXE file disclosure (rule gap)

**Category / challenge:** XXE / XXE Data Access (`xxeFileDisclosureChallenge`)

**Reproduce:** upload an XML file with an entity that reads `/etc/passwd`:

```bash
mkdir -p scratch     # ignored by git
cat > scratch/xxe.xml <<'XML'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<foo>&xxe;</foo>
XML
curl -s -F 'file=@scratch/xxe.xml;type=application/xml' http://127.0.0.1:8080/file-upload
```

The response (status 410) contains the content of `/etc/passwd`.

**Evidence in each layer:**

- WAF: none. At paranoia level 1, the CRS does not examine the content of uploaded files.
- IDS: three IDS alerts on the request (the *attempt*):
  - 2018056 `ET WEB_SERVER Possible XXE SYSTEM ENTITY in POST BODY.`
  - 2025877 `ET WEB_SPECIFIC_APPS XML External Entity Information Disclosure`
  - 2066044 `ET HUNTING XML External Entity Injection Inbound M1`

  One IDS alert on the response (the *result*):
  - 2002034 `ET ATTACK_RESPONSE Possible /etc/passwd via HTTP (linux style)`

  All four IDS alerts have the same `flow_id` (one TCP connection).
- Access log: `POST /file-upload` 410.
- App: `Error: B2B customer complaints via file upload have been deprecated ...`, with the XML payload.

**Change:** make an alert rule that fires only when an XXE **attempt** and a **file leak** occur in the same connection. This is the difference between "a person tried XXE" and "a person used XXE to read a file from the server". The alert rule needs two queries and a Math expression.

1. Set **Advanced options** to on. The simple editor accepts only one query.

   > [!NOTE]
   > With Advanced options on, Grafana shows query **A**, the Reduce expression **B** and the Threshold expression **C**. Delete B and C first. Then the names B and C are available for your query and your Math expression.

2. Delete the Reduce expression (**B**).
3. Delete the Threshold expression (**C**).
4. Type this query in query **A** (attempts for each connection):

   ```logql
   sum by (flow_id) (count_over_time({layer="ids", event_type="alert"} | json | alert_signature_id=~`2018056|2025877|2066044` [5m]))
   ```

5. Select **Add query**.
6. Make sure that the name of the new query is **B**. If it is not, change the name to **B**.
7. Type this query in query **B** (leaks for each connection):

   ```logql
   sum by (flow_id) (count_over_time({layer="ids", event_type="alert"} | json | alert_signature_id="2002034" [5m]))
   ```

   > [!NOTE]
   > A Math condition needs one value for each series. A range query gives a time series, and Grafana shows an error. The baseline alert rules use the Instant type too (`queryType: instant`).

8. Set queries **A** and **B** to the query type **Instant**.
9. Add a **Math** expression with the name **C**.
10. Type `($A > 0) && ($B > 0)` in expression **C**.
11. Set **C** as the alert condition.

_We did not test the names that Grafana gives to new queries and expressions in this order._

Grafana joins A and B by their `flow_id` label, so the alert rule has one alert instance for each connection with a leak.

**Sigma rule** (correlation, type "temporal", grouped by connection):

```yaml
title: Lab G14 - XXE attempt
name: lab_g14_xxe_attempt
logsource_loki_selection: '{layer="ids", event_type="alert"}'
loki_parser: json
logsource: {product: suricata, service: purple-team-lab}
detection:
  selection:
    alert_signature_id: [2018056, 2025877, 2066044]
  condition: selection
---
title: Lab G14 - /etc/passwd in a response
name: lab_g14_passwd_leak
logsource_loki_selection: '{layer="ids", event_type="alert"}'
loki_parser: json
logsource: {product: suricata, service: purple-team-lab}
detection:
  selection:
    alert_signature_id: 2002034
  condition: selection
---
title: Lab G14 - successful XXE file disclosure
correlation:
  type: temporal
  rules: [lab_g14_xxe_attempt, lab_g14_passwd_leak]
  group-by: [flow_id]
  timespan: 5m
level: critical
```

**Reload or restart:** not necessary.

**Verify:**

1. Do the attack. The alert rule goes to **Firing** in 1 to 2 minutes. Its label `flow_id` identifies the connection with the leak.
2. Do an XXE attack on a file that does not exist (`file:///lab/does-not-exist`). The IDS writes the attempt IDS alerts, but the alert rule does not go to **Firing** for that connection.

We did the two checks in the same 5-minute window.

**False-positive check:** do the normal browsing. The alert rule stays **Normal**.

**What it misses:**

- A leak of a file other than `/etc/passwd`. IDS rule 2002034 matches only the content of `/etc/passwd`.
- Out-of-band XXE, where the data leaves the server on a different connection.
- Encrypted (HTTPS) traffic. The IDS cannot examine it.

**Real-world equivalent:** correlation in the SIEM between an inbound attack event (IDS or WAF) and an outbound data-leak event (DLP or `ATTACK_RESPONSE` signatures) in the same session. This changes many low-value "attempt" alerts into a small number of high-value "success" alerts.

---

### M01: Passwords in the WAF audit log (logging misconfiguration)

This entry is not a gap. It is a **misconfiguration in the telemetry of the lab**. We made this misconfiguration as an exercise: you find it and fix it. Security logging collects much data. Incorrectly configured logging is a frequent cause of credential leaks.

> _We did not verify M01 (the log content and the fixes) in the lab._ We found the cause in the configuration files of the lab.

**Find it yourself first.** Log in to the shop one time. Then search Loki for your password and for your session token. Where are they, and why?

<details>
<summary>Walkthrough</summary>

**Reproduce:**

> [!NOTE]
> If you removed CRS rule 920350 (see [Tune a false positive](how-to/add-waf-rule.md#5-tune-a-false-positive)), the WAF does not audit a successful login. Step 4 then shows no results. Step 2 sends a failed login, and the WAF audits each 401 response. Step 3 uses the test marker of WAF rule 10001, so it works after all false-positive tuning.

1. Log in. The command keeps the session token (`authentication.token`) in `TOKEN`. It shows the last 20 characters of the token. These characters are part of the signature, so they are different for each token. (The first characters are the token header, which is the same for all tokens.)

   ```bash
   TOKEN=$(curl -s http://127.0.0.1:8080/rest/user/login -H 'Content-Type: application/json' \
     -d '{"email":"jim@juice-sh.op","password":"ncc-1701"}' | jq -r .authentication.token)
   printf '%s\n' "$TOKEN" | tail -c 21
   ```

2. Send one failed login:

   ```bash
   curl -s -o /dev/null http://127.0.0.1:8080/rest/user/login -H 'Content-Type: application/json' \
     -d '{"email":"jim@juice-sh.op","password":"wrong-password"}'
   ```

> [!NOTE]
> The audit log does not contain response bodies. For this reason, the login response with the token is not in the audit log. A request that sends the token is in it.

3. Send one request with the token and the test marker `lab-waf-test`. WAF rule 10001 matches the marker, so the WAF audits the request with its headers.

   ```bash
   curl -s -o /dev/null 'http://127.0.0.1:8080/rest/products/search?q=lab-waf-test' -H "Authorization: Bearer $TOKEN"
   ```

4. In Grafana **Explore**, run:

   ```logql
   {layer="waf", log="audit"} |= "ncc-1701"
   ```

   Loki and `data/logs/waf/audit.log` contain the login request, **with the password in clear text**. If you removed 920350, this query shows no results.
5. Search for the incorrect password, `wrong-password`. The failed login is in the audit log, with the password in clear text.
6. Search for the 20 characters that step 1 shows:

   ```logql
   {layer="waf", log="audit"} |= "<the 20 characters from step 1>"
   ```

   The result is the request of step 3. In the browser, each request of the shop after the login has the token in the `Authorization` header. It also has the token in the `token` cookie. The audit log contains these headers for each audited request.

**Why it occurs.** These settings work together:

1. `MODSEC_AUDIT_LOG_PARTS: ABCFHZ` in `compose.yaml`. Part **B** is the request headers (with `Authorization` and `Cookie`). Part **C** is the request body (with the password).
2. `MODSEC_AUDIT_ENGINE: RelevantOnly` writes a transaction to the audit log when a WAF rule matched.
3. `RelevantOnly` writes a transaction when its response status is "relevant" too. In the ModSecurity recommended configuration, "relevant" is each 5xx status and each 4xx status except 404 (`SecAuditLogRelevantStatus "^(?:5|4(?!04))"`). For this reason, the WAF audits a **failed login (401)** with its body. To see the value in this image, run `docker compose exec waf grep -R SecAuditLogRelevantStatus /etc/modsecurity.d/`.
4. CRS rule 920350 matches **each** request to `127.0.0.1` (see the [false positives](coverage-guide.md#coverage-matrix)). For this reason, each transaction is "relevant", including each successful login.

If you remove rule 920350, fewer requests go into the audit log. But the leak does not stop. The WAF continues to audit failed logins (item 3), and each request that matches a different WAF rule.

**Find more secrets.** Find the other locations of secrets:

- **Other endpoints with secrets in the body:** registration (`POST /api/Users`, password), security answers (`POST /api/SecurityAnswers`), password reset (`POST /rest/user/reset-password`, answer and new password) and saved cards (`POST /api/Cards`, card number). Search for each endpoint in the audit log.
- **Secrets in the URL:** examine how the shop sends a password change. If the secrets are in the query string, the **access log** (`$request_uri`) contains them. The audit log contains them in the request URI. A removal of part C or part B does not help here. _We did not check in the libmodsecurity source that the JSON audit log writes the URI without part B._
- **Matched data in the error log:** when a CRS rule matches a password field, the WAF writes the matched value to the error log (`... found within ARGS:json.password: <value>`) and to part H of the audit entry. Search with `{layer="waf", log="error"} |= "json.password"`.

**Fix options.** libmodsecurity v3, the engine in this image, does not have the `sanitise*` actions of ModSecurity v2. Those actions hide single fields. In v3, you must select which parts to remove:

- **A. Stop logging request bodies for all requests.**
  1. Remove `C` from `MODSEC_AUDIT_LOG_PARTS` in `compose.yaml`.
  2. Run `docker compose up -d`. This recreates `waf`, and then `ids`, which uses the network of `waf`.

  This is simple. But you lose the body as evidence for all investigations, including SQL injection in JSON bodies. The tokens in part B stay.
- **B. Remove the body only for endpoints with secrets** (recommended for bodies).
  1. Add this WAF rule to `config/waf/custom-rules.conf`:

     ```
     SecRule REQUEST_FILENAME "@rx ^/(rest/user/(login|reset-password)|api/(Users|SecurityAnswers|Cards)(/.*)?)$" \
         "id:10201,phase:1,pass,nolog,ctl:auditLogParts=-C"
     ```

  2. Run `scripts/reload-waf.sh`.

  The WAF continues to audit the transaction (time, client, headers, WAF matches), but without the body. WAF rule 10201 does not remove the tokens in part B, the secrets in the URL, or the matched values in the error log.
- **C. Hide the secrets in the log pipeline** (necessary for the tokens).
  1. In `config/alloy/config.alloy`, the WAF audit and error streams go from `loki.source.file "proxy"` directly to `loki.write`. Add a `loki.process` block between them.
  2. In that block, add `stage.replace` stages that hide the `Authorization` value, the `token` cookie and the `password` fields.
  3. Send the output of `loki.source.file "proxy"` to the new block.

  This protects Loki. The raw files in `data/logs/waf` continue to contain the secrets.
- **D. Remove part B** (`ABCFHZ` → `ACFHZ`). This removes the tokens from the audit log. But you lose all request headers, for example `User-Agent` and `Content-Type`. Investigations need these headers.

A good result uses B and C together. Also fix the access log for secrets in the URL. For example, use an nginx `map` that logs `$uri` in place of `$request_uri` for the password change path.

**Remove the data that the lab already collected.** A configuration fix does not remove old entries. Run `scripts/reset.sh`. It deletes `data/loki`, `data/logs` and `data/alloy`. In production, this step is the most difficult. Copies of the logs are in backups and in the SIEM. You must also rotate the leaked credentials: change the passwords and revoke the tokens.

**Verify:**

1. Log in again with the command of Reproduce step 1. It shows the last 20 characters of the new token.
2. Send one failed login with the command of Reproduce step 2. The WAF audits a 401 response, even after you remove 920350.
3. Send one request with the new token, with the command of Reproduce step 3.
4. In Explore, run `{layer="waf", log="audit"} |= "ncc-1701"`. The query shows no results for the new requests.
5. Run `{layer="waf", log="audit"} |= "wrong-password"`. The query shows no results for the new requests.
6. Run `{layer="waf", log="audit"} |= "/rest/user/login"`. It shows the transaction of the failed login.
7. If you used fix C: search for the 20 characters from step 1. Loki shows no results.

</details>

**Real-world equivalent:** the "never log" list of the OWASP Logging Cheat Sheet (passwords, session tokens, card data). WAFs and API gateways with full-body audit logging often leak credentials into the SIEM. Logs that contain secrets can be a GDPR or PCI DSS finding too.
