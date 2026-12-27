# Add a log field or log source

A **telemetry gap** is an attack that you cannot see in the logs, because no log contains the necessary data. In real environments, many gaps are telemetry gaps.
This lab has no telemetry gap: you can close each rule gap with the data that the lab already collects (see the [coverage guide](../coverage-guide.md#path-to-full-coverage)). The application gaps need data that only the application has. For example, G01 works for many users only if the access log also contains the user ID.

You can add data in two ways:

- **A. Add a field to the access log.** Use this for data that nginx has about the request or the response: headers, cookies, times, upstream status.
- **B. Change the Alloy pipeline.** Use this to collect a new log file, or to make a Loki label from a field in an existing log.

## Log flow

```
nginx access log  ─┐
WAF error/audit   ─┤  data/logs/...  ──►  Alloy (config/alloy/config.alloy)  ──►  Loki  ──►  Grafana
Suricata eve.json ─┘                       ▲
Juice Shop stdout ──── Docker socket ──────┘
```

## A. Add a field to the access log

The access log format is `log_format lab_json` in `config/nginx/default.conf.template`.
This example adds the `Referer` header as a new field with the name `referer`.

> [!CAUTION]
> Do not remove `escape=json` from the `log_format` line. Without it, a value with a quote character makes the JSON line not valid.

1. Open `config/nginx/default.conf.template`.
2. Find the last field line of `log_format lab_json`.
3. Add a comma before the closing `'` of that line. For example, `'"content_type":"$content_type"'` becomes `'"content_type":"$content_type",'`. A comma after the `'` causes an nginx syntax error.
4. Add the new field after that line:

   ```nginx
           '"content_type":"$content_type",'
           '"referer":"$http_referer"'
       '}';
   ```

   You can use all nginx variables. For example: `$http_<header_name>` for a request header (lower case, `_` in place of `-`), `$cookie_<name>` for a cookie, or `$upstream_status`.

5. Restart the proxy. nginx makes its configuration from the template only at start.

   ```bash
   docker compose restart waf
   ```

   Compose then restarts the IDS too, because the IDS uses the network namespace of the proxy (`depends_on` with `restart: true` in `compose.yaml`).
6. Run `docker compose ps`. The STATUS time of `ids` must be equal to or shorter than the STATUS time of `waf` (for example `Up 20 seconds`). If it is longer, run `docker compose restart ids`.
7. If nginx does not start, run `docker compose logs waf` to see the configuration error.
8. Send a request with a `Referer` header:

   ```bash
   curl -s -o /dev/null -H 'Referer: http://lab.example/test' http://127.0.0.1:8080/
   ```

9. Make sure that the file contains the new field:

   ```bash
   tail -n 1 data/logs/nginx/access.log | jq .referer
   ```

10. Make sure that Loki contains the new field. In Grafana **Explore**, run:

    ```logql
    {layer="access"} | json | referer != ""
    ```

    The `json` parser makes a filter field from each JSON field. For this reason, a new access log field needs no change in Alloy.

## B. Change the Alloy pipeline

The pipeline is in `config/alloy/config.alloy`. These are the frequent changes:

- **Collect a new file.**
  - Alloy reads `data/logs/` as `/var/log/lab/`, read-only. For this reason, the container that writes the file must write it into a folder that is bind-mounted in `data/logs/`. For example, the `waf` container writes `/var/log/lab/nginx/` into `data/logs/nginx/`.
  - Give each new file its own `layer` value. If the new file also had `layer = "access"`, all alert rules on the access log (`{layer="access"}`) would also read its lines.
  - Example: you configure nginx to write a second log, `nginx/upstream.log`. Add a target to the `local.file_match "proxy"` block:

    ```alloy
    {"__path__" = "/var/log/lab/nginx/upstream.log", "layer" = "upstream"},
    ```

- **Make a label from a field.**

  > [!CAUTION]
  > Make labels only from fields with a small, fixed set of values, for example an HTTP method or an event type. Do not make labels from IP addresses, URLs or IDs. Each different value makes a new Loki stream, and Loki becomes slow.

  Use `stage.json` and `stage.labels`. The `loki.process "ids"` block does this for `event_type`.

- **Remove noise.** Use `stage.drop`. The IDS pipeline does this for `stats` events.

To make the change active:

1. Restart Alloy:

   ```bash
   docker compose restart alloy
   ```

2. Show the last log lines of Alloy:

   ```bash
   docker compose logs --tail 20 alloy
   ```

   If the configuration has a syntax error, Alloy stops and shows the line number in its log.
   Alloy keeps the read position of each file in `data/alloy`, so a restart does not send old lines again.
3. In Grafana **Explore**, query the new label, for example `{layer="upstream"}`.

## Real-world equivalent

In production, the same two changes are:

- Change the log format of the load balancer, API gateway or ingress controller.
- Change the parser or forwarder configuration (Fluent Bit, Vector, Logstash, a SIEM connector).

Ask for the necessary fields early. You cannot search a field that no log contains.
