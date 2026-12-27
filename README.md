# Purple Team Lab

A small Docker lab on your laptop. You use it to learn the attack side and the defence side of web application security.
You attack a vulnerable web shop (OWASP Juice Shop) with tools on your Mac. Then you examine Grafana to find which security layers saw the attack. Then you close the gaps.

```
  your Mac  ──► 127.0.0.1:8080 ──► nginx + ModSecurity WAF ──► Juice Shop
  (browser,                          │ (detection only,          (no published port,
   Burp, ZAP,                        │  never blocks)             no internet access)
   sqlmap)                     Suricata IDS (sees all traffic to the proxy)
                                     │
                                     ▼
            127.0.0.1:3000 ──► Grafana ◄── Loki ◄── Alloy (collects WAF, access, IDS and app logs)
```

## Supported platform

- **macOS on Apple Silicon with Docker Desktop.** This is the only supported host.
- We did **not test** other platforms (Intel Macs, Linux, Windows). On Linux, the bind-mounted `data/` folders can cause permission errors. Grafana runs as UID 472, Loki runs as UID 10001, and Docker makes missing folders as root.
- The lab networks use `172.30.1.0/24`, `172.30.2.0/24` and `172.30.3.0/24`. If your VPN or office network uses `172.30.0.0/16`:
  1. Change the subnets at the top and at the bottom of `compose.yaml`.
  2. Run `docker compose down && docker compose up -d`.

## Prerequisites

- Docker Desktop for Mac (Apple Silicon), running.
- Memory: approximately 2 to 3 GB of free memory for the lab (estimate, not measured).
- Internet access at the first start. The lab downloads the images and the ET Open IDS rules.
- Attack tools on the Mac. A browser is enough to start. Burp, ZAP and sqlmap are optional.
- Command-line tools for the procedures: `curl` and `jq`. G04 needs Python 3.13 or newer. The Sigma CLI needs Homebrew and `uv` (see [Write Sigma rules](docs/how-to/sigma.md)).

## Start and stop

In the root folder of the repository:

```bash
docker compose up -d
docker compose down
```

The lab does not build images. The first start downloads the images and the ET Open rules. This takes several minutes (it depends on your network). The WAF starts approximately 1 minute after Juice Shop, when Juice Shop is healthy.

To make sure that all services run:

```bash
docker compose ps
```

All six services must show `Up`. `juice-shop` and `waf` must also show `(healthy)`.

## Addresses

| Service | Address | Notes |
|---|---|---|
| Target (Juice Shop, through the WAF) | <http://127.0.0.1:8080> | Score board: <http://127.0.0.1:8080/#/score-board> |
| Dashboard (Grafana) | <http://127.0.0.1:3000> | First login: `admin` / `admin`. Grafana then asks for a new password. Open **Dashboards > Baseline > Purple Team Lab - Baseline**. |

The two addresses are on `127.0.0.1` only. Other computers on your network cannot connect to the lab.
Use `http://127.0.0.1:8080` as the target of your attack tools. There is no other access to Juice Shop.

Each request to `127.0.0.1` causes a WAF match of CRS rule 920350 ("Host header is a numeric IP address"). This false positive is expected. One of the first exercises is to tune it (see [Tune a false positive](docs/how-to/add-waf-rule.md#5-tune-a-false-positive)).

## What the lab detects

The lab has a **baseline with gaps**. We made these gaps for the exercises. The baseline detects attacks with clear signatures, for example SQL injection and XSS. It does not detect attacks such as broken access control.
The exercise is to find and close these gaps. Start with the coverage guide.

## Documentation

- [Glossary](docs/glossary.md): the terms of these documents. Each term has one meaning.
- [Coverage guide](docs/coverage-guide.md): what the lab detects, the gap types and the path to full coverage.
- [Gap catalogue](docs/gap-catalogue.md): procedures to close each gap, and a logging misconfiguration to find and fix (M01).
- How-tos:
  - [Add an IDS rule](docs/how-to/add-ids-rule.md)
  - [Add a WAF custom rule](docs/how-to/add-waf-rule.md)
  - [Add a log field or log source](docs/how-to/add-log-field.md)
  - [Add an alert rule](docs/how-to/add-alert.md)
  - [Write Sigma rules](docs/how-to/sigma.md)
- [Persistence and reset](docs/persistence-and-reset.md): the data that stays after a restart, and the data that `scripts/reset.sh` deletes.
- [Docker socket trade-off](docs/docker-socket.md): why the log collector has access to the Docker engine.

## Repository layout

| Path | Content |
|---|---|
| `compose.yaml` | All lab services and networks |
| `config/` | All files that you change: WAF rules, IDS rules, the log pipeline, Grafana provisioning. Git tracks them. |
| `data/` | Runtime data (logs, log store, Grafana database, rule cache). Git ignores it. |
| `scratch/` | Your temporary files (attack payloads, continue codes). Git ignores it. |
| `scripts/` | `reset.sh`, `reload-waf.sh`, `reload-ids.sh` |
| `docs/` | Trainee documentation |
