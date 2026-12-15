# Karon Local Fake Production Estate (`$0` / Zero Cloud Spend)

Spin up a **complete, realistic mini-enterprise production environment** on your laptop (or in free GitHub Actions) with **ZERO `--seed-demo` synthetic data** — every host, runtime, served folder, CVE, CISA KEV, AGPL license, expired TLS cert, Shadow IT process, hardening finding, live TCP attack path, mTLS client cert, MCP call, and third-party webhook delivery is 100% real.

## Architecture

| Service | Port / URL | What It Simulates |
|---|---|---|
| **Karon Console** (`karon-ui-proxy` → `karon-server`) | `http://127.0.0.1:8080/app` & `https://127.0.0.1:8443` | Real **PostgreSQL 16** + **HTTPS & strict agent mTLS** + **Anchore Grype** + **OSV.dev** + **SHA-256 SIEM `audit.jsonl`** |
| **Mock 3rd-Party Receiver** (`mock-integrations`) | `http://127.0.0.1:9099` | Live web inbox simulating **Slack Webhooks**, **ServiceNow CMDB/Incidents**, and **DX (`getdx.com`) Entities API** |
| **Prometheus** | `http://127.0.0.1:9090` | Live scrape of `https://karon-server:8443/metrics` |
| **Host 1: `dc1-k8s-checkout01`** (`checkout-api`) | internal `:3000` | EOL **Node 18**, vulnerable `lodash`/`axios`, **AGPL-3.0-only** license, Git provenance, live TCP sockets to `prod-postgres` & `prod-redis` + mTLS sidecar (`CN=agent-checkout-prod`) |
| **Host 2: `dc2-vmw-erp01`** (`warehouse-erp-legacy`) | internal `:8081` + `:5005` + `:8099` | EOL **Python 3.9**, **CISA KEV** Log4j & Spring `pom.xml`, backdated **2021 legacy age**, `root`, exposed **JDWP `:5005`**, redacted CLI secret, live Postgres TCP edge, **unmapped Shadow IT** `/var/www/promo-2020` + mTLS sidecar (`CN=agent-erp-legacy`) |
| **Host 3: `dc1-edge-portal01`** (`partner-portal-spa`) | internal `:80` + `:8443` | EOL **Nginx 1.24**, vulnerable static SPA (`jQuery 3.4.1`, `Handlebars 4.5.3`, CDN `Lodash`), **real EXPIRED TLS cert** on `:8443`, **7-day EXPIRING PEM** in `certs/`, plain HTTP `:80` + mTLS sidecar (`CN=agent-portal-edge`) |

## Quick Commands

```bash
# 1. Start the entire $0 fake production estate (builds karon-server + karon-agent with Syft & Grype)
make mock-prod

# 2. Run automated end-to-end verification (mTLS 401 test, CVEs, TLS certs, posture, attack paths,
#    Slack digest, ServiceNow CMDB/Incidents, DX entities, Org Renovate Preset, MCP & SIEM Audit)
make mock-prod-verify

# 3. Inject live production drift (new rogue Shadow IT service + dependency patch) & verify Change Timeline
make mock-prod-drift

# 4. Tear down cleanly (removes containers & ephemeral volumes)
make mock-prod-down
```
