# tenantgate

[![ci](https://github.com/SnigdhaSrivastva/tenantgate/actions/workflows/ci.yml/badge.svg)](https://github.com/SnigdhaSrivastva/tenantgate/actions/workflows/ci.yml) ![Go](https://img.shields.io/badge/go-stdlib%20only-00ADD8) ![License](https://img.shields.io/badge/license-MIT-blue)

**A multi-tenant LLM gateway built to be deployed where you don't control the environment:** your SaaS cluster, a customer's own cloud account, or an air-gapped sovereign site, from one image and one Helm chart.

Every enterprise AI platform needs a model gateway in front of its model servers (vLLM, LiteLLM, Triton, hosted APIs). Most gateways assume a friendly network and a single operator. tenantgate is built for the harder case:

| Problem in enterprise deployments | What tenantgate does |
|---|---|
| Many customers share one platform | Per-tenant API keys (hashed), model allowlists, token-bucket rate limits, **monthly USD budget caps** (HTTP 402 when exhausted) |
| "Who spent what on which model?" | Per-tenant token and **cost telemetry** in Prometheus, a self-service `/v1/usage` endpoint, and every call stored in Postgres `usage_events` for FinOps reporting |
| Budgets must hold across many replicas | **Shared Postgres ledger.** One atomic, idempotent statement records the event and increments the tenant's monthly spend, so budgets are exact cluster-wide. Writes queue in memory during a database outage, and the audit log is replayed into Postgres on startup. Capped tenants **fail closed** (503) if the ledger is unreachable |
| Sovereign or air-gapped sites must never call the internet | **Egress guard** in the dialer: after DNS resolution, any non-private IP is refused. This also blocks DNS-rebinding, which URL allowlists miss. Mirrored by a default-deny NetworkPolicy |
| Auditors need proof that logs weren't altered | **Hash-chained, fsynced audit log.** Editing, deleting or reordering a record breaks the chain. New segments and **checkpoints are shipped to S3-compatible storage with Object Lock**, so even a log rewritten from scratch is caught: `tenantgate audit verify audit.log -checkpoint cp.json` |
| Model servers fail | Priority routing with automatic **failover** and per-upstream **circuit breakers** (closed → open → half-open) |
| Security review for regulated customers | **Zero third-party Go dependencies.** Prometheus exposition, OTLP trace export, a **Postgres wire-protocol client** (TLS, SCRAM-SHA-256, bound parameters only) and **AWS SigV4 / IRSA** are implemented in-tree on the standard library, giving a tiny SBOM and a distroless, non-root image |
| Operating it | SLO burn-rate alerts, OpenTelemetry traces with W3C propagation, structured JSON logs, on-call [runbook](docs/RUNBOOK.md) |

It speaks the OpenAI API, so existing SDKs work by changing `base_url`.

## Architecture

```
            tenants (OpenAI SDKs)
                    │  Bearer sk-…
          ┌─────────▼──────────────────────────────────────────────┐
          │ tenantgate                                              │
          │  auth (sha256, const-time) → model allowlist            │
          │  → rate limit (token bucket) → budget (USD/month)       │
          │  → router (priority + circuit breaker + failover)       │
          │  → egress guard (private-only in airgapped profile)     │
          │  ├─ ledger ──► Postgres (tenant_spend, usage_events)    │
          │  ├─ audit: hash-chained JSONL ──► S3 + Object Lock      │
          │  │        (segments + checkpoints, replayed on boot)    │
          │  ├─ metrics :9090/metrics (Prometheus)                  │
          │  └─ traces → OTLP/HTTP → OTel Collector                 │
          └───────┬────────────────────┬────────────────────────────┘
                  ▼                    ▼
          vLLM / LiteLLM (primary)   standby / hosted API
```

## Quick start

```bash
make test        # unit tests; set TENANTGATE_TEST_PG=postgres://… to include Postgres integration tests
make up          # gateway, 2 mock model servers, Postgres, MinIO (Object Lock), OTel Collector, Jaeger, Prometheus
make demo        # traffic incl. failover, 401/403, spend; verifies the audit chain
```
Jaeger: http://localhost:16686 · Prometheus: http://localhost:9091 · demo keys `sk-acme-demo`, `sk-globex-demo`

```bash
curl localhost:8080/v1/chat/completions -H "Authorization: Bearer sk-acme-demo" \
  -d '{"model":"llama-3.1-8b-instruct","messages":[{"role":"user","content":"hi"}]}'
curl localhost:8080/v1/usage -H "Authorization: Bearer sk-acme-demo"
# {"budget_usd":25,"month":"2026-12","remaining_usd":24.999908,"spent_usd":0.000092,"tenant":"acme"}
```

## Deploying to environments you don't control

| Profile | How | Files |
|---|---|---|
| **SaaS** (your cluster) | Argo CD syncs the Helm chart from Git | `deploy/argocd/application.yaml` |
| **Customer VPC** (their AWS account) | Pulumi builds a private-only landing zone with no IGW or NAT: VPC endpoints for ECR/STS/KMS/Secrets Manager/logs, private EKS API, customer-managed KMS key, IMDSv2-only nodes, **multi-AZ RDS Postgres** (forced TLS, AWS-managed password), **S3 audit bucket with Object Lock**, and an IRSA role that can only append audit objects | `infra/pulumi/index.ts`, `values-vpc.yaml` |
| **Dedicated instances at scale** | ApplicationSet fans one chart out to many clusters | `deploy/argocd/applicationset.yaml` |
| **Air-gapped / sovereign** | `make bundle` → image tarball + chart + SBOM + checksums + install steps; `profile: airgapped` turns on the egress guard | `scripts/airgap-bundle.sh`, `values-airgapped.yaml` |

Helm chart hardening: non-root, read-only root FS, all capabilities dropped, seccomp, no service-account token, default-deny NetworkPolicy, PDB, zone spread, image pin by digest, config checksum rollouts.

## CI/CD and compliance

`.github/workflows/ci.yml`: gofmt, vet, race-detector tests with a 70% coverage gate, govulncheck, gosec, gitleaks, `helm lint` + kubeconform for every install profile, Trivy (fail on HIGH/CRITICAL), SPDX SBOM, and **cosign keyless signing + SBOM attestation**. Each control maps to a SOC 2 criterion in [docs/SOC2-CONTROLS.md](docs/SOC2-CONTROLS.md).

## Configuration

One JSON file (`deploy/config.example.json`), validated strictly at startup (unknown fields rejected). Reload tenants without a restart via `SIGHUP`, which is how keys get rotated.

```bash
tenantgate hash-key sk-new-key        # → put this hash in key_sha256
tenantgate audit verify audit.log     # → audit chain OK: 12 records verified
```

| Env var | Purpose |
|---|---|
| `TENANTGATE_CONFIG` | config path |
| `TENANTGATE_AIRGAPPED` | `true` = private-only egress |
| `TENANTGATE_EGRESS_ALLOW_CIDRS` | extra CIDRs allowed in air-gapped mode |
| `TENANTGATE_AUDIT_LOG` | audit log path |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | OTel Collector (optional) |
| `TENANTGATE_LEDGER_URL` | `postgres://…?sslmode=verify-full&sslrootcert=/etc/rds-ca.pem`; unset = in-memory ledger |
| `TENANTGATE_LEDGER_FAIL_OPEN` | `true` lets capped tenants through during a ledger outage (default `false`) |
| `TENANTGATE_ARCHIVE_BUCKET` / `_ENDPOINT` / `_PATH_STYLE` / `_INTERVAL` | audit archive target; credentials via IRSA (`AWS_ROLE_ARN` + `AWS_WEB_IDENTITY_TOKEN_FILE`) or `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` |
| `TENANTGATE_REPLICA` | replica name recorded in the ledger (the Helm chart sets it to the pod name) |

## Design notes and trade-offs

- **Why no dependencies?** Air-gapped customers often must review every third-party package. Implementing Prometheus text exposition and OTLP/JSON export in roughly 400 lines removes that work. The trade-off is fewer features than the official SDKs (no metrics exemplars, no OTLP/gRPC).
- **Two ledgers, one interface.** With no database configured, budgets are rebuilt from the local audit log (nothing extra to install on-prem), but each replica only knows its own spend. Setting `TENANTGATE_LEDGER_URL` switches to the shared Postgres ledger, which is exact across replicas. The Postgres write is idempotent on request ID, which is what makes retries, the outage backlog and audit replay all safe.
- **Fail closed by default.** If Postgres is unreachable, budget-capped tenants get 503 instead of unmetered access; unlimited tenants never touch the database. Operators can choose fail-open.
- **Why hand-write a Postgres client?** Same reason as the metrics and tracing code: air-gapped customers review every dependency. It implements only what the gateway needs (TLS, SCRAM-SHA-256 with server-signature verification, extended-protocol bound parameters, a small pool) and is tested against a real Postgres 16 in CI, plus the RFC 7677 SCRAM test vector.
- **Concurrent migrations.** Replicas starting together raced on `CREATE TABLE IF NOT EXISTS` (found in end-to-end testing); the migration now runs in a transaction under a Postgres advisory lock, with a regression test.
- **Budget checks happen before the call**, so one in-flight request can overshoot a cap by its own cost. That's an accepted trade-off against reserving estimated tokens up front.
- **Mid-stream upstream failures can't fail over**, because bytes have already reached the client. They're recorded as `upstream_error`.

## Roadmap
- Token-based rate limits (TPM) alongside RPM
- Budget reservations (hold estimated cost before the call) to remove the one-request overshoot
- Audit segment rotation and a `tenantgate audit fetch` command to pull and verify archived segments
- Native LiteLLM / vLLM health probes

## License
MIT
