# tenantgate

[![ci](https://github.com/SnigdhaSrivastva/tenantgate/actions/workflows/ci.yml/badge.svg)](https://github.com/SnigdhaSrivastva/tenantgate/actions/workflows/ci.yml) ![Go](https://img.shields.io/badge/go-stdlib%20only-00ADD8) ![License](https://img.shields.io/badge/license-MIT-blue)

**A multi-tenant LLM gateway built to be deployed where you don't control the environment:** your SaaS cluster, a customer's own cloud account, or an air-gapped sovereign site, from one image and one Helm chart.

Every enterprise AI platform needs a model gateway in front of its model servers (vLLM, LiteLLM, Triton, hosted APIs). Most gateways assume a friendly network and a single operator. tenantgate is built for the harder case:

| Problem in enterprise deployments | What tenantgate does |
|---|---|
| Many customers share one platform | Per-tenant API keys (hashed), model allowlists, token-bucket rate limits, **monthly USD budget caps** (HTTP 402 when exhausted) |
| "Who spent what on which model?" | Per-tenant token and **cost telemetry** in Prometheus plus a self-service `/v1/usage` endpoint (FinOps) |
| Sovereign or air-gapped sites must never call the internet | **Egress guard** in the dialer: after DNS resolution, any non-private IP is refused. This also blocks DNS-rebinding, which URL allowlists miss. Mirrored by a default-deny NetworkPolicy |
| Auditors need proof that logs weren't altered | **Hash-chained, fsynced audit log**. Editing, deleting or reordering a record breaks the chain; `tenantgate audit verify` proves integrity, and the gateway refuses to append to a tampered log |
| Model servers fail | Priority routing with automatic **failover** and per-upstream **circuit breakers** (closed → open → half-open) |
| Security review for regulated customers | **Zero third-party Go dependencies.** Prometheus exposition and OTLP trace export are implemented in-tree on the standard library, giving a tiny SBOM and a distroless, non-root image |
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
          │  ├─ audit: hash-chained JSONL  ── replayed on boot ──┐  │
          │  ├─ metrics :9090/metrics (Prometheus)               │  │
          │  └─ traces → OTLP/HTTP → OTel Collector              │  │
          └───────┬────────────────────┬─────────────────────────┘  │
                  ▼                    ▼            budgets rebuilt ◄┘
          vLLM / LiteLLM (primary)   standby / hosted API
```

## Quick start

```bash
make test        # unit + integration tests, race detector (~79% coverage)
make up          # gateway + 2 mock model servers + OTel Collector + Jaeger + Prometheus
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
| **Customer VPC** (their AWS account) | Pulumi builds a private-only landing zone with no IGW or NAT: VPC endpoints for ECR/STS/KMS/logs, private EKS API, customer-managed KMS key for secrets/EBS/ECR/logs, IMDSv2-only nodes, IRSA role for the pod | `infra/pulumi/index.ts`, `values-vpc.yaml` |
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

## Design notes and trade-offs

- **Why no dependencies?** Air-gapped customers often must review every third-party package. Implementing Prometheus text exposition and OTLP/JSON export in roughly 400 lines removes that work. The trade-off is fewer features than the official SDKs (no metrics exemplars, no OTLP/gRPC).
- **Budgets are rebuilt from the audit log**, so there's no database on the request path and nothing extra to install on-prem. The limitation: with N replicas, each replica enforces the budget against its own ledger. For strict caps, run one replica or divide the budget, or use the planned Postgres ledger below.
- **Budget checks happen before the call**, so one in-flight request can overshoot a cap by its own cost. That's an accepted trade-off against reserving estimated tokens up front.
- **Mid-stream upstream failures can't fail over**, because bytes have already reached the client. They're recorded as `upstream_error`.

## Roadmap
- Shared Postgres ledger (`SELECT … FOR UPDATE`) for exact cross-replica budgets
- Token-based rate limits (TPM) alongside RPM
- KMS-signed audit checkpoints for external anchoring
- Native LiteLLM / vLLM health probes

## License
MIT
