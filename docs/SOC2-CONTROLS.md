# SOC 2 control mapping

How tenantgate's design and CI pipeline produce evidence for common SOC 2
Trust Services Criteria. This is an engineering mapping to make audits easier,
not a certification.

| Criterion | Control | Where it is enforced | Evidence |
|---|---|---|---|
| CC6.1 Logical access | Tenant API keys stored only as SHA-256 hashes, constant-time comparison, per-tenant model allowlists | `internal/tenant` | Unit/integration tests `TestAuthAndModelIsolation` |
| CC6.1 | Tenant's key is never forwarded upstream; upstream keys come from env/Secrets, never config | `internal/gateway` | `TestHappyPathCostAuditAndKeyIsolation` |
| CC6.6 Boundary protection | Air-gapped egress guard checked at connect time (post-DNS) + Kubernetes default-deny NetworkPolicy | `internal/egress`, `templates/networkpolicy.yaml` | `TestAirGapBlocksPublicUpstream`, `TestDialerBlocksBeforeConnect` |
| CC6.7 Encryption | Customer-managed KMS key (rotation on) for EKS secrets, EBS, ECR, logs; private-only EKS endpoint | `infra/pulumi/index.ts` | Pulumi preview/plan output |
| CC6.8 Malicious software | Distroless non-root image, zero third-party Go dependencies, Trivy fails build on HIGH/CRITICAL | `Dockerfile`, `ci.yml:image` | CI logs, SBOM artifact |
| CC7.1 Vulnerability management | `govulncheck`, `gosec`, `gitleaks` on every PR | `ci.yml:security` | CI logs |
| CC7.2 Monitoring | Prometheus metrics, SLO burn-rate alerts, audit-write-failure page, OpenTelemetry traces | `internal/metrics`, `deploy/compose/alerts.yml` | Alert rules in Git |
| CC4.1 / CC7.2 Integrity of logs | Hash-chained, fsynced, append-only audit log; gateway refuses to start on a tampered log; `tenantgate audit verify` | `internal/audit` | `TestTamperDetected` |
| CC4.1 / CC7.2 Log integrity (off-host) | Audit segments + chain checkpoints shipped to S3 with Object Lock (compliance mode); gateway role can only `PutObject` under `audit/` | `internal/archive`, `infra/pulumi/index.ts` | `TestArchiverSegmentsCheckpointsAndResume` (detects a rewritten chain) |
| CC6.1 / CC6.7 Database access | Ledger uses TLS (`verify-full` + CA bundle), SCRAM-SHA-256 with server-signature verification, bound parameters only (no SQL string building); RDS forces TLS and manages/rotates the password | `internal/pgwire`, `infra/pulumi/index.ts` | `TestQueryParamsNullsAndErrors`, `TestVerifyFull*`, RFC 7677 vector test |
| A1.2 / PI1.3 Processing integrity | Spend recorded idempotently on request ID; outage backlog + audit replay; fail-closed for capped tenants | `internal/ledger` | `TestRecordIsIdempotent`, `TestBacklogSurvivesOutage`, `TestLedgerOutageFailsClosedForCappedTenants` |
| CC8.1 Change management | All changes via PR; required checks (tests ≥70% coverage, race detector, lint, Helm schema validation); GitOps deploys via Argo CD, so cluster state = Git | `ci.yml`, `deploy/argocd` | PR history, Argo CD sync history |
| CC8.1 Supply chain | Images signed with cosign (keyless, GitHub OIDC) and SBOM attested; Helm installs can pin by digest | `ci.yml:image`, `values.yaml image.digest` | Rekor transparency log entries |
| A1.2 Availability | Multi-upstream failover with circuit breakers, PDB, zone spread, graceful drain on SIGTERM | `internal/router`, Helm chart | `TestFailoverToBackup` |
