# tenantgate on-call runbook

## error-budget-burn
**Signal:** `TenantgateErrorBudgetFastBurn` (5xx ratio > 14.4x the 0.5% budget over 5m and 1h).
1. Check which upstream: `sum by (upstream) (rate(tenantgate_upstream_failures_total[5m]))`.
2. If one upstream: its breaker should already be shedding load; confirm `/readyz` on the admin port shows it `open`, then page the model-serving owner.
3. If all upstreams: check the egress path (NetworkPolicy changes in recent Argo CD syncs, DNS), then roll back the last sync in Argo CD.
4. Pull exemplar traces in Jaeger by `tenantgate.outcome=upstream_error`.

## breaker-open
**Signal:** `TenantgateUpstreamBreakerOpen` for 5m. Traffic is already failing over.
Check the upstream's health directly from a pod in the namespace; if the upstream is a vLLM server, look for OOM/GPU errors. The breaker half-opens every 15s and closes itself on success.

## audit-write-failing
**Signal:** `TenantgateAuditWriteFailing`. Compliance-relevant: requests are being served without durable audit records.
1. `kubectl exec <pod> -- df -h /var/lib/tenantgate` (volume full is the usual cause); expand the PVC.
2. Never edit `audit.log` by hand: the chain breaks and the pod will refuse to start. Rotate by moving the file aside (keep it for evidence) and restarting.
3. Verify archives: `tenantgate audit verify <file>`.

## ledger-errors
**Signal:** `TenantgateLedgerErrors`. Budget-capped tenants are getting 503 `ledger_unavailable` (fail-closed); unlimited tenants are unaffected.
1. Check Postgres reachability from a pod and RDS events (failover, storage full, connection limit).
2. Writes during the outage are queued in memory and flushed automatically when Postgres returns. Anything beyond the 10,000-event queue is recovered from the audit log on the next pod restart (replay is idempotent).
3. Only if the business accepts unmetered spend during the incident: set `ledger.failOpen=true` via Git (Argo CD will roll it out), and revert afterwards.

## archive-failing
**Signal:** `TenantgateArchiveFailing`. The local log is still being written; only off-pod anchoring is delayed.
1. Look for `audit archive failed` in the logs: `403` points at IRSA or bucket policy, `SlowDown` means throttling, and `chain does not continue` means **the local log changed after it was archived**. Treat that last one as a security incident: preserve the volume and compare it against the archived segments.
2. Archiving resumes from `audit.log.archive-state.json`; nothing is re-uploaded.
3. Verify a pod's log against the newest anchored checkpoint: download `audit/<pod>/checkpoints/<seq>.json` and run `tenantgate audit verify audit.log -checkpoint <file>`.

## Rotating a tenant key
Add the new hash to `key_sha256` alongside the old one, `kubectl rollout` or send `SIGHUP`, have the tenant switch, then remove the old hash.
