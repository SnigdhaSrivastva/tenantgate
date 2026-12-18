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

## Rotating a tenant key
Add the new hash to `key_sha256` alongside the old one, `kubectl rollout` or send `SIGHUP`, have the tenant switch, then remove the old hash.
