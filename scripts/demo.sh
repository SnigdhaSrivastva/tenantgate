#!/usr/bin/env bash
# Sends a mix of traffic at the local stack to light up metrics, traces and the audit log.
set -euo pipefail
GW=${GW:-http://localhost:8080}
call() { curl -s -o /dev/null -w "%{http_code} via %header{x-tenantgate-upstream}\n" "$GW/v1/chat/completions" \
  -H "Authorization: Bearer $1" -H 'Content-Type: application/json' \
  -d "{\"model\":\"$2\",\"messages\":[{\"role\":\"user\",\"content\":\"Summarise our Q3 risk report\"}]}"; }
echo "== acme: 20 calls (primary is 30% flaky -> watch failover)"; for _ in $(seq 20); do call sk-acme-demo llama-3.1-8b-instruct; done | sort | uniq -c
echo "== acme tries a model it is not entitled to (expect 403)"; call sk-acme-demo mixtral-8x7b
echo "== unknown key (expect 401)"; call sk-nope llama-3.1-8b-instruct
echo "== globex uses mixtral"; call sk-globex-demo mixtral-8x7b
echo "== acme month-to-date spend"; curl -s "$GW/v1/usage" -H "Authorization: Bearer sk-acme-demo"; echo
echo "== verify audit chain inside the container"
docker compose -f deploy/compose/docker-compose.yml exec -T gateway /tenantgate audit verify /var/lib/tenantgate/audit.log
echo "== shared ledger (Postgres)"
docker compose -f deploy/compose/docker-compose.yml exec -T postgres psql -U tg -d tenantgate \
  -c "select tenant, month, spent_usd from tenant_spend" -c "select replica, count(*) from usage_events group by 1"
echo "Traces: http://localhost:16686   Metrics: http://localhost:9091   Archived audit: http://localhost:9001 (bucket tg-audit)"
