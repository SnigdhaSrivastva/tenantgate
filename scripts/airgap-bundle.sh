#!/usr/bin/env bash
# Builds a self-contained offline install bundle for disconnected / sovereign sites:
#   images (docker save), the Helm chart, an SBOM, and SHA-256 checksums.
# On the far side: verify checksums, `docker load`, push to the site registry,
# then `helm install -f values-airgapped.yaml` with the printed digest.
set -euo pipefail
VERSION=${1:-dev}
OUT=dist/tenantgate-airgap-${VERSION}
IMAGE=tenantgate:${VERSION}
rm -rf "$OUT" && mkdir -p "$OUT"

docker build --target gateway --build-arg VERSION="$VERSION" -t "$IMAGE" .
docker save "$IMAGE" | gzip > "$OUT/tenantgate-image.tar.gz"
helm package deploy/helm/tenantgate --app-version "$VERSION" -d "$OUT"
cp deploy/helm/tenantgate/values-airgapped.yaml deploy/config.example.json "$OUT/"
if command -v syft >/dev/null; then syft "$IMAGE" -o spdx-json > "$OUT/sbom.spdx.json"; fi
docker image inspect "$IMAGE" --format '{{.Id}}' > "$OUT/IMAGE_ID"

cat > "$OUT/INSTALL.md" <<DOC
1. sha256sum -c SHA256SUMS
2. docker load < tenantgate-image.tar.gz
3. docker tag ${IMAGE} <site-registry>/tenantgate/tenantgate:${VERSION} && docker push ...
4. kubectl create secret generic tenantgate-config --from-file=config.json -n tenantgate
5. helm install tenantgate tenantgate-*.tgz -n tenantgate -f values-airgapped.yaml \\
     --set image.repository=<site-registry>/tenantgate/tenantgate --set image.tag=${VERSION}
6. kubectl exec tenantgate-tenantgate-0 -n tenantgate -- /tenantgate audit verify /var/lib/tenantgate/audit.log
DOC
(cd "$OUT" && sha256sum -- * > SHA256SUMS)
tar -C dist -czf "$OUT.tar.gz" "$(basename "$OUT")"
echo "bundle: $OUT.tar.gz"
