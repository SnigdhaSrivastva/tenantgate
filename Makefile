VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
IMAGE   ?= ghcr.io/snigdhasrivastva/tenantgate

.PHONY: test lint build up down demo bundle helm-lint
test:            ## unit + integration tests with the race detector
	go test -race -coverprofile=coverage.out ./...
lint:
	gofmt -l . | (! grep .) && go vet ./...
build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o bin/tenantgate ./cmd/tenantgate
	CGO_ENABLED=0 go build -trimpath -o bin/mockllm ./cmd/mockllm
up:              ## full local stack: gateway, 2 mock model servers, OTel collector, Jaeger, Prometheus
	docker compose -f deploy/compose/docker-compose.yml up --build -d
down:
	docker compose -f deploy/compose/docker-compose.yml down -v
demo:            ## fire traffic at the local stack
	./scripts/demo.sh
helm-lint:
	helm lint deploy/helm/tenantgate && helm template t deploy/helm/tenantgate >/dev/null
bundle:          ## offline install bundle for air-gapped sites
	./scripts/airgap-bundle.sh $(VERSION)
