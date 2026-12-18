# syntax=docker/dockerfile:1.7
# Multi-stage, reproducible build. Final images are distroless, static, non-root,
# and contain a single binary: no shell, no package manager, minimal CVE surface.
FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/tenantgate ./cmd/tenantgate \
 && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/mockllm ./cmd/mockllm

FROM gcr.io/distroless/static-debian12:nonroot AS mockllm
COPY --from=build /out/mockllm /mockllm
USER 65532:65532
EXPOSE 8000
ENTRYPOINT ["/mockllm"]

FROM gcr.io/distroless/static-debian12:nonroot AS gateway
COPY --from=build /out/tenantgate /tenantgate
USER 65532:65532
EXPOSE 8080 9090
ENTRYPOINT ["/tenantgate"]
CMD ["serve"]
