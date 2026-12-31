# Two stages, one artifact: a single static binary with the UI embedded.
#
# The collector is deliberately one stateless binary. Anything that needs a
# message bus, a search cluster and three sidecars before it can poll a switch has
# already lost the on-prem and air-gapped deployments this product targets.

FROM node:22-alpine AS ui
WORKDIR /ui
COPY web/package.json web/package-lock.json* ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM golang:1.26-alpine AS build
WORKDIR /src
ENV CGO_ENABLED=0
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=ui /ui/dist ./web/dist
# The page that lists the servers tells by this whether all of them have been upgraded:
#   docker build --build-arg VERSION=1.2.0 ...
ARG VERSION=0.1.0-dev
RUN go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/vantaged ./cmd/vantaged

FROM alpine:3.20
RUN apk add --no-cache ca-certificates tzdata \
 && addgroup -S vantage && adduser -S -G vantage vantage \
 && mkdir -p /var/lib/vantage && chown vantage:vantage /var/lib/vantage
COPY --from=build /out/vantaged /usr/local/bin/vantaged

# ICMP needs a raw socket. This capability grants exactly that and nothing else —
# running the collector as root to ping things is a deployment-friction problem,
# and the poller degrades to SNMP-only reachability if the capability is absent.
RUN setcap cap_net_raw+ep /usr/local/bin/vantaged || true

USER vantage
VOLUME /var/lib/vantage
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/vantaged"]
