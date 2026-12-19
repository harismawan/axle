# Deploying Axle on Kubernetes

Axle supports two Kubernetes deployment topologies depending on whether you want dynamic Ingress/Gateway API reconciliation (`axle kube`) or a static YAML API Gateway (`axle run`).

---

## Option A: Embedded Ingress & Gateway API Controller (`axle kube`)

Axle ships with an embedded, zero-external-dependency Kubernetes control plane enabled by default (`k8s` Cargo feature). Every replica watches Kubernetes resources directly, compiles them into an immutable `CompiledGateway` + SNI TLS map, and swaps them atomically via `ArcSwap` without dropping active connections. Status writes (`Ingress.status`, `Gateway.status`, `HTTPRoute.status`, `GRPCRoute.status`) are coordinated via `coordination.k8s.io/v1` `Lease` leader election.

### Supported Kubernetes Resources

| API Group | Resources | Capabilities |
| --- | --- | --- |
| `networking.k8s.io/v1` | `Ingress`, `IngressClass` | `Exact` / `Prefix` / `ImplementationSpecific` paths, `defaultBackend`, multi-host TLS `Secret` SNI termination (including deferred SAN extraction for hostless TLS blocks), `axle.io/*` annotations (`timeout`, `max-body-bytes`, `backend-protocol`, `preserve-host`, `retries`, `strip-prefix`, `add-prefix`, `rate-limit-rps`, `rate-limit-burst`, `rate-limit-strategy`, `cors-allow-origins`) |
| `gateway.networking.k8s.io/v1` | `GatewayClass`, `Gateway`, `HTTPRoute`, `GRPCRoute` | Multi-listener HTTP/HTTPS + SNI TLS, `allowedRoutes.kinds` & `namespaces`, weighted canary `backendRefs`, `Exact` / `PathPrefix` path matching, header & query-parameter matching with Gateway API precedence, `RequestHeaderModifier`, `ResponseHeaderModifier`, `RequestRedirect`, `URLRewrite`, `RequestMirror` fractional shadowing, `timeouts`, HTTP/2 `h2c`/`https` gRPC routing with trailer preservation |
| `gateway.networking.k8s.io/v1beta1` | `ReferenceGrant` | Fail-closed cross-namespace authorization for backend `Service`s (including mirror targets) and TLS `Secret`s |
| `v1` / `discovery.k8s.io/v1` / `coordination.k8s.io/v1` | `Service`, `EndpointSlice`, `Secret`, `Lease` | Direct Pod IP routing from ready `EndpointSlice` endpoints, automatic `https`/`h2c` detection (`appProtocol` / port name), in-memory PEM TLS rotation, leader-elected status publishing |

Missing Gateway API CRDs (HTTP `404`) are handled gracefully in `--mode=auto` (with periodic re-probing if CRDs are installed later).

### CLI Flags (`axle kube`)

Run locally against your current kubeconfig (`$KUBECONFIG` or `~/.kube/config`):

```bash
axle kube \
  --mode=auto \
  --listen=0.0.0.0:8443 \
  --http-listen=0.0.0.0:8080 \
  --admin-listen=0.0.0.0:9090 \
  --https-redirect \
  --http3 \
  --controller-name=axle.io/gateway-controller \
  --ingress-class=axle
```

Key flags (run `axle kube --help` for the complete list):

- `--mode <auto|ingress|gateway>`: Watch both Ingress + Gateway API (`auto`, default), only `Ingress`, or only Gateway API.
- `--listen` / `--tls` / `--http-listen` / `--https-redirect` / `--https-redirect-port`: Serve TLS SNI on `--listen` with optional plain-HTTP listener and automatic `308` HTTP-to-HTTPS redirects (`/.well-known/acme-challenge/` excluded).
- `--http3` / `--http3-advertised-port <1..65535>`: Enable HTTP/3 (QUIC) on the TLS listener and configure the `Alt-Svc` advertised port.
- `--controller-name` / `--ingress-class`: Match `GatewayClass.spec.controllerName` (`axle.io/gateway-controller`) and `IngressClass.metadata.name` (`axle`).
- `--namespace <NS>`: Restrict watching to a single namespace (defaults to cluster-wide).
- `--proxy-protocol` / `--trusted-proxies` / `--proxy-protocol-trusted-proxies`: Enable fail-closed HAProxy PROXY protocol v1/v2 and trusted `X-Forwarded-For` CIDRs behind cloud NLBs.
- `--default-timeout` / `--connect-timeout` / `--max-body-bytes` / `--idle-timeout` / `--write-timeout`: Configure controller-wide default upstream timeout (default `3s`), upstream TCP connect timeout (defaults to `--default-timeout`), max request body size (default `4Mi`, overridable per Ingress via `axle.io/max-body-bytes`), keep-alive/WebSocket idle timeout (default `60s`), and response write timeout (default `60s`).
- `--allow-loopback-endpoints`: Opt-in override allowing `EndpointSlice` targets pointing at loopback IPs (blocked by default for SSRF protection).
- `--publish-address` / `--no-leader-election` / `--lease-namespace` / `--lease-name`: Control status address publishing and `Lease` leader election.
- `--tracing-enabled` / `--tracing-endpoint <URL>` / `--tracing-protocol <grpc|http>` / `--tracing-service-name <NAME>` / `--tracing-sample-ratio <0.0..=1.0>` / `--tracing-trust-incoming`: Enable OpenTelemetry OTLP span export and W3C `traceparent`/`tracestate` propagation on `axle kube`.

### Deploy Controller Manifests (`deploy/k8s/controller/`)

Kustomize-ready manifests live in [controller/](./controller/) (`namespace.yaml`, `rbac.yaml`, `classes.yaml`, `deployment.yaml`, `pdb.yaml`, `networkpolicy.yaml`, `kustomization.yaml`). They deploy a 2-replica active-active `axle-controller` in `axle-system` with Pod Security Standards `restricted` namespace labels, least-privilege RBAC, `PodDisruptionBudget`, `NetworkPolicy`, `LoadBalancer` Service (`80 -> 8080`, `443 -> 8443`), and pre-registered `GatewayClass` (`axle.io/gateway-controller`) and `IngressClass` (`axle`).

```bash
# Optional: install Gateway API CRDs first if using Gateway / HTTPRoute / GRPCRoute
# kubectl apply -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.2.1/standard-install.yaml

# Deploy Axle controller (uses ghcr.io/harismawan/axle full image)
kubectl apply -k deploy/k8s/controller
```

Example `Gateway` + `HTTPRoute`:

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: public-gw
spec:
  gatewayClassName: axle
  listeners:
    - name: https
      protocol: HTTPS
      port: 443
      hostname: "api.example.com"
      tls:
        mode: Terminate
        certificateRefs:
          - name: api-tls-secret
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: orders-route
spec:
  parentRefs:
    - name: public-gw
  hostnames: ["api.example.com"]
  rules:
    - matches:
        - path: { type: PathPrefix, value: /v1/orders }
          headers: [{ name: x-canary, value: "true" }]
      backendRefs:
        - name: orders-canary
          port: 8080
          weight: 20
        - name: orders-stable
          port: 8080
          weight: 80
```

Or attach standard Kubernetes `Ingress` resources with `spec.ingressClassName: axle`.

---

## Option B: Standalone YAML API Gateway (`deploy/k8s/`)

Production-ready manifests for static `axle.yaml` deployments (compatible with the smaller `-standalone` image) live in [deploy/k8s/](./) (`deployment.yaml`, `configmap.yaml`, `service.yaml`, `hpa.yaml`, `pdb.yaml`, `networkpolicy.yaml`, `kustomization.yaml`, plus `secret.example.yaml`).

Prerequisites:
- **Kubernetes >= 1.30** (required for the shell-less native `lifecycle.preStop.sleep` hook used with the distroless image).
- A CNI plugin enforcing `NetworkPolicy` (e.g., Cilium or Calico) and `metrics-server` for the `HorizontalPodAutoscaler`.

Quick deploy:

```bash
# 1. Create the required Secret out-of-band (never commit real secrets)
kubectl create secret generic axle-secrets \
  --from-literal=jwt_secret="replace-with-at-least-32-byte-random-secret" \
  --from-literal=internal_api_key="replace-with-internal-api-key"

# 2. Customize image tag, namespace, trusted_proxies CIDR, and endpoints in deploy/k8s/, then apply
kubectl apply -k deploy/k8s
```

Key design notes:
- **Admin isolation**: `server.admin_listen: 0.0.0.0:9090` serves `/__health` (startup/liveness probes), `/__ready` (readiness probe returning `503` when draining or awaiting DNS discovery), and `/__metrics` (Prometheus scrape annotations). The public `Service` exposes only port `80 -> 8080`, and `NetworkPolicy` restricts port `9090` to the `monitoring` namespace.
- **Hardened runtime**: non-root UID `65532`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `RuntimeDefault` seccomp, topology spread across hosts and zones, HPA (2–10 replicas at 70% CPU), and PDB (`minAvailable: 1`).
- **Config updates**: Editing `axle-config` does not automatically reload running pods. Prefer a Kustomize overlay using `configMapGenerator` (hashed ConfigMap name triggers automatic zero-downtime rolling updates), or run `kubectl rollout restart deployment/axle`.

See [USAGE.md Section 13](../../USAGE.md#13-deploying-to-kubernetes) for detailed resource rationale, probe tuning, and Kustomize overlay guidance.
