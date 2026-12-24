# Deploying Axle on Kubernetes

Axle supports two Kubernetes deployment topologies depending on whether you want dynamic Ingress/Gateway API reconciliation (`axle kube`) or a static YAML API Gateway (`axle run`).

---

## Option A: Embedded Ingress & Gateway API Controller (`axle kube`)

Axle ships with an embedded, zero-external-dependency Kubernetes control plane enabled by default (`k8s` Cargo feature). Every replica watches Kubernetes resources directly, compiles them into an immutable `CompiledGateway` + SNI TLS map, and swaps them atomically via `ArcSwap` without dropping active connections. Status writes (`Ingress.status`, `Gateway.status`, `HTTPRoute.status`, `GRPCRoute.status`) are coordinated via `coordination.k8s.io/v1` `Lease` leader election.

### Supported Kubernetes Resources

| API Group | Resources | Capabilities |
| --- | --- | --- |
| `networking.k8s.io/v1` | `Ingress`, `IngressClass` | `Exact` / `Prefix` / `ImplementationSpecific` paths, `defaultBackend` for the hosts of the Ingress, multi-host TLS `Secret` SNI termination (including deferred SAN extraction for hostless TLS blocks), `axle.io/*` annotations (`timeout`, `max-body-bytes`, `backend-protocol`, `preserve-host`, `retries`, `strip-prefix`, `add-prefix`, `rate-limit-rps`, `rate-limit-burst`, `rate-limit-strategy`, `cors-allow-origins`) |
| `gateway.networking.k8s.io/v1` | `GatewayClass`, `Gateway`, `HTTPRoute`, `GRPCRoute` | Multi-listener HTTP/HTTPS + SNI TLS with listener isolation, `allowedRoutes.kinds` & `namespaces`, weighted canary `backendRefs`, `Exact` / `PathPrefix` path matching, header & query-parameter matching with Gateway API precedence, `RequestHeaderModifier`, `ResponseHeaderModifier`, `RequestRedirect`, `URLRewrite`, `RequestMirror` fractional shadowing, `timeouts`, HTTP/2 `h2c`/`https` gRPC routing with trailer preservation |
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
- `--gateway-http-ports <PORT,...>` / `--gateway-https-ports <PORT,...>`: Ports outside of the pod that reach the plain-HTTP and the HTTPS listener. Only `Gateway` listeners on these ports are programmed. See [Gateway listener ports](#gateway-listener-ports).
- `--allow-ingress-on-gateway-hosts`: Let Ingresses of any namespace add paths and certificates to hostnames that belong to a Gateway (off by default). See [Who owns a hostname](#who-owns-a-hostname).
- `--default-backend-ingress <NS/NAME>`: The Ingress whose `spec.defaultBackend` answers unmatched requests for all hosts.
- `--max-namespace-bytes <SIZE>` (default `32Mi`) / `--max-namespace-routes <N>` (default `2000`): What the objects of one namespace may occupy. See [Limits](#limits).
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

### Who owns a hostname

All Gateways and Ingresses share the same listeners of Axle, so these rules decide which namespace may serve a hostname. What they refuse is logged once per object as `Kubernetes object is not fully used`, with the reason.

**Gateways**

- A listener owns its `hostname`, including everything under a wildcard. If a listener of another namespace names a hostname that an older Gateway owns already, or one under its wildcard, it gets `Accepted: False` and `Conflicted: True` with reason `HostnameConflict`. A wider hostname than that of an older Gateway is fine, but does not include the narrower one.
- A listener without `hostname` does not own all hostnames, but those of the routes attached to it. A route without `hostnames` on such a listener owns the requests for hostnames that nothing else uses. If Gateways of several namespaces have routes for the same hostname, the oldest Gateway gets it, and the others see `NoMatchingListenerHostname`.
- A request is only matched against the routes of the most specific listener for its hostname, HTTP and HTTPS separately, and gets a `404` if none of them matches. It does not fall through to a wildcard listener or one without hostname. A route therefore does not attach with a hostname that belongs to a more specific listener.
- If a Gateway has a listener for a hostname on only one of HTTP and HTTPS, no other namespace can serve it on the other one.

**Ingresses**

- Gateways come first, no matter which object is older. Ingress rules and `spec.tls` hosts are refused for hostnames that a Gateway owns, including paths for ACME HTTP-01 challenges. If all rules of an Ingress are refused, it has no address in its status.
- Exceptions are Ingresses in the namespace of the Gateway, and rules (not certificates, unless the Gateway has no HTTPS listener for the hostname) in a namespace that has an accepted route for exactly the same hostname. This lets cert-manager solve HTTP-01 challenges with an Ingress in these namespaces.
- `--allow-ingress-on-gateway-hosts` turns this off. Then an Ingress of any namespace can take single paths and the certificate of a Gateway hostname.
- Ingresses of different namespaces can share a host, as Kubernetes does not forbid it. Their paths are merged, the longest matching path wins, and for the same path the oldest Ingress does. For the certificate of a host, the oldest Ingress that names it in `spec.tls` wins, and an exact name wins over a wildcard. The first certificate of a listener or `spec.tls` entry without hostname, those of Gateways first, is also used for names without any certificate. **An Ingress of any namespace can therefore add a path to the host of another one, or replace a wildcard certificate for one host.** Use an admission policy to limit which hosts a namespace may use, or a Gateway.
- A request for a host that has rules is not matched against rules without `host`, nor against a wildcard host, unless all rules for both hosts are from the same namespace. Rules without `host` answer for hosts that nothing else uses.
- `spec.defaultBackend` answers unmatched requests for the hosts in the rules of the same Ingress. Only the Ingress that `--default-backend-ingress` names answers for all hosts, except for those of Gateways. If its Service has no ready endpoints, the answer is `503`.

To keep a hostname safe, give listeners a `hostname` and limit `allowedRoutes`, and grant the creation of Gateways only to those who may claim hostnames.

### Gateway listener ports

Axle has one plain-HTTP and one HTTPS listener, and does not know which ports of a `Service` lead there. A `Gateway` listener on any other port gets `Accepted: False` with reason `PortUnavailable`, since it would otherwise be served on the public port.

- By default, HTTP listeners may use port 80 or the port of the HTTP listener of Axle, and HTTPS listeners 443 or the port of `--listen`. That fits the manifests here (`80 -> 8080`, `443 -> 8443`) and running without a `Service`.
- A Gateway that uses both ports of a protocol gets only 80 or 443, because Axle cannot tell requests to them apart.
- With another mapping, such as a `Service` port 8888 or a `NodePort`, list all ports that lead to Axle: `--gateway-http-ports=80,8888`. This replaces the defaults, and listeners on all these ports are served on all of them.

### Limits

An object beyond one of these limits is ignored as a whole. The reason is logged, and reported in its status if it has one. Others are not affected.

| Object | Limit |
| --- | --- |
| Any | 8 MiB as JSON |
| TLS `Secret` | 128 KiB `tls.crt`, 32 KiB `tls.key` (PEM), 1000 DNS names in the certificate |
| `Ingress` | 1000 paths, 1000 `spec.tls` entries, 1000 `spec.tls` hosts |
| `Gateway` | 64 listeners, 64 `certificateRefs` per listener |
| `HTTPRoute`, `GRPCRoute` | 1000 matches, 64 hostnames, 32 `parentRefs`, 64 `backendRefs` per rule |
| `Service` | 1000 ports |
| `EndpointSlice` | 1000 endpoints, 1000 ports |
| `ReferenceGrant` | 64 entries each in `from` and `to` |

As a user can create any number of objects, there are two limits for all objects of a namespace together:

- `--max-namespace-bytes` (`32Mi`) for the size of the objects, without labels, annotations and Secret keys that Axle does not use. Those that do not fit are ignored. Which ones can differ between replicas, and once there is room again it takes up to five minutes until they are used.
- `--max-namespace-routes` (`2000`) for the pairs of hostname and path that its Ingresses and routes add. Routes of Gateways count first, then Ingresses, the oldest ones first. A route that does not fit gets `Accepted: False` with reason `RouteLimitExceeded`. A listener counts as one, and so do 4 KiB of settings such as headers, and each list of 64 addresses that routes do not share with others.

With the defaults, one namespace can make each replica use about 100 MiB, and up to 200 MiB while a change is applied (estimated from measurements of the parts). The memory limit of 512 MiB in the manifest leaves room for one such namespace. Raise it, lower the limits, or set a `ResourceQuota` (`count/secrets`, `count/services`, `count/ingresses.networking.k8s.io`) if more namespaces are not trusted.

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
