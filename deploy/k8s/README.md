# Deploying Axle on Kubernetes

Axle supports two Kubernetes deployment topologies depending on whether you want dynamic Ingress/Gateway API reconciliation (`axle kube`) or a static YAML API Gateway (`axle run`).

---

## Option A: Embedded Ingress & Gateway API Controller (`axle kube`)

Axle ships with an embedded, zero-external-dependency Kubernetes control plane enabled by default (`k8s` Cargo feature). Every replica watches Kubernetes resources directly, compiles them into an immutable `CompiledGateway` + SNI TLS map, and swaps them atomically via `ArcSwap` without dropping active connections. Status writes (`Ingress.status`, `Gateway.status`, `HTTPRoute.status`, `GRPCRoute.status`, `BackendTLSPolicy.status`) are coordinated via `coordination.k8s.io/v1` `Lease` leader election.

### Supported Kubernetes Resources

| API Group | Resources | Capabilities |
| --- | --- | --- |
| `networking.k8s.io/v1` | `Ingress`, `IngressClass` | `Exact` / `Prefix` / `ImplementationSpecific` paths, `defaultBackend` for the hosts of the Ingress, multi-host TLS `Secret` SNI termination (including deferred SAN extraction for hostless TLS blocks), `axle.io/*` annotations (`timeout`, `max-body-bytes`, `backend-protocol`, `preserve-host`, `retries`, `strip-prefix`, `add-prefix`, `rate-limit-rps`, `rate-limit-burst`, `rate-limit-strategy`, `cors-allow-origins`, `backend-ca-secret`, `backend-server-name`) |
| `gateway.networking.k8s.io/v1` | `GatewayClass`, `Gateway`, `HTTPRoute`, `GRPCRoute`, `BackendTLSPolicy` | Multi-listener HTTP/HTTPS + SNI TLS with listener isolation, `allowedRoutes.kinds` & `namespaces` (`All`, `Same`, `Selector`), [verification of clients](#client-certificates) (`spec.tls.frontend`) and [of backends](#tls-to-backends), weighted canary `backendRefs`, `Exact` / `PathPrefix` path matching, header & query-parameter matching with Gateway API precedence, `RequestHeaderModifier`, `ResponseHeaderModifier`, `RequestRedirect`, `URLRewrite`, up to 16 `RequestMirror` filters per rule with fractional shadowing, `timeouts`, HTTP/2 `h2c`/`https` gRPC routing with trailer preservation |
| `gateway.networking.k8s.io/v1beta1` | `ReferenceGrant` | Fail-closed cross-namespace authorization for backend `Service`s (including mirror targets), TLS `Secret`s, and `ConfigMap`s or `Secret`s with the CAs of clients |
| `v1` / `discovery.k8s.io/v1` / `coordination.k8s.io/v1` | `Service`, `EndpointSlice`, `Secret`, `ConfigMap`, `Namespace`, `Lease` | Direct Pod IP routing from ready `EndpointSlice` endpoints, automatic `https`/`h2c` detection (`appProtocol`), in-memory PEM TLS rotation, CAs in the key `ca.crt`, labels of namespaces for `Selector`, leader-elected status publishing |

Missing Gateway API CRDs are handled gracefully in `--mode=auto` (with periodic re-probing if CRDs are installed later). A resource only counts as missing if the discovery of the API server says so, and one that was read before only after a minute of that, so that a restarting API server does not take routes or policies away. `BackendTLSPolicy` needs those of v1.4 or later (`v1alpha3` is read as well), and `spec.tls.frontend` of a Gateway v1.5: older ones drop this field without an error, and then clients are **not** verified.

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
- `--namespace <NS>`: Restrict watching to a single namespace (defaults to cluster-wide). See [Permissions](#permissions).
- `--tls-secret-namespaces <NS,...>`: Read Secrets only in these namespaces, at most 64, instead of all. See [Fewer permissions](#fewer-permissions).
- `--gateway-http-ports <PORT,...>` / `--gateway-https-ports <PORT,...>`: Ports outside of the pod that reach the plain-HTTP and the HTTPS listener. Only `Gateway` listeners on these ports are programmed. See [Gateway listener ports](#gateway-listener-ports).
- `--gateway-namespaces <NS,...>`: Namespaces whose Gateways are used (default all). Whoever may create or edit a Gateway there is trusted with all hostnames, so set this in clusters that several teams share. See [Who owns a hostname](#who-owns-a-hostname).
- `--allow-ingress-on-gateway-hosts`: Let Ingresses of any namespace add paths and certificates to hostnames that belong to a Gateway (off by default). See [Who owns a hostname](#who-owns-a-hostname).
- `--default-backend-ingress <NS/NAME>`: The Ingress whose `spec.defaultBackend` answers unmatched requests for all hosts.
- `--max-connections <N>` (default `10000`): Most client connections at the same time, over all listeners. See [Limits](#limits).
- `--max-namespace-bytes <SIZE>` (default `32Mi`) / `--max-namespace-routes <N>` (default `5000`): What the objects of one namespace may occupy. See [Limits](#limits).
- `--proxy-protocol` / `--trusted-proxies` / `--proxy-protocol-trusted-proxies`: Enable fail-closed HAProxy PROXY protocol v1/v2 and trusted `X-Forwarded-For` CIDRs behind cloud NLBs.
- `--default-timeout` / `--connect-timeout` / `--max-body-bytes` / `--idle-timeout` / `--write-timeout`: Configure controller-wide default upstream timeout (default `3s`), upstream TCP connect timeout (defaults to `--default-timeout`), max request body size (default `4Mi`, overridable per Ingress via `axle.io/max-body-bytes`), keep-alive/WebSocket idle timeout (default `60s`), and response write timeout (default `60s`).
- `--allow-loopback-endpoints`: Opt-in override allowing `EndpointSlice` targets pointing at loopback IPs (blocked by default for SSRF protection).
- `--publish-address` / `--no-leader-election` / `--lease-namespace` / `--lease-name`: Control status address publishing and `Lease` leader election. With another Lease, adapt the `Role` `axle-controller-leader-election` in `rbac.yaml`, which only allows `axle-controller-leader` in `axle-system`. Otherwise there is no leader and no status is written, which is logged once a minute.
- `--kubeconfig <PATH>`: Instead of `$KUBECONFIG`, the account of the pod, or `~/.kube/config`, in this order. Users can authenticate with `token`, `tokenFile` (which comes first) or a client certificate. With only `exec`, `auth-provider` or a password, with impersonation (`as`), or if the user of the context is missing, Axle does not start.
- `--tracing-enabled` / `--tracing-endpoint <URL>` / `--tracing-protocol <grpc|http>` / `--tracing-service-name <NAME>` / `--tracing-sample-ratio <0.0..=1.0>` / `--tracing-trust-incoming`: Enable OpenTelemetry OTLP span export and W3C `traceparent`/`tracestate` propagation on `axle kube`.

### Deploy Controller Manifests (`deploy/k8s/controller/`)

Kustomize-ready manifests live in [controller/](./controller/) (`namespace.yaml`, `rbac.yaml`, `ingressclass.yaml`, `gatewayclass.yaml`, `deployment.yaml`, `pdb.yaml`, `networkpolicy.yaml`, `kustomization.yaml`). They deploy a 2-replica active-active `axle-controller` in `axle-system` with Pod Security Standards `restricted` namespace labels, least-privilege RBAC, `PodDisruptionBudget`, `NetworkPolicy`, `LoadBalancer` Service (`80 -> 8080`, `443 -> 8443`), and pre-registered `GatewayClass` (`axle.io/gateway-controller`) and `IngressClass` (`axle`).

```bash
# Install the CRDs of the Gateway API first. Without them, remove gatewayclass.yaml from
# kustomization.yaml, or the next command reports an error for it.
kubectl apply -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.5.1/standard-install.yaml

# Deploy Axle controller (uses ghcr.io/harismawan/axle full image)
kubectl apply -k deploy/k8s/controller

# Only with Cilium, see below
kubectl apply -f deploy/k8s/controller/networkpolicy-cilium.yaml
```

If the CRDs are installed later, add the `GatewayClass` then: `kubectl apply -f deploy/k8s/controller/gatewayclass.yaml`. Axle notices both within a minute.

> **With Cilium, also apply `networkpolicy-cilium.yaml`.** In its default settings, Cilium does not apply the `ipBlock` of a `NetworkPolicy` to addresses inside of the cluster, so `networkpolicy.yaml` alone does not allow the API server, and Axle never becomes ready. It allows the ports 443 and 6443 of the API server, so adapt it if yours has another one. Backends with `hostNetwork: true` need the rule that is commented out there, with their ports. The same goes for services that are based on Cilium, such as Azure CNI Powered by Cilium, where you may have to allow the address of the API server in another way if they do not offer `CiliumNetworkPolicy`. The alternative is to set `policyCIDRMatchMode` of Cilium to `nodes`, for the whole cluster.

#### Permissions

**Apply `rbac.yaml` before you update the image**, as newer versions can need more. These are for the Gateway API only, so not needed with `--mode=ingress`. They need `list` and `watch`, and `patch` for `status`:

| Resource | Used for | Can it be left out? |
| --- | --- | --- |
| `namespaces` | Labels, for listeners with `allowedRoutes.namespaces.from: Selector` | Yes, if you do not use these. Otherwise such listeners take no routes and say so |
| `configmaps` | `ca.crt`, for clients and backends. All ConfigMaps of the cluster are read for this, but others are not kept | Yes. **If Axle should not read all ConfigMaps**, put CAs into Secrets of type `kubernetes.io/tls` and refer to them with `kind: Secret`. A `ConfigMap` with a CA then counts as invalid, with this reason |
| `backendtlspolicies` | [TLS to backends](#tls-to-backends) | Only if the cluster does not have this resource. Otherwise Axle does not become ready, as it would not know which backends it has to verify |
| `backendtlspolicies/status` | Status of the policies | Yes. The log then says that it cannot be written |

If a permission is taken away later, Axle goes on with what it read last and tries again, so restart it after you removed one on purpose. The metric `axle_controller_resource_unreadable` tells which resources cannot be read, so alert on it, except for permissions that you left out.

**Grant the permission for `backendtlspolicies` before you install this CRD in a running cluster.** Otherwise Axle goes on without the policies, and reaches Services that have one as if there was none. It logs this every 30 seconds, and only refuses to become ready after a restart.

Axle asks the discovery of the API server which resources exist. All accounts may do this by default, by the `ClusterRole` `system:discovery`. If your cluster restricts it, Axle cannot tell a missing CRD from a missing permission, and does not become ready, except with `--mode=ingress`, until all CRDs of the Gateway API that it reads are installed, or it may ask again.

##### Fewer permissions

Kubernetes cannot limit a permission to Secrets of one type, so `rbac.yaml` lets Axle read all Secrets of the cluster, although it only asks for those of type `kubernetes.io/tls`. There are two ways to avoid this:

1. **Only one namespace**: run with `--namespace=team-a` and apply [rbac-single-namespace.yaml](./controller/rbac-single-namespace.yaml) instead of `rbac.yaml`, after replacing `team-a`. It has a `Role` in this namespace, and a small `ClusterRole` for `ingressclasses`, `gatewayclasses` and the `Namespace` with this name, which a `Role` cannot allow.
2. **All namespaces, but Secrets only in some**: remove `"secrets"` from the first rule in `rbac.yaml`, apply [rbac-secrets-in-namespace.yaml](./controller/rbac-secrets-in-namespace.yaml) for each namespace with certificates, and run with `--tls-secret-namespaces=team-a,certs`. This can be a single namespace for all certificates, which Gateways use with a `ReferenceGrant`. An Ingress can only use Secrets of its own namespace.

A Secret elsewhere cannot be used, and the listener, Ingress or policy that names it says so in the log, and in its status if it has one. If the permission is missing for one of the namespaces, Axle still becomes ready, so that nobody can keep it from starting by deleting a namespace or `RoleBinding`: `axle_controller_resource_unreadable{resource="secrets",namespace="team-a"}` is `1`, and Axle tries again every minute. It does not become ready if it can read none of them, or if you remove `"secrets"` without setting the flag.

If you run both files next to each other during a change, remove the old `ClusterRoleBinding` in the end, as permissions add up.

##### Status

Only one replica, the leader, writes the status of objects. It reads each object again before, with the permission for `list` that it has anyway, to keep the entries of other controllers and the `lastTransitionTime` of conditions that did not change, and writes nothing if the status is right already. So a change of the leader leaves no trace in the objects. It writes to up to 8 objects at the same time, and to 4 of one namespace. Namespaces take turns, so that thousands of changes in one of them do not delay the status in others.

Whoever may write the status of an object can also replace what Axle has written there. Axle does not notice this at once, as it does not watch the status of Ingresses and Gateways, and does not take the loss of its own entry in a route or policy for a change. The leader therefore compares every status with what it should be once in five to ten minutes, one after another next to its other writes, and corrects it. With tens of thousands of objects this takes longer. A change of the object, of the leader, or a restart does the same at once.

#### Example

A `Gateway` with an `HTTPRoute`:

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

All Gateways and Ingresses share the same listeners of Axle, so these rules decide which namespace may serve a hostname. What is refused is logged once per object as `Kubernetes object is not fully used`, with the reason, and routes also list it in their status.

1. **The narrowest pattern decides**: `a.example.com` before `*.example.com`, `*.com` and rules or routes without a hostname. A request that nothing matches there gets a `404`, and does not go on to a wider pattern of someone else.
2. **The `hostname` of a Gateway listener belongs to the namespace of the Gateway**, with all names under a wildcard, and on HTTP and HTTPS alike.
3. **Everything else belongs to the oldest object that names exactly this pattern**, whether an Ingress or a route on a listener without `hostname`. Between equally old ones, the namespace and name decide. The namespace that has the oldest one can add routes and Ingresses for the pattern, whatever others added in the meantime.

> **Whoever may create or edit a Gateway is trusted with all hostnames.** Kubernetes does not record when a hostname was added to an object, so an old Gateway can claim any name later, and a name is free while its Gateway is recreated. In a cluster with namespaces that do not trust each other, set `--gateway-namespaces` to those that may have Gateways. Gateways elsewhere then report `Accepted: False` with reason `NamespaceNotAllowed`.

> **Age is what `creationTimestamp` says.** An old object counts as old for hostnames that are added to it later, and an object that is deleted and created again counts as new, also when a tool such as Helm does it. Anyone who named the hostname in the meantime then has it. **With a Gateway that is created again, all of its routes count as new as well**, so an Ingress that was waiting for one of their hostnames takes it, unless a listener names it.

**Gateways**

- If an older Gateway in another namespace has the `hostname` of a listener, or a wildcard above it, the listener gets `Accepted: False` and `Conflicted: True` with reason `HostnameConflict`. A wider hostname is fine, but does not include the narrower one.
- A new listener takes its names from Ingresses of any age, and from routes in other namespaces than their Gateway. **A new `*.com` therefore takes all names under `.com` that no other listener names**, except for exact hostnames of older routes in the namespace of their own Gateway.
- If there is a listener for a `hostname` on only one protocol, the next wider listener serves it on the other one, but only with the routes that the narrower listener allows too. Otherwise a listener for plain HTTP that is open to all would be enough to get a certificate for a name that is not. This also applies to a redirect to HTTPS from another namespace: allow it on the HTTPS listeners as well, or keep it in the namespace of the Gateway.
- A route counts from when both it and its Gateway exist. A route without `hostnames` only gets requests for names that nothing else uses, and leaves the paths it does not match to `--default-backend-ingress`.
- Routes that a listener takes from several namespaces share its hostnames, as the Gateway API defines: the more specific match wins, which is an exact path, then the longer one, then one for a method, then more headers, then more query parameters. Between equal matches it is the oldest object, whatever its kind. So every namespace in `allowedRoutes` can take single requests from the others.
- A route lists in its status and in the log up to 20 hostnames that it does not get and why, such as `not used for *.example.com over HTTP: listener tls of Gateway gw does not allow namespace team`. This includes the hostnames of listeners that it could use if they allowed its namespace. If nothing is left because of this, it gets `Accepted: False` with reason `NotAllowedByListeners`.
- `allowedRoutes.namespaces.from: Selector` takes routes of the namespaces with matching labels (`matchLabels` and `matchExpressions`), and changes with them. **Whoever may label a namespace thus decides which listeners it can use**, so select by `kubernetes.io/metadata.name`, which nobody can change, if namespaces do not trust each other. An empty selector selects all namespaces. One that is missing or invalid, or that Axle has no permission to check, selects none: the listener then keeps its hostname, but takes no routes, not even over the other protocol, and says so in its status (`Programmed: False`) and in the log.
- A listener without a usable certificate serves nothing, but keeps its hostnames. So does one that verifies clients, whatever else is wrong with it, see [Client certificates](#client-certificates).

**Ingresses**

- Ingress rules are refused for hostnames that belong to a Gateway, including paths for ACME HTTP-01 challenges. If all rules of an Ingress are refused, it has no address in its status.
- Exceptions are Ingresses in the namespace of the Gateway, or of the first route for the hostname if no listener names it, and in a namespace with another accepted route for exactly the same hostname, there on the protocols of this route. This lets cert-manager solve HTTP-01 challenges with an Ingress.
- The other way around, routes can use a hostname next to an Ingress if the oldest rule for it is in their own namespace. The hostname still belongs to the Ingress. This lets cert-manager solve challenges with an HTTPRoute, and an application move from an Ingress to a route.

> **Before you delete the old Ingress of a hostname that moved to a route**, make sure that nobody else gets it. The hostname belongs to that Ingress, and then to the oldest object that is left, which can be an Ingress that another namespace added before your route. Your route then stops working. A Gateway listener with this `hostname` that allows your namespace prevents it, so add that first. The listener takes the hostname on HTTP and HTTPS at once, also from the old Ingress, so your route has to serve both before you add it. Otherwise look for other rules with the hostname: `kubectl get ingress -A -o json | jq -r '.items[] | select(any(.spec.rules[]?; .host == "shop.example.com")) | .metadata.namespace + "/" + .metadata.name'`, and do the same for routes.
- Ingresses of different namespaces can share a host, as Kubernetes does not forbid it. Their paths are merged, the longest matching path wins, and for the same path the oldest Ingress does. Use an admission policy to limit which hosts a namespace may use, or a Gateway.
- A request for a host that has rules is only matched against a wildcard host if the oldest rules for both are from the same namespace, and never against rules without `host`. **A single path for `a.example.com` therefore takes this whole name from a wildcard of another namespace**, also if it is for a route on a listener without `hostname`.
- A wildcard host stands for one label, as Kubernetes defines it: `*.example.com` is for `a.example.com`, but not for `a.b.example.com`. **Requests for such deeper names go on as if the Ingress did not exist**: to a wider wildcard of a route or listener, or to rules without `host`, also those of other namespaces, or they get a `404`. Name them in rules of their own if they are yours. Wildcards of Gateways and routes stand for any number of labels.
- `spec.defaultBackend` counts as a last path `/` for the hosts in the rules of the same Ingress. So the path `/` of a newer Ingress does not replace it, and that of an older one does. Only the Ingress that `--default-backend-ingress` names answers for all hosts, except for those of Gateways. If its Service has no ready endpoints, the answer is `503`. The `axle.io/*` annotations of the Ingress count for it too, as for a path.
- `--allow-ingress-on-gateway-hosts` turns the protection of Gateways off. Then an Ingress of any namespace can take single paths and the certificate of a Gateway hostname, and whole names below a wildcard. Who owns a hostname is still decided by the rules above.

**Certificates**

- The certificate for a hostname comes from whoever has it: the listener, or else `spec.tls` of the Ingresses in the namespace of its oldest rule, by `hosts` or else by the names in the certificate. Others who add paths cannot change it.
- For a hostname that a route has on a listener without `hostname`, it is that of the Gateway if it contains the hostname, else one from an Ingress in the namespace of the first route for it, and else one from an Ingress in the namespace of the Gateway. Which listeners the routes use makes no difference.
- If they have none, it is a certificate of others that contains the hostname. **Those of Gateways always come first**, however new they are, and then the oldest Ingress. So a hostname never changes from one Ingress certificate to a newer one, and one Ingress with a wildcard certificate can be enough for the hosts of all namespaces. `spec.tls[].hosts` does not matter for this, only the names in the certificate. Whoever serves a hostname without a certificate of its own thus uses one that others can bring or remove.
- If there is none either, it is the first certificate of a listener or `spec.tls` entry without hostname, those of Gateways first.

**What a namespace without Gateways can take from others.** One that can only create Ingresses, routes, Services and Secrets cannot take requests or certificates that Axle serves for older objects of others, except:

- names under a wildcard, or under a missing hostname, of an Ingress or of a route on a listener without `hostname`
- the default certificate for a hostname, by a newer one that contains it, if whoever has the hostname has none that does
- longer paths of a host that both use in Ingresses
- any more specific match (path, method, headers or query parameters) for a hostname on a listener that takes routes from both namespaces

To keep a hostname safe in any case, give listeners a `hostname`, and limit `allowedRoutes`.

### Gateway listener ports

Axle has one plain-HTTP and one HTTPS listener, and does not know which ports of a `Service` lead there. A `Gateway` listener on any other port gets `Accepted: False` with reason `PortUnavailable`, since it would otherwise be served on the public port.

- By default, HTTP listeners may use port 80 or the port of the HTTP listener of Axle, and HTTPS listeners 443 or the port of `--listen`. This suits running without a `Service`. The manifests here only allow 80 and 443, as 8080 and 8443 are likely to be meant for internal listeners.
- A Gateway that uses both ports of a protocol gets only 80 or 443, because Axle cannot tell requests to them apart.
- With another mapping, such as a `Service` port 8888 or a `NodePort`, list all ports that lead to Axle: `--gateway-http-ports=80,8888`. This replaces the defaults, and listeners on all these ports are served on all of them.

### Client certificates

`spec.tls.frontend` of a Gateway verifies the clients of its HTTPS listeners, for all ports (`default`) or single ones (`perPort`):

```yaml
spec:
  gatewayClassName: axle
  tls:
    frontend:
      default:
        validation:
          caCertificateRefs:
            - { group: "", kind: ConfigMap, name: client-ca } # key ca.crt
          mode: AllowValidOnly
```

- `caCertificateRefs` name ConfigMaps, or Secrets of type `kubernetes.io/tls`, with the CAs as PEM in the key `ca.crt`. Those in other namespaces need a `ReferenceGrant`. There are no revocation lists.
- `AllowValidOnly`, the default, refuses the TLS handshake of all others. `AllowInsecureFallback` serves everybody except those with certificates of more than 16 KiB, and the Gateway then has the condition `InsecureFrontendValidationMode`.
- Backends get the identity in the certificate as `X-Client-Cert-Subject` and `X-Client-Cert-San`, but only if it is valid. What clients send in these headers is removed. With `AllowInsecureFallback`, a backend has to check for them itself.
- **If none of the CAs can be used, the listener refuses all clients**, reports `Accepted: False` with reason `NoValidCACertificate`, and keeps its hostname. If only some cannot be used, the others count, and `ResolvedRefs` is `False`.
- **A hostname whose clients have to be verified is never left to a wider listener.** If such a listener cannot be used for another reason, because of a limit, its port, or a Gateway that does not fit into the memory of its namespace, it says so in its status, and nobody is served its hostname over HTTPS, not even by later listeners with the same `hostname`. The exception is a listener that is refused for what it says itself, such as a port that does not lead to Axle: another listener of the namespace with the same `hostname` that can be used decides then, also if it does not verify clients. **If Axle cannot read a Gateway, or cannot even keep its hostnames, it serves nothing over HTTPS for all Gateways of this namespace**, also if none of them verifies clients, as it cannot know that. A Gateway beyond a limit keeps selectors of up to 16 labels and values for this; its listeners with larger ones take no routes. This takes a Gateway with more than 20000 list entries, or so many that do not fit into `--max-namespace-bytes` that not even their hostnames do (200 Gateways, or 512 KiB together).
- **When the CAs change**, connections with a certificate that is no longer valid are closed at once, with their requests and WebSockets. If none is left, for example because the `ConfigMap` was deleted, all of them are, so replace a CA instead of deleting and creating it again. With `AllowInsecureFallback`, all connections stay open: requests and WebSockets that are running go on with the identity that was valid when the client connected, and its next request gets a `421`. When a hostname verifies its clients for the first time, connections without a certificate get a `421` for their next request, but requests and WebSockets that are already open go on until they end.
- Clients are verified **for each hostname**, as Axle serves all ports together. Of listeners in one namespace with the same hostname but other CAs or modes, only the first one is used, and the others report `HostnameConflict`. So use different hostnames for ports with different settings.
- A request for such a hostname on a connection that was made for another one, or over HTTP/3, gets a `421`, whereupon browsers connect again. Its answers do not offer HTTP/3. Other hostnames still use it.
- **Plain HTTP has no certificates**, so do not add a listener for it with the same routes, except to redirect. A hostname that belongs to an older Ingress is not served over HTTPS by routes of such a listener, since the clients of the Ingress are not verified.
- `spec.tls.backend`, a client certificate of Axle for backends, is not supported, which is logged.

### TLS to backends

Axle connects to a backend over TLS if there is a `BackendTLSPolicy` for its Service, or if `appProtocol` of its port is `https`, `wss` or `grpcs`, or `axle.io/backend-protocol` is. **It always verifies the certificate.** Without the settings below, this needs one from a public CA that is valid for the *addresses of the pods*, which hardly any has. This is logged for the Service, and requests get a `502`.

A `BackendTLSPolicy` is for all routes and Ingresses that use a Service in its namespace.

> **With `--mode=ingress`, Axle does not read policies**, and an Ingress reaches such a Service over plain HTTP, or as `appProtocol` says. Use the annotations below there.

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: BackendTLSPolicy
metadata:
  name: orders
spec:
  targetRefs:
    - { group: "", kind: Service, name: orders, sectionName: https } # name of a port, or all without it
  validation:
    hostname: orders.internal.example.com # in the certificate, and sent as SNI
    caCertificateRefs:
      - { group: "", kind: ConfigMap, name: internal-ca } # key ca.crt
    # or for public CAs: wellKnownCACertificates: System
```

- One with a `sectionName` comes before one for the whole Service. Between equal ones, the oldest counts, and the others report `Accepted: False` with reason `Conflicted`.
- **A Service with a policy is never reached without TLS or verification.** If the policy cannot be used, because no CA is valid or it uses `subjectAltNames` or `options`, which Axle does not support, requests to the Service fail: with a `500` for routes, and a `503` for Ingresses. The reason is in the status and in the log.
- If a policy names a port that the Service does not have, for example after it was renamed, all ports without a policy of their own fail in the same way, as it could be for one of them. The policy reports `TargetNotFound`.
- The CAs of one backend can take 128 KiB in memory together, which is about 200 certificates. All public CAs take 70 KiB. More count as a CA that cannot be used, also for the annotations below.
- The status names each Gateway with a route to the Service. A policy that only Ingresses use has none.

For a backend of an Ingress, annotations do the same without the Gateway API, and come before a policy:

| Annotation | Meaning |
| --- | --- |
| `axle.io/backend-ca-secret` | Secret with the CAs in the key `ca.crt`, in the namespace of the Ingress and of type `kubernetes.io/tls`, as cert-manager creates them. Without it, public CAs count |
| `axle.io/backend-server-name` | The name in the certificate of the backend, which is also sent as SNI. The default is `<service>.<namespace>.svc` |

One of them is enough for TLS, also without `axle.io/backend-protocol`. If the Secret or name cannot be used, or the protocol is one without TLS, all paths of the Ingress answer with a `503`.

### Answers without a backend

- **Weights** of `backendRefs` are shares of the requests, from 0 to 1,000,000, whatever number of pods the Services have. Each Service keeps its share if it cannot be used: requests for it get a `500` if the reference is wrong (missing Service or port, missing `ReferenceGrant`, unknown kind, unusable `BackendTLSPolicy`), and a `503` if no endpoint is ready. They do not go to the others. If all weights are 0, the answer is `500`.
- **Rules of a route with a filter that Axle does not support** answer with a `500`. This is for all matches of the rule, so that no request goes on to another rule or route without the filter. The other rules are served, and the route has the condition `PartiallyInvalid`, which names them. If no rule is left, the route reports `Accepted: False`, but still answers with a `500`, and keeps its hostnames like any other route, also from newer Ingresses of other namespaces if it is on a listener without `hostname`. A route with a *match* that is not supported, such as a regular expression, is refused as a whole.
- A request that no match of a route is for gets a `404`, also if only its method differs. A match for `GET` is not for `HEAD`.
- `timeouts` of `0s` mean no timeout. `backendRequest` alone also replaces a shorter `--default-timeout`. Mirrored requests end after 30 seconds in any case.
- **An annotation that cannot be read** is logged, and those that protect something close the Ingress: with an invalid `axle.io/rate-limit-*`, `backend-protocol`, `backend-ca-secret` or `backend-server-name`, all of its paths answer with a `503`. This includes a burst or strategy without `rate-limit-rps`. A `rate-limit-rps` of `0` means no limit. Others are not used.

### Limits

An object beyond one of these limits is ignored as a whole. The reason is logged, and reported in its status if it has one. Others are not affected.

| Object | Limit |
| --- | --- |
| Any | 8 MiB as JSON, 20000 entries in all of its lists |
| TLS `Secret` | 128 KiB `tls.crt`, 32 KiB `tls.key` (PEM), 1000 DNS names in the certificate |
| CAs in `ca.crt` | 512 KiB (PEM), 500 certificates. A Secret or ConfigMap with more is not used for CAs |
| `Ingress` | 1000 paths, 1000 `spec.tls` entries, 1000 `spec.tls` hosts |
| Path in an `Ingress` or route | 1024 bytes. Of an Ingress, only this path is ignored |
| `Gateway` | 64 listeners, 64 `certificateRefs` per listener, 1000 labels and values in the selector of a listener, 16 `caCertificateRefs` for each port and the default |
| `BackendTLSPolicy` | 16 `targetRefs`, 16 `caCertificateRefs`. If one of a namespace is beyond a limit, Services in it without another policy cannot be used, as it could be for them |
| `Namespace` | 1000 labels. One with more is not selected by any listener |
| `HTTPRoute`, `GRPCRoute` | 1000 matches, 64 hostnames, 32 `parentRefs`, 64 `backendRefs` per rule |
| `Service` | 1000 ports |
| `EndpointSlice` | 1000 endpoints, 1000 ports |
| `ReferenceGrant` | 64 entries each in `from` and `to` |

As a user can create any number of objects, there are two limits for all objects of a namespace together:

- `--max-namespace-bytes` (`32Mi`) for the memory that the objects take, which can be many times their size as YAML. Labels, annotations and Secret keys that Axle does not use are not kept. The status counts with 2 KiB for each `parentRef` and listener, each name in a certificate with 64 bytes more, and its private key with three times its file. Objects that do not fit are ignored. Which ones can differ between replicas, and once there is room again it takes up to five minutes until they are used. Up to 200 of them for each kind, and 512 KiB together, are kept without their content to report this in their status. Hosts of ignored objects are not known, so requests for them can reach a wildcard of someone else.
- Half of `--max-namespace-bytes` for the settings of the routes that are made of these objects, such as hostnames, paths, prefixes, matches, headers, CORS origins, and 120 bytes for each address of a `Service`. What all matches of a rule, all paths of an Ingress, or all routes to a `Service` share counts once. A Service with a `BackendTLSPolicy` or the annotations for TLS counts with about 16 KiB more, a listener that verifies clients with 8 KiB, and a combination of several CA references with twice the size of their certificates. The settings of one Ingress, rule or match may take 64 KiB, which is enough for about 500 CORS origins. An Ingress or route with more is refused as a whole.
- `--max-namespace-routes` (`5000`) for the pairs of hostname and path that its Ingresses and routes add. These also count as one route each: a rule without paths, a listener, and 16 names in `spec.tls[].hosts` or in its certificate, whichever are more. Of hostnames that routes have to compare with those of listeners, a namespace may have 1000 pairs for each route of this limit.

Routes of Gateways count first, then Ingresses, the oldest ones first. A route that does not fit gets `Accepted: False` with reason `RouteLimitExceeded` and the limit in the message. An Ingress that does not fit keeps the address in its status, so that DNS records which depend on it are not deleted, but its hosts get a `404`, up to as many of them as the limit for routes. If only the addresses of a `Service` do not fit, the paths to it get a `503`.

> **A route that does not fit does not keep its hostnames** on a listener without `hostname`. Then others can take them, or a wildcard of someone else answers. For names that must stay with a team in any case, add a listener with this `hostname` to the Gateway.

**As a rule of thumb**, an application with an Ingress, a `Service`, an `EndpointSlice` and a certificate takes 15 KiB, so that a namespace has room for about 2000 of them. One with 500 Ingresses of 4 paths each, 500 Services, 200 certificates and 2000 EndpointSlices for 40,000 pods fits into half of the default limits.

Rate limits of Ingresses remember up to 100,000 clients for all routes of a namespace together, which takes up to 8 MiB. They are forgotten once their limit has recovered completely, or was changed. Further clients share one limit until then, ten times as high.

Highest memory use of `axle kube`, measured on x86-64, where it takes 23 MiB without any objects. The namespaces fill their limits, all objects are read again while the old configuration is still in use, 1000 small requests wait for an answer, and two clients read the metrics. The row for one namespace includes the fields for `BackendTLSPolicy`, client certificates and `Selector`. The other two were measured before these were added:

| Untrusted namespaces | Filled with the worst single field | Filled with the worst combination found |
| --- | --- | --- |
| 1 | 400 MiB | 470 MiB |
| 3 | 850 MiB | 1.0 GiB |
| 10 | 1.9 GiB | 2.4 GiB |

**One untrusted namespace with 1000 small waiting requests fits into 512 MiB, the limit in the manifest**, whichever of about 300 ways to fill its limits it uses. **This leaves only about 40 MiB** for the buffers of the kernel, or more requests: 2000 of them took 550 MiB. **On a node with only two cores, or whose cores are busy, it does not fit**: the worst combination took up to 600 MiB there, as the allocator gives back less. So raise the limit to 768 MiB if you do not trust all users, or expect a namespace that full on such a node. Anyone who has a slow backend can cause them, and others that take more, as there is no limit of waiting requests for each namespace:

| Each request | Takes until the answer |
| --- | --- |
| Small | 70 KiB |
| With headers of 240 KiB over HTTP/1.1. Up to 128 KiB are always accepted, and up to 256 KiB if enough of them arrives at once | 700 KiB |
| With a body of 64 KiB, the largest that is kept for `axle.io/retries` | 230 KiB |
| Whose answer of 256 KiB, the largest that is not streamed, nobody reads | 130 KiB, up to `--write-timeout` |
| An upload over HTTP/2 to a backend that does not read it. The client can send 1 MiB for all uploads of a connection | 1.5 MiB |
| Whose large answer from an `h2c` or gRPC backend nobody reads | 850 KiB, up to `--write-timeout` |
| HTTP/3 connection with 8 uploads to backends that do not read them. The client can send 2 MiB for all uploads of a connection, so two such uploads make its other requests wait | 5.5 MiB |
| Each one since a change of its route | up to 200 KiB more, for the settings and addresses it was sent with, and up to 128 KiB for the CAs of its backend |

Bodies for mirrors take 32 MiB for all requests together. Beyond that, requests are answered but not mirrored. To measure this yourself, run `cargo test --profile ci-release --locked --test suite k8s_memory -- --ignored --nocapture`.

> **The buffers of the kernel are not part of these numbers, but count for the memory limit of the container.** They take up to 2.5 MiB for each connection whose other side does not read, which is more than Axle itself needs for it. With a limit of 512 MiB, 200 uploads to a backend that does not read them, or 200 clients that do not read a large answer, were enough for the kernel to end the process. The third value of the sysctl `net.ipv4.tcp_wmem` limits this, 4 MiB by default, but also the throughput of connections with a high latency.

`--max-connections` limits them only roughly, and has a price, so **more memory is the better choice if you do not trust all users**:

- All namespaces share the limit. One user with a slow backend can hold all of it, and then new connections of everybody else wait.
- It is divided among the worker threads, one per CPU, so new connections can wait at a busy one while others have room.
- With `--http3`, only half of it is left for TCP, and the other half is for HTTP/3.
- HTTP/2 and HTTP/3 connections can have many requests at once.

There is no memory limit over all namespaces either, so with more that are not trusted, raise it by about 300 MiB for each further one, which is 1.4 GiB for 3 and 3.4 GiB for 10 with a reserve of 256 MiB, lower the limits, or set a `ResourceQuota` (`count/secrets`, `count/services`, `count/ingresses.networking.k8s.io`).

Changes are applied at once after a quiet time. If a namespace goes on changing its objects, its next changes wait for 0.25 seconds, and twice as long after each further update with changes of it, up to four times as long as the last update took and at most five seconds. After ten quiet seconds this starts again. Changes of other namespaces only wait for the update that is running, up to 0.25 seconds, and their own update. Several namespaces that take turns get around the pauses, also if they belong to the same user, but the 0.25 seconds always stay. A request only keeps its own route in memory while it waits for an answer, not all routes of the configuration it came in with.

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
- **Network policy**: Public traffic is only allowed from pods labelled `app.kubernetes.io/name: ingress-nginx` in the namespace `ingress-nginx`, so adapt this to your ingress controller. **Axle itself only reaches pods with the label `axle.io/upstream: "true"`**, in any namespace, and DNS. Add this label to your backends, and to Redis or an OpenTelemetry collector, or requests to them time out. For addresses outside of the cluster, such as an identity provider, add a rule with an `ipBlock`.
- **Admin isolation**: `server.admin_listen: 0.0.0.0:9090` serves `/__health` (startup/liveness probes), `/__ready` (readiness probe returning `503` when draining or awaiting DNS discovery), and `/__metrics` (Prometheus scrape annotations). The public `Service` exposes only port `80 -> 8080`, and `NetworkPolicy` restricts port `9090` to the `monitoring` namespace.
- **Hardened runtime**: non-root UID `65532`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `RuntimeDefault` seccomp, topology spread across hosts and zones, HPA (2–10 replicas at 70% CPU), and PDB (`minAvailable: 1`).
- **Config updates**: Editing `axle-config` does not automatically reload running pods. Prefer a Kustomize overlay using `configMapGenerator` (hashed ConfigMap name triggers automatic zero-downtime rolling updates), or run `kubectl rollout restart deployment/axle`.

See [USAGE.md Section 13](../../USAGE.md#13-deploying-to-kubernetes) for detailed resource rationale, probe tuning, and Kustomize overlay guidance.
