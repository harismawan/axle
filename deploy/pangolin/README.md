# Replacing Traefik with Axle in Pangolin DMZ

`axle pangolin` is a zero-dependency, pure-Rust drop-in replacement for Traefik in [Pangolin](https://github.com/fosrl/pangolin) DMZ deployments.

## What It Replaces

| Traefik Component in Pangolin | Axle Native Equivalent |
| --- | --- |
| `providers.http` (`/api/v1/traefik-config` + Bearer token) | Built-in poller with SHA-256 diff & atomic `ArcSwap` hot-swap |
| `providers.file` (`dynamic_config.yml`) | `--dynamic-config=/etc/traefik/dynamic_config.yml` (or `--dashboard-domain=...` auto-synthesis) with live file watching (including `@file` CA/cert paths) |
| `fosrl/badger` plugin (`v1.8.0`) | Native Rust Badger middleware (`exchange-session`, `verify-session`, `Set-Cookie` forwarding, `302`/`307`/`308` redirects, `401` Basic + HTML challenge, `Remote-*` identity headers, session cookie/query stripping, Cloudflare vs explicit `trust_ip` real-IP anti-spoofing) |
| CrowdSec bouncer (`crowdsec-bouncer-traefik-plugin`) | Native CrowdSec middleware (`live` & `stream` LAPI modes, 16-shard cache, Turnstile/hCaptcha/reCAPTCHA challenges, AppSec WAF inspection, custom LAPI/AppSec TLS) + Traefik-compatible JSON Lines `--access-log-file` |
| GeoBlock plugin | Native zero-copy MaxMind DB v2 (`.mmdb`) GeoBlock middleware |
| Traefik v3 Rules | Zero-dependency parser & ReDoS-bounded regex engine: `Host`, `HostRegexp`, `Path`, `PathPrefix`, `PathRegexp`, `Header`, `HeaderRegexp` (legacy `Headers`/`HeadersRegexp` aliases), `Method`, `Query`, `QueryRegexp`, `ClientIP`, `!`, `&&`, `||`, `priority`, `--allow-encoded-slash`; per-router `ruleSyntax: v2` (gorilla/mux templates like `HostRegexp(`{sub:[a-z]+}.example.com`)`, `HostHeader`, multi-pair `Query`) and `--default-rule-syntax` (`core.defaultRuleSyntax`) for HTTP and TCP routers |
| Traefik v3 HTTP Middlewares | `redirectScheme`, `redirectRegex`, `headers` (incl. `allowedHosts` + `hostsProxyHeaders` from trusted proxies, `sslProxyHeaders`-gated HSTS/`publicKey`, `customBrowserXSSValue`, `contentSecurityPolicyReportOnly`, `isDevelopment`; unknown/v2-only keys such as `sslRedirect` fail closed), `stripPrefix`, `stripPrefixRegex`, `addPrefix`, `replacePath`, `replacePathRegex`, `compress` (`encodings` order for `gzip`/`br`; `zstd` is skipped), `circuitBreaker`, `retry`, `rateLimit` (incl. `redis` with one shared single-node backend; falls back to per-node limits while Redis is down; commands time out after 50 ms unless `readTimeout` is set), `ipAllowList`/`ipWhiteList`, `basicAuth` (constant-time + bounded blocking pool), `digestAuth` (RFC 7616 `qop="auth"` + sliding-window replay guard), `forwardAuth` (`trustForwardHeader` gated on `--trusted-proxies`, `preserveLocationHeader`, `preserveRequestMethod`), `buffering`, `inFlightReq`, `errors` (incl. `statusRewrites`), `grpcWeb` (`allowOrigins` applies to gRPC-Web calls only and allows credentials for listed origins, not for `*`), `contentType`, `passTLSClientCert`, `chain`, `noop@internal`, `--web-middlewares`, `--websecure-middlewares` |
| HTTP Services & Transports | `loadBalancer` (`strategy`: `wrr`, `p2c`, `leasttime` (least in-flight), `hrw` client-IP rendezvous hashing), `weighted`, `mirroring`, `failover` (its fallback is not used when nested in a `weighted` service with several children), active `healthCheck` (`http`/`grpc` mode, `method`, `unhealthyInterval`), `passiveHealthCheck` (`maxFailedAttempts` consecutive failures eject for `failureWindow`), sticky session cookies (`p_sticky`), `h2c`/gRPC, `serversTransport` (`serverName`, `rootCAs`, mTLS `certificates`, `insecureSkipVerify`, `disableHTTP2`, `forwardingTimeouts`), inbound `--proxy-protocol` |
| HTTP/3 (QUIC) | Native `quinn` + `h3` HTTP/3 listener (`--http3`, `--http3-advertised-port`) with automatic `Alt-Svc` advertisement |
| `certificatesResolvers` (ACME v2) | Pure-Rust RFC 8555 ACME v2 client: HTTP-01, TLS-ALPN-01 (`--acme-challenge`), per-resolver challenges (`--acme-resolver`), EAB (`--acme-eab-kid`/`--acme-eab-hmac`), 7 native DNS-01 providers (`cloudflare`, `digitalocean`, `porkbun`, `hetzner`, `duckdns`, `desec`, `route53`) + `webhook` + `--acme-dns-hook`, `tls.certificates`/`tls.stores`, automatic migration import from & optional export (`--acme-export-traefik-json`) to Traefik `acme.json` |
| Per-resource mTLS & TLS Options | Per-SNI `LazyConfigAcceptor` client cert verification (`tls.options` inline/file CAs, min version, curves) + `X-Forwarded-Tls-Client-Cert(-Info)` |
| Raw TCP & UDP Resources | Dynamic L4 TCP/UDP listener manager (hot-binds/unbinds ports without restart): `HostSNI`/`HostSNIRegexp`/`ClientIP`, TLS passthrough & termination (with per-route `tls.options`), TCP `ipAllowList`/`inFlightConn`, TCP/UDP `weighted` services, TCP `serversTransport` (`dialTimeout`, `dialKeepAlive`, `terminationDelay`, `tls` with `serverName`/`rootCAs`/`certificates`/`insecureSkipVerify` for `servers[].tls: true`), outbound HAProxy PROXY protocol v1/v2 (`pp-transport-v1`/`v2`), `--l4-bind-ip`, custom `--tcp-entrypoint`/`--udp-entrypoint` |
| Traefik API, Health & Metrics | Read-only Traefik v3 REST API (`--traefik-api`, `--traefik-api-listen`, secret-redacted), `--ping-on-web` (`/ping`), Traefik-compatible Prometheus metrics (`--traefik-metrics` + `axle_traefik_metrics_overflow_total`), push exporters for the same metrics (`--metrics-statsd-*`, `--metrics-datadog-*`, `--metrics-influxdb2-*`, `--metrics-otlp-*` over OTLP/HTTP JSON, `--metrics-push-interval`), access log format/filters/fields (`--access-log-format`, `--access-log-status-codes`, `--access-log-min-duration`, `--access-log-retry-attempts`, `--access-log-field*`, `--access-log-header*`; credential headers are always redacted), per-router `observability` (`accessLogs`, `metrics`, `tracing`), and OpenTelemetry OTLP tracing (`--tracing-enabled`, `--tracing-endpoint`, `--tracing-protocol`, `--tracing-service-name`, `--tracing-sample-ratio`, `--tracing-trust-incoming`) |

## Reusing Traefik's Static Config

`--traefik-config=/etc/traefik/traefik_config.yml` translates Traefik's static file into the equivalent `axle pangolin` flags at startup. It covers `entryPoints` (addresses, middlewares, HTTP to HTTPS redirect, HTTP/3, trusted IPs, PROXY protocol, idle/write timeouts), `providers.http`/`file`, `certificatesResolvers`, `api`, `ping`, `log`, `accessLog`, `metrics`, `tracing`, `serversTransport`, and `core.defaultRuleSyntax`.

- Precedence: explicit flags, then the imported file, then environment variables and defaults. List flags such as `--trusted-proxies` add to the imported values.
- Settings without an Axle equivalent print a `warning: --traefik-config: ...` line on stderr. Review these once when migrating.
- `forwardedHeaders.insecure` and `proxyProtocol.insecure` are never imported; name the proxies instead.
- `api` is imported only with `insecure: true`. A secure Traefik API needs a router to `api@internal`, which Axle does not have; pass `--traefik-api` to serve it on `--admin-listen`.
- `serversTransport.insecureSkipVerify: true` is imported and disables upstream certificate verification globally, as in Traefik. Add `--verify-upstream-tls` to keep verification on.
- Imported on/off flags have no "off" form, except that `--verify-upstream-tls` cancels `--insecure-skip-verify` and `--no-tls` drops the imported redirect and HTTP/3. Edit the Traefik file to turn others off.
- If `accessLog.filePath` is imported (for example `/var/log/traefik/access.log`), mount that directory as a volume: the Compose service uses a read-only root filesystem.
- Only YAML is supported, and changes need a restart.

`--https-redirect` (also set by the import) only redirects hosts named by a router `Host`/`HostRegexp` rule; other hosts get `404`, so it cannot be used as an open redirect.

## Configuration Limits

- **Polled document (`@http`):** object keys and strings may be at most 16 KiB, or 512 KiB in CA certificate fields (`rootCAs`, `caFiles`, `crowdsecLapiTLSCertificateAuthority`). A larger one rejects the whole document and the previous configuration stays active.
- **Service expansion (all routers):** resolving one router's service may use 65,536 units, and all resolutions of a provider together 1,048,576. `@file` and `@http` have separate totals.
  - A unit is one service, listed child, server, or root CA, or 256 bytes of configuration.
  - The `rootCAs` of an HTTP `serversTransport` are parsed once and shared. They count once, against a limit of 65,536 units of their own and the total of the provider that defines the transport, not against each router.
  - An `errors` middleware resolves its own service once for all routers that use it. This counts in the same way, against `@http` if the middleware or the service is defined there, otherwise against `@file`.
  - A router compiled separately for HTTP and HTTPS (different `--web-middlewares` and `--websecure-middlewares`, or a middleware that depends on the scheme, such as `redirectScheme`) resolves its service twice.
  - HTTP routers are resolved first, then TCP, then UDP, each in name order. Routers beyond a limit fail closed with a logged warning.
- **Durations:** values over 64 characters are invalid.
- **Middlewares (all routers):** a router's middleware list may expand to at most 1024 entries through `chain`; beyond that the router fails closed. TCP routers may list at most 1024 middlewares; a router with more stays bound to its ports and rejects every connection.
- **Weighted TCP/UDP services:** at most 1024 distinct servers.

Limits on single settings (all routers):

| Setting | Limit | Above the limit |
| --- | --- | --- |
| `tls.options.*.alpnProtocols` | 16 different names of up to 255 bytes | Hosts and routes using the option reject connections |
| `headers` middleware | 1024 custom header entries per middleware, and 1024 set or removed headers in total per router | Router answers `500` |
| `stripPrefix` `prefixes` and `stripPrefixRegex` `regex` | 1024 entries in total per router, counting repeated middlewares each time | Router answers `500` |
| `forwardAuth` `authResponseHeaders`, `authRequestHeaders` and `addAuthCookiesToResponse` | 1024 entries in total per router, counting repeated middlewares each time | Router answers `500` |
| Path after any rewrite | 65,534 bytes | Request is answered with `414` |
| `redirectRegex` target | 4 times the length of the requested URL, but at least 65,536 bytes | Request is answered with `414` |
| Regexes and `Query` rules when finding the route | See [below](#regex-limits) | Request is answered with `414`, or `431` if header values took most of the work; a TCP connection is closed |
| Regexes that rewrite the path, and `redirectRegex` | See [below](#regex-limits) | Request is answered with `414` |
| `authResponseHeadersRegex` of `forwardAuth` | See [below](#regex-limits) | Request is answered with `431` if the client's header names take too much work, with `502` if those of the auth server do |
| `replacePathRegex` and `redirectRegex` `replacement` | References to 64 different groups. A letter or digit outside ASCII directly after `$1` or `$name` is invalid, write `${1}` or `${name}` | Router answers `500` |
| `rateLimit` `sourceCriterion.requestHeaderName` | 256 bytes | Router answers `500` |
| `Host` set through `customRequestHeaders` | 260 bytes | Ignored, the client's `Host` is forwarded |
| `healthCheck.hostname`, `Host` in `healthCheck.headers` | 260 bytes | Ignored |
| `healthCheck.path` | 2048 bytes | No active health check |
| `healthCheck.method` | 32 bytes | Ignored, `GET` is used |
| `healthCheck.headers` | 8 KiB, counting 32 bytes extra per entry | Further entries are skipped |

Replacements follow Go's `Regexp.Expand`, as in Traefik: `$name` takes all letters, digits and underscores that follow, so `$1abc` means `${1abc}`, which is empty unless a group has that name. Write `${1}abc` instead.

### Regex Limits

Matching takes one step of about 2 to 3 ns for each alternative a regex follows at each character, and more for characters outside ASCII. A request that needs more steps than this is rejected, because it is not known which router it belongs to or what its path becomes; no other router is tried. The first time, and then at most once a minute, a warning names the router whose regex reached the limit.

- **Finding the route** of a request may take 40 million steps for all routers tried, about 0.1 s. A CORS preflight to a router without a CORS policy of its own is matched twice, once for the requested method and once as `OPTIONS`, within the same limit. Steps beyond 10 per byte of input, which simple regexes such as `/admin` (3), `.*\.php` (7) or `(?i)bot|crawler|spider` (9) do not need, are limited to 4 million in total. So 500 routers with such regexes can handle an 8 KiB path or header, while a single regex like `(a{1000}){4}b` fails on a path of a few KiB.
- **Rewriting the path** with all `replacePathRegex` and `stripPrefixRegex` middlewares of a router, and `redirectRegex`, may take 4 million steps each, about 40 ms at most.
- **Checking the `Origin`** against `accessControlAllowOriginListRegex` may take 4 million steps. An origin that needs more is not allowed, but the request is not rejected. The two checks for `authResponseHeadersRegex` have the same limit.

If ordinary requests reach the limit, put `Host(...)` in the rule, so that only routers for that host are tried, anchor the regexes with `^`, or use `PathPrefix`.

## Not Supported

- The Traefik dashboard UI (the read-only REST API is available).
- Traefik's plugin runtime (Yaegi/WASM). Badger, CrowdSec, and GeoBlock are built in; middlewares using other plugins fail closed.
- `zstd` compression, Redis Cluster for `rateLimit.redis`, `peerCertURI`/SPIFFE for TCP upstreams, the TCP `ALPN` matcher, and OTLP/gRPC metrics (use OTLP/HTTP).

## Upstream TLS Verification (Secure by Default)

`axle pangolin` verifies upstream HTTPS certificates by default. If your Pangolin stack proxies to internal HTTPS backends using self-signed certificates:

- **Recommended (scoped):** Configure per-service `serversTransport` (`rootCAs` or `insecureSkipVerify: true`) in your Traefik dynamic config.
- **Global opt-in:** Pass `--insecure-skip-verify` to `axle pangolin` (`--verify-upstream-tls`, the default, cancels an earlier or imported `--insecure-skip-verify`).

## Large and Shared Configurations

- Middlewares, `tls.options` and `serversTransport` certificates are translated once per configuration reload and shared by every router that references them, so a large `ipAllowList` or CA bundle is not multiplied by the number of routers. Each HTTPS host, and each TCP route on its first connection, still builds its own TLS configuration from the shared options. The server lists of HTTP services and the rules are copied for each router, server lists within the [limits above](#configuration-limits). TCP and UDP server lists are shared by all routers and ports that use the service.
- Rate limits, circuit breakers, `digestAuth` nonces, `forwardAuth`/`errors` connection pools, `errors` round-robin positions and TLS session caches stay separate per router, host or TCP route. `inFlightReq` and TCP `inFlightConn` count all routers and ports that use the same middleware together, and go on counting across reloads: what was open before still counts, also after the `amount` has changed. With a lower one, nothing is closed, but nothing new is let in until enough has ended. `inFlightReq` starts anew when its `sourceCriterion` changes.
- Repeating a middleware in one router does not repeat its work on every request or connection where that cannot change the result: `ipAllowList` (HTTP and TCP), `basicAuth`, `headers`, `redirectRegex`, `errors`, `inFlightReq`, Badger, CrowdSec and GeoBlock. Every use counts for `digestAuth`, `forwardAuth`, path rewrites and TCP `inFlightConn`. A `basicAuth` runs again after one that removes or replaces `Authorization`.
- Local files, including those of TCP `serversTransport` entries, are read again on every reload, but not once per router.
- A `serversTransport` whose client certificate or key cannot be loaded makes only services that use it fail: every HTTP service, but only those TCP services that connect with TLS. A certificate that does not belong to the key fails only the services that connect with TLS (an `https://` server, an HTTPS health check, or a TCP server with `tls: true`). HTTP services answer `503`, routers with an `errors` middleware pointing at such a service answer `500`, and TCP routers keep their ports but reject new connections, while open tunnels stay open. The same holds for the `rootCAs` files of a TCP `serversTransport`. Everything else is applied, and the services work again at the next poll after the files are fixed. All this applies only to a certificate and key that have not been loaded yet: once they have, the last usable pair stays in use, with a logged warning, while its files are missing, unreadable or do not belong together, for example because only one of them has been replaced. The new pair is used from the next poll on after both files are fine. The previous pair is dropped when the configuration no longer names these paths, or Axle restarts. CA files are not kept like this.
- Client CA files (`clientAuth.caFiles`) are also checked by a task of their own every `--poll-interval`, so a change applies within one interval plus the time to read the files and rebuild the TLS state. This does not depend on the Pangolin server answering, on the configuration being valid, or on a usable server certificate. When a file changes on disk, new handshakes use the new contents and sessions can no longer be resumed. The certificates of all open connections that were asked for one are checked again, and connections whose certificate is no longer accepted are closed with everything in progress: requests, responses, WebSockets and terminated TCP tunnels, over HTTP/1.1, HTTP/2 and HTTP/3. Changes that come with a new configuration apply as soon as that does, and connections that were being opened meanwhile are checked as well. Other open HTTPS connections to the affected hosts stay, but further requests on them get `421 Misdirected Request`, so that clients connect again.
  - The same happens when `clientAuth` itself changes. A connection without a certificate is closed when an optional one becomes required.
  - Not closed are connections whose certificate has only expired since they were opened, those to a host or route that has been removed (a removed HTTPS host counts as one with the options of a wildcard host that matches it, or else with `tls.options.default`) or no longer asks for certificates, and those to a host that did not ask for one when they were opened: Axle does not know them, so they stay open when client authentication is added.
  - Each connection to a host or route with client authentication needs a second file descriptor. If there is none left, the connection is refused with a warning.
- While a client CA file is missing or invalid, its hosts and routes reject connections. They accept them again at the next check after the file is back. Open connections stay meanwhile, because that revokes nothing.
- Files on storage that does not answer, such as a network mount whose server is gone, are given up after 10 seconds without any progress. When several files are read one after the other, the ones after the first that is given up get only a quarter of a second each, and waiting for all that are given up ends after a minute; the others follow the next time. A file that only is slow gets more time once it has answered late, up to a minute. Each file is judged by itself, wherever it is, and one warning is logged for each.
  - A blocked file is skipped, without waiting, until its storage answers. In case the storage has been replaced meanwhile (`umount -l`), it is also tried again after a minute, then at intervals that double up to an hour. Of several blocked files in one directory, one is tried at a time, and the others follow at once when it answers.
  - So a change of a healthy file is noticed one `--poll-interval` later than usual at most, plus the waiting described above when other files have just stopped answering (typically 10 seconds), and a quarter of a second for each retry.
  - The kernel does not let go of a thread that is blocked like this. At most 16 are left behind for each file and 256 in total, retries stop at 128. Then blocked files are only read again when a thread returns, or after a restart, and with 256, no other file is read either, with a warning.
  - What this means for each kind of file:
    - Dynamic configuration (`--dynamic-config`): the one in use stays, and polled changes are still applied.
    - Client CAs, server certificates and their keys: the contents in use stay, and polled changes and changes of other client CA files are still applied. A client CA file that has never been read counts as missing.
    - Files that middlewares and `serversTransport` entries refer to (`usersFile`, CrowdSec, GeoBlock, CAs and client certificates): a changed configuration in which a router uses such a file is not applied, with a warning, because the router would fail. The running one stays until the storage answers, or until the configuration no longer needs the file. Client CAs and server certificates are still checked.
    - At startup, `--static-cert`, `--static-key`, the stored ACME certificates and an `acme.json` to import have to answer, within a minute or so. Otherwise Axle exits with an error instead of ordering certificates that it may have. A dynamic configuration that cannot be read holds back the polled one, like an unreadable file.
    - Not covered is storage for ACME certificates and access logs that stops answering while it is written to.
- A dynamic configuration file that is suddenly empty, or contains only whitespace, is taken for one that is being written: the `@file` configuration in use stays, with a warning, until there is something in it. Polled changes are still applied. To remove everything on purpose, write `{}`. A file that is read half-written, but still is valid YAML, cannot be recognized. So write a new file next to it and rename that, which replaces it at once.
- Server certificates (`tls.certificates`, `tls.stores.default.defaultCertificate`) whose new files are missing, unreadable, or do not match do not take effect. The certificate that was loaded from the same paths before stays in use. If the configuration now names other paths, the certificates that were removed in the same change stay in use, with a logged warning, until all of the new files can be loaded or are no longer configured. Every other valid certificate, from a file, `--static-cert` or ACME, takes precedence over them, for the names it covers and as the default, until it expires itself. To stop using a certificate at once, for example because its key has leaked, remove it in a change of its own. A default of the store that stays configured as an ordinary certificate remains the default until the new one can be loaded. The files are checked again every `--poll-interval`, whether or not the Pangolin server answers.
- When a certificate in use expires while another valid one is loaded, the served certificates are chosen again within one `--poll-interval`, without the expired one: names that only it covered get the default certificate, or are rejected with `sniStrict`. If no loaded certificate is valid, expiry changes nothing by itself.
- An ACME certificate is ordered as soon as a changed configuration leaves a host that has a `certResolver` without a file certificate, or when that certificate expires. A replaced certificate that is still in use counts for the hosts it is served for until 24 hours or a third of its lifetime, whichever is shorter, before it expires, but not for hosts that another valid certificate covers, so an ACME certificate that took precedence over it is renewed as usual.
- ACME certificates are renewed 30 days before they expire, or when a third of their lifetime is left if that is later (a 6-day certificate after 4 days). Certificates that become due within the next hour, or within a 24th of their lifetime if that is less, are renewed along with the first one that is due. Failed orders are retried after 1 minute, then at growing intervals of up to an hour. Hosts without a valid certificate come first, those whose orders have not failed before the others, and their certificates are used as soon as each of these groups is done, before the renewals start. A host that is added during retries or renewals comes before the rest of them. A certificate that is already due when it is issued is ordered again after half of the time it has left, but after an hour at the latest. With less than 10 minutes left, the delay starts at a minute and doubles each time instead. Hosts covered by a wildcard certificate that has just been issued are not ordered separately.
- A TCP or UDP router that lists several entry points resolving to the same port is bound to that port once.
- Warnings about invalid configuration quote shortened values. Up to 8 different middleware problems are logged per reload for each router and protocol, followed by the number not shown. Problems in `tls.options`, `headers` entries and `healthCheck` settings are logged once, not once per router.

## Quick Migration From Traefik

1. In your Pangolin `docker-compose.yml`, replace the `traefik:` service with the `axle:` block from [docker-compose.yml](./docker-compose.yml). Add `--traefik-config=/etc/traefik/traefik_config.yml` to carry over custom static settings.
2. By default the compose snippet sets `user: "0:0"` (matching Traefik) so Axle can immediately bind ports `80`/`443` and import Traefik's `0600 root:root` `/letsencrypt/acme.json`. To run Axle as its default non-root distroless user (`65532:65532`), remove `user: "0:0"`, add `sysctls: ["net.ipv4.ip_unprivileged_port_start=0"]` to the `gerbil` service (whose network namespace Axle shares), and run `chown -R 65532:65532 ./config/letsencrypt`.
3. On first startup, Axle automatically imports valid certificates from `/letsencrypt/acme.json` if present so existing Let's Encrypt certs continue serving immediately.
4. Run `docker compose up -d axle`.
