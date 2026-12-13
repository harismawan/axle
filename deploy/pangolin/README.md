# Replacing Traefik with Axle in Pangolin DMZ

`axle pangolin` is a zero-dependency, pure-Rust drop-in replacement for Traefik in [Pangolin](https://github.com/fosrl/pangolin) DMZ deployments.

## What It Replaces (100% Parity)

| Traefik Component in Pangolin | Axle Native Equivalent |
| --- | --- |
| `providers.http` (`/api/v1/traefik-config` + Bearer token) | Built-in poller with SHA-256 diff & atomic `ArcSwap` hot-swap |
| `providers.file` (`dynamic_config.yml`) | `--dynamic-config=/etc/traefik/dynamic_config.yml` (or `--dashboard-domain=...` auto-synthesis) |
| `fosrl/badger` plugin (`v1.8.0`) | Native Rust Badger middleware (`exchange-session`, `verify-session`, `Set-Cookie` forwarding, `302`/`307`/`308` redirects, `401` Basic + HTML challenge, `Remote-*` identity headers, session cookie/query stripping, Cloudflare real-IP + anti-spoofing) |
| Traefik v3 Rules (`Host`, `HostRegexp`, `Path`, `PathPrefix`, `PathRegexp`, `ClientIP`, `!`, `&&`, `||`, `priority`) | Zero-dependency Traefik v3 rule parser + ReDoS-bounded regex engine |
| Middlewares (`redirectScheme`, `headers`, `stripPrefix`, `addPrefix`, `replacePathRegex`, `passTLSClientCert`, `rateLimit`, `chain`) | Native middleware pipeline + `noop@internal` support |
| `certificatesResolvers` (Let's Encrypt HTTP-01 & DNS-01) | Pure-Rust RFC 8555 ACME v2 client (HTTP-01 on port 80, built-in Cloudflare DNS-01 + `--acme-dns-hook` for wildcards, automatic renewal, **automatic migration import from existing Traefik `acme.json`**) |
| Per-resource mTLS (`tls.options` inline CA PEMs + `passTLSClientCert`) | Per-SNI `LazyConfigAcceptor` client cert verification + `X-Forwarded-Tls-Client-Cert-Info` |
| Sticky session cookies (`p_sticky`) & upstream TLS SNI (`serversTransport`) | Native sticky cookie LB + per-service `serverName` / `insecureSkipVerify` |
| Raw TCP & UDP resources (`tcp.routers`, `udp.routers`, `pp-transport-v1/v2`) | Dynamic L4 TCP/UDP listener manager (auto-binds/unbinds ports without restart!) with outbound HAProxy PROXY protocol v1/v2 |

## Quick Migration From Traefik

1. In your Pangolin `docker-compose.yml`, replace the `traefik:` service with the `axle:` block from [docker-compose.yml](./docker-compose.yml).
2. By default the compose snippet sets `user: "0:0"` (matching Traefik) so Axle can immediately bind ports `80`/`443` and import Traefik's `0600 root:root` `/letsencrypt/acme.json`. To run Axle as its default non-root distroless user (`65532:65532`), remove `user: "0:0"`, add `sysctls: ["net.ipv4.ip_unprivileged_port_start=0"]` to the `gerbil` service (whose network namespace Axle shares), and run `chown -R 65532:65532 ./config/letsencrypt`.
3. On first startup, Axle automatically imports valid certificates from `/letsencrypt/acme.json` if present so existing Let's Encrypt certs continue serving immediately.
4. Run `docker compose up -d axle`.
