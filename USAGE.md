# Axle Usage & Configuration Guide

Panduan lengkap menjalankan **Axle API Gateway** beserta penjelasan seluruh opsi konfigurasi YAML, aturan override global → endpoint, pipeline transformasi JSON, autentikasi, resilience, dan observability.

---

## Daftar Isi

1. [CLI Commands & Signal Handling](#1-cli-commands--signal-handling)
2. [Interpolasi Environment Variable](#2-interpolasi-environment-variable)
3. [Struktur Global Config (Root)](#3-struktur-global-config-root)
4. [`server`](#4-server)
   - [`server.tls`](#41-servertls)
   - [`server.compression`](#42-servercompression)
5. [`logging`](#5-logging)
6. [`cors`](#6-cors)
7. [`rate_limit`](#7-rate_limit)
8. [`auth`](#8-auth)
   - [`auth.api_key`](#81-authapi_key)
   - [`auth.jwt`](#82-authjwt)
9. [`endpoints[]`](#9-endpoints)
   - [Aturan Inheritance & Override Global → Endpoint](#91-aturan-inheritance--override-global--endpoint)
   - [Syntax Route Path](#92-syntax-route-path)
   - [Mode `output_encoding` (`json` vs `no-op`)](#93-mode-output_encoding-json-vs-no-op)
10. [`endpoints[].backends[]`](#10-endpointsbackends)
    - [Urutan Pipeline Transformasi JSON](#101-urutan-pipeline-transformasi-json)
    - [Nested Dot-Notation (`target`, `allow`, `deny`, `mapping`)](#102-nested-dot-notation-target-allow-deny-mapping)
    - [Retry, Failover, Circuit Breaker, & Fallback](#103-retry-failover-circuit-breaker--fallback)
    - [`circuit_breaker`](#104-circuit_breaker)
11. [Built-in Operational Endpoints (`/__health` & `/__metrics`)](#11-built-in-operational-endpoints-__health--__metrics)
12. [Contoh Konfigurasi Lengkap](#12-contoh-konfigurasi-lengkap)

---

## 1. CLI Commands & Signal Handling

### Build Binary (Release)

```bash
cargo build --release
# Binary tersedia di: ./target/release/axle
```

### Validasi Konfigurasi (`check`)

Memeriksa sintaks YAML, validasi seluruh field, duplikasi route, format URI host, format dot-path, serta kompilasi router & middleware tanpa menyalakan server. Untuk contoh `axle.yaml` bawaan, set environment variable wajib `JWT_SECRET` (minimal 32 byte untuk HS256/HS384/HS512) dan `INTERNAL_API_KEY` (tidak boleh kosong):

```bash
export JWT_SECRET="change-me-to-a-32-byte-or-longer-secret-key"
export INTERNAL_API_KEY="change-me-to-an-api-key"
axle check -c axle.yaml
```

### Menjalankan Gateway (`run`)

```bash
axle run -c axle.yaml
```

Flag `-c` / `--config` bersifat opsional (default: `axle.yaml`).

### Zero-Downtime Hot Reload (`SIGHUP`)

Pada Linux/macOS, kirim `SIGHUP` setelah mengubah file YAML:

```bash
kill -HUP $(pidof axle)
```

- Axle membaca ulang, memvalidasi, dan mengompilasi konfigurasi baru.
- Jika `server.tls` aktif, Axle juga memuat ulang file sertifikat & private key TLS dari disk lalu menukar `TlsAcceptor` secara atomic untuk koneksi baru (rotasi sertifikat tanpa downtime).
- Jika valid, state aktif langsung ditukar secara atomic (`ArcSwap`) **tanpa memutus koneksi berjalan** dan tetap mempertahankan counter metrik (`axle_config_reloads_total` bertambah).
- Jika file YAML atau sertifikat TLS baru error/tidak valid, Axle mencatat error di log dan **tetap memakai konfigurasi serta sertifikat lama**.
- Perubahan field `server.*` yang terikat saat startup (`listen`, `admin_listen`, `max_connections`, `header_read_timeout`, `tls_handshake_timeout`, `http2_keep_alive_interval`, `http2_keep_alive_timeout`, `idle_timeout`, `tcp_nodelay`, `shutdown_timeout`, atau mengaktifkan/menonaktifkan `tls`) tetap membutuhkan restart proses — Axle akan mencatat `WARN` berisi daftar field yang berubah.
- State in-memory (rate limiter, circuit breaker, dan response cache) di-reset saat reload karena setiap endpoint dikompilasi ulang.

### Graceful Shutdown (`SIGINT` / `SIGTERM`)

Saat menerima `Ctrl+C` (`SIGINT`) atau `SIGTERM`, Axle berhenti menerima koneksi baru lalu menunggu koneksi aktif selesai hingga batas `server.shutdown_timeout`.

---

## 2. Interpolasi Environment Variable

Semua file YAML diproses dengan interpolasi environment variable sebelum di-parse, sehingga secret dan host tidak perlu di-hardcode:

- `${VAR}` — diganti dengan isi env var `VAR` (kosong jika tidak diset).
- `${VAR:-default_value}` — memakai isi `VAR`, atau `default_value` jika `VAR` tidak diset / kosong.

```yaml
auth:
  jwt:
    secret: "${JWT_SECRET}" # Wajib >= 32 byte untuk HS256/HS384/HS512

endpoints:
  - path: "/v1/users/{id}"
    backends:
      - hosts: ["${USERS_SVC_URL:-http://127.0.0.1:9001}"]
        url_pattern: "/users/{id}"
```

### Format Durasi

Semua field bertipe `Duration` memakai format human-readable (`humantime`):
- Contoh valid: `"50ms"`, `"500ms"`, `"2s"`, `"5m"`, `"12h"`, `"1h30m"`.

---

## 3. Struktur Global Config (Root)

| Field | Tipe | Wajib | Default | Keterangan |
| --- | --- | --- | --- | --- |
| `version` | `u32` | Tidak | `1` | Versi skema config (saat ini hanya mendukung `1`). |
| `name` | `string` | Tidak | `"axle"` | Nama instance gateway (ditampilkan di `/__health` dan startup log). |
| `server` | `ServerConfig` | Tidak | lihat [§4](#4-server) | Pengaturan HTTP/HTTPS listener, timeout, connection pool, proxy, & kompresi. |
| `logging` | `LoggingConfig` | Tidak | lihat [§5](#5-logging) | Level & format log aplikasi. |
| `cors` | `CorsConfig` | Tidak | `null` (mati) | Kebijakan CORS default global (bisa dioverride/dimatikan per endpoint). |
| `rate_limit` | `RateLimitConfig` | Tidak | `null` (mati) | Rate limiter default global (bisa dioverride/dimatikan per endpoint; tetap melindungi route 404/405). |
| `auth` | `AuthConfig` | Tidak | `null` (mati) | Autentikasi default global (bisa dioverride/dimatikan per endpoint; JWKS cache dishare). |
| `input_headers` | `string[]` | Tidak | `[]` | Whitelist header incoming global yang diteruskan ke backend (`["*"]` = semua non-hop-by-hop). Bisa dioverride per endpoint. |
| `input_query_strings` | `string[]` | Tidak | `[]` | Whitelist query parameter incoming global yang diteruskan ke backend (`["*"]` = semua). Bisa dioverride per endpoint. |
| `response_headers` | `map<string, string>` | Tidak | `{}` | Header statis yang ditambahkan ke semua response endpoint (di-merge dengan `endpoints[].response_headers`). |
| `endpoints` | `EndpointConfig[]` | **Ya** | — | Daftar definisi endpoint (minimal 1 endpoint). |

---

## 4. `server`

| Field | Tipe | Default | Override per Endpoint? | Keterangan |
| --- | --- | --- | --- | --- |
| `listen` | `string` (`ip:port`) | `"0.0.0.0:8080"` | Tidak | Alamat bind TCP server publik (harus `SocketAddr` valid). |
| `admin_listen` | `string` (`ip:port`) | `null` | Tidak | Alamat bind TCP terpisah khusus untuk `/__health` dan `/__metrics`. Jika diset, kedua endpoint operasional **tidak** lagi dilayani pada `server.listen`. Jika tidak diset dan `metrics_enabled: true` pada alamat non-loopback, Axle mencatat peringatan saat startup. |
| `timeout` | `duration` | `"3s"` | **Ya** (`endpoints[].timeout` & `backends[].timeout`) | Timeout default untuk request endpoint, backend, dan connect timeout upstream. Harus `> 0`. |
| `max_body_bytes` | `usize` | `4194304` (4 MiB) | **Ya** (`endpoints[].max_body_bytes`) | Batas ukuran maksimum body request incoming (balas `413` jika lewat) dan body response upstream yang di-buffer (`502` jika lewat). Harus `> 0`. |
| `pool_max_idle_per_host` | `usize` | `128` | Tidak (shared pool) | Jumlah maksimum koneksi keep-alive idle per host upstream. |
| `pool_idle_timeout` | `duration` | `"90s"` | Tidak (shared pool) | Durasi koneksi idle di upstream pool sebelum ditutup. |
| `tcp_nodelay` | `bool` | `true` | Tidak | Mengaktifkan `TCP_NODELAY` (mematikan Nagle's algorithm) di server & upstream client untuk latensi rendah. |
| `metrics_enabled` | `bool` | `true` | Tidak | Mengaktifkan endpoint `GET /__metrics` (format Prometheus). |
| `health_enabled` | `bool` | `true` | Tidak | Mengaktifkan endpoint `GET /__health`. |
| `shutdown_timeout` | `duration` | `"10s"` | Tidak | Batas waktu tunggu connection draining saat graceful shutdown. |
| `trusted_proxies` | `string[]` | `[]` | Tidak | Daftar IP atau CIDR proxy terpercaya (mis. `"127.0.0.1/32"`, `"10.0.0.0/8"`). Jika peer socket termasuk dalam daftar ini, Axle membaca IP client asli dari `X-Forwarded-For` (right-to-left, hop pertama yang bukan trusted proxy) atau `X-Real-IP`. |
| `tls` | `TlsConfig` | `null` | Tidak | Jika diset, server berjalan dalam mode HTTPS + HTTP/2 ALPN. |
| `compression` | `CompressionConfig` | `null` | **Ya** (`endpoints[].compression`) | Kompresi response otomatis (`br` / `gzip`) untuk response buffered. |
| `access_log` | `bool` | `false` | **Ya** (`endpoints[].access_log`) | Mencatat structured access log per request (`request_id`, `client_ip`, `method`, `path`, `status`, `latency_ms`). Default `false` agar throughput maksimal. |
| `request_id_header` | `string` | `"X-Request-Id"` | Tidak | Nama header correlation ID. Jika client tidak mengirim, Axle otomatis men-generate ID unik per-thread, meneruskannya ke semua backend, dan mengembalikannya di header response. |
| `header_read_timeout` | `duration` | `"10s"` | Tidak | Timeout pembacaan header HTTP/1.1 sekaligus batas waktu koneksi idle sebelum request pertama masuk (perlindungan Slowloris & silent TCP socket). Harus `> 0`. |
| `tls_handshake_timeout` | `duration` | `"10s"` | Tidak | Timeout penyelesaian handshake TLS saat `server.tls` aktif. Harus `> 0`. |
| `http2_keep_alive_interval` | `duration` | `"30s"` | Tidak | Interval pengiriman frame HTTP/2 PING keep-alive ke client. Harus `> 0`. |
| `http2_keep_alive_timeout` | `duration` | `"10s"` | Tidak | Batas waktu tunggu balasan HTTP/2 PING sebelum koneksi ditutup. Harus `> 0`. |
| `idle_timeout` | `duration` | `"60s"` | Tidak | Batas waktu idle untuk koneksi keep-alive HTTP/1.1 dan HTTP/2 tanpa stream aktif sebelum ditutup bersih (graceful shutdown / GOAWAY). Harus `> 0`. |
| `max_connections` | `usize` | `10000` | Tidak | Batas maksimum koneksi TCP client bersamaan (dikontrol via semaphore; error `accept()` memakai exponential backoff 50ms s.d. 1s). Harus `>= 1`. |
| `cache_max_bytes` | `usize` | `67108864` (64 MiB) | **Ya** (`endpoints[].cache_max_bytes`) | Anggaran memori (byte) maksimum untuk response cache per endpoint (termasuk varian gzip/brotli). Body lebih besar dari `min(2 MiB, effective_cap / 4)` dilewati; eviction FIFO O(1) amortized saat penuh. Harus `> 0`. |
| `cache_total_max_bytes` | `usize` | `268435456` (256 MiB) | Tidak (shared global) | Anggaran memori total response cache lintas seluruh endpoint di gateway. Saat batas global penuh, eviction dilakukan bergiliran di antara endpoint cache. Harus `> 0`. |

### 4.1 `server.tls`

```yaml
server:
  tls:
    cert_path: "/etc/axle/fullchain.pem"
    key_path: "/etc/axle/privkey.pem"
```

| Field | Tipe | Wajib | Keterangan |
| --- | --- | --- | --- |
| `cert_path` | `string` | Ya | Path file sertifikat PEM (bisa berisi chain). |
| `key_path` | `string` | Ya | Path file private key PEM (PKCS#8 / PKCS#1 / SEC1). |

Server otomatis mengiklankan ALPN `["h2", "http/1.1"]` menggunakan pure-Rust `rustls`.

### 4.2 `server.compression`

```yaml
server:
  compression:
    enabled: true
    min_bytes: 1024
    gzip: true
    brotli: true
```

| Field | Tipe | Default | Keterangan |
| --- | --- | --- | --- |
| `enabled` | `bool` | `true` | Aktif/nonaktif kompresi. Bisa diset `false` di level endpoint untuk mematikan kompresi global. |
| `min_bytes` | `usize` | `1024` | Ukuran minimum body (byte) agar dikompresi. |
| `gzip` | `bool` | `true` | Mengizinkan encoding `gzip`. |
| `brotli` | `bool` | `true` | Mengizinkan encoding `br` (diprioritaskan di atas `gzip` bila client mendukung keduanya). |

Catatan perilaku:
- Hanya berlaku pada response buffered (`output_encoding: json`, cached response, dll.). Streaming `no-op` dilewatkan apa adanya.
- Otomatis melewati response yang sudah punya `Content-Encoding` atau bertipe biner (`image/*`, `video/*`, `audio/*`, `application/zip`, `application/gzip`, `application/octet-stream`).
- Jika hasil kompresi tidak lebih kecil dari ukuran asli, payload asli yang dikirim.
- Body berukuran >= 64 KiB di-offload ke `tokio::task::spawn_blocking` agar kompresi payload besar tidak memblokir thread async reactor.
- Menambahkan `Vary: Accept-Encoding` pada setiap response yang memenuhi syarat kompresi (meski client tidak mengirim `Accept-Encoding` atau hasil kompresi tidak lebih kecil), dan menambahkan `Content-Encoding` bila terkompresi.
- Pada mode `output_encoding: json`, header `Accept-Encoding` client tidak pernah diteruskan ke upstream agar backend selalu mengembalikan JSON mentah yang dapat di-parse/transformasi.

---

## 5. `logging`

```yaml
logging:
  level: "info"
  format: "pretty"
```

| Field | Tipe | Default | Keterangan |
| --- | --- | --- | --- |
| `level` | `string` | `"info"` | Level filter `tracing` (`trace`, `debug`, `info`, `warn`, `error`). Bisa dioverride via env var `RUST_LOG`. |
| `format` | `"pretty" \| "json"` | `"pretty"` | Format output log: `pretty` (ringkas untuk terminal) atau `json` (structured JSON untuk log aggregator). |

---

## 6. `cors`

Dapat dipasang secara global di root YAML maupun dioverride/dimatikan di masing-masing endpoint.

```yaml
cors:
  allow_origins: ["https://app.example.com", "https://admin.example.com"]
  allow_methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
  allow_headers: ["Authorization", "Content-Type", "X-API-Key"]
  expose_headers: ["X-Request-Id", "X-Axle-Cache"]
  allow_credentials: true
  max_age: "12h"
```

| Field | Tipe | Default | Keterangan |
| --- | --- | --- | --- |
| `disabled` | `bool` | `false` | Set `true` di level endpoint untuk mematikan CORS global pada endpoint tersebut (termasuk preflight `OPTIONS`). |
| `allow_origins` | `string[]` | `["*"]` | Daftar origin yang diizinkan (`["*"]` mengizinkan semua origin; tidak boleh digabungkan dengan `allow_credentials: true`). |
| `allow_methods` | `string[]` | `["GET","POST","PUT","PATCH","DELETE","OPTIONS"]` | Nilai `Access-Control-Allow-Methods` pada response preflight `OPTIONS`. |
| `allow_headers` | `string[]` | `["Authorization","Content-Type","X-API-Key"]` | Nilai `Access-Control-Allow-Headers` pada preflight. |
| `expose_headers` | `string[]` | `[]` | Nilai `Access-Control-Expose-Headers` pada response normal. |
| `allow_credentials` | `bool` | `false` | Menambahkan `Access-Control-Allow-Credentials: true`. Validasi menolak kombinasi `allow_origins` berisi `"*"` dengan `allow_credentials: true`. |
| `max_age` | `duration` | `"12h"` | Durasi cache preflight (`Access-Control-Max-Age` dalam detik). |

---

## 7. `rate_limit`

Menggunakan algoritma **Token Bucket** stateless (in-memory, sharded `DashMap` untuk `strategy: ip` dengan hard cap 100.000 bucket; client IPv6 dikelompokkan berdasarkan prefix `/64`, sweep bucket stale maks 1x/detik, dan bila seluruh bucket aktif penuh, IP baru dialihkan ke satu *shared overflow bucket* memakai `per_second`/`burst` yang dikonfigurasi agar client baru tidak terkunci total sementara memori tetap terbatas ketat).

```yaml
rate_limit:
  per_second: 100
  burst: 200
  strategy: "ip"
```

| Field | Tipe | Default | Keterangan |
| --- | --- | --- | --- |
| `disabled` | `bool` | `false` | Set `true` di level endpoint untuk mematikan rate limit global pada endpoint tersebut. |
| `per_second` | `f64` | Wajib (kecuali `disabled: true`) | Laju pengisian token per detik (harus `> 0` dan finite). |
| `burst` | `u32` | `ceil(per_second)` (min `1`) | Kapasitas burst maksimum. Jika diset, harus `>= 1`. |
| `strategy` | `"global" \| "ip"` | `"global"` | `"global"` = satu bucket bersama untuk semua caller; `"ip"` = satu bucket per IP client (menghormati `server.trusted_proxies`). |

Request yang melewati batas dibalas `429 Too Many Requests` dan dicatat di metrik `axle_rate_limited_total`.

---

## 8. `auth`

Dapat dipasang secara global di root YAML maupun dioverride/dimatikan di masing-masing endpoint. Jika `api_key` dan `jwt` keduanya diisi pada blok yang sama, **keduanya** harus valid.

```yaml
auth:
  disabled: false
  api_key: ...
  jwt: ...
```

| Field | Tipe | Default | Keterangan |
| --- | --- | --- | --- |
| `disabled` | `bool` | `false` | Set `true` di level endpoint untuk mematikan auth global (mis. endpoint `/login` atau `/public/*`). |
| `api_key` | `ApiKeyAuthConfig` | `null` | Validasi static API key di header. |
| `jwt` | `JwtAuthConfig` | `null` | Validasi stateless JWT (static secret/PEM atau JWKS auto-refresh) + propagasi claim. |

Request yang gagal autentikasi dibalas `401 Unauthorized` dan dicatat di `axle_auth_rejected_total`.

### 8.1 `auth.api_key`

```yaml
auth:
  api_key:
    header: "X-API-Key"
    keys:
      - "${API_KEY_1}"
      - "${API_KEY_2}"
```

| Field | Tipe | Wajib | Default | Keterangan |
| --- | --- | --- | --- | --- |
| `header` | `string` | Tidak | `"X-API-Key"` | Nama header tempat API key dibaca. |
| `keys` | `string[]` | **Ya** | — | Daftar API key yang valid (tidak boleh kosong, dan setiap elemen tidak boleh string kosong/whitespace). |

### 8.2 `auth.jwt`

Mendukung dua sumber key (pilih tepat satu: `secret` **atau** `jwks_url`):

#### Mode A: Static Secret / Public Key PEM

```yaml
auth:
  jwt:
    secret: "${JWT_SECRET}"
    algorithm: "HS256"
    header: "Authorization"
    issuer: "https://auth.example.com"
    audience: ["my-api"]
    propagate_claims:
      sub: "X-User-Id"
      role: "X-User-Role"
```

#### Mode B: Dynamic JWKS (`jwks_url`)

```yaml
auth:
  jwt:
    jwks_url: "https://auth.example.com/.well-known/jwks.json"
    jwks_refresh_interval: "5m"
    algorithm: "RS256"
    issuer: "https://auth.example.com"
    audience: ["my-api"]
    propagate_claims:
      sub: "X-User-Id"
```

| Field | Tipe | Default | Keterangan |
| --- | --- | --- | --- |
| `secret` | `string` | `null` | HMAC secret (wajib minimal 32 byte untuk `HS256`/`HS384`/`HS512`) atau Public Key PEM (untuk `RS*`/`ES*`). Mutually exclusive dengan `jwks_url`. Validasi JWT juga memeriksa claim `exp` dan `nbf` (not-before). |
| `jwks_url` | `string` | `null` | URL endpoint JWKS (`http://` atau `https://`). Mendukung key RSA (`kty: RSA`) dan EC (`kty: EC`), lookup by `kid`, cache lock-free (`ArcSwap`), batas ukuran body 1 MiB, dan cooldown 5 detik anti-storm (termasuk saat JWKS outage, key stale tetap dilayani sambil retry dibatasi per cooldown). Mutually exclusive dengan `secret`. |
| `jwks_refresh_interval` | `duration` | `"5m"` | Interval refresh cache JWKS. Harus `> 0`. |
| `algorithm` | `string` | `"HS256"` | Algoritma JWT yang diizinkan: `HS256`, `HS384`, `HS512`, `RS256`, `RS384`, `RS512`, `ES256`, `ES384`. |
| `header` | `string` | `"Authorization"` | Header sumber token (otomatis menghapus prefix `Bearer ` / `bearer ` jika ada). |
| `issuer` | `string` | `null` | Jika diset, memvalidasi claim `iss` harus cocok. |
| `audience` | `string[]` | `null` | Jika diset, memvalidasi claim `aud` harus cocok dengan salah satu nilai. |
| `propagate_claims` | `map<string, string>` | `{}` | Peta `nama_claim_jwt: Nama-Header-Upstream` untuk meneruskan hasil verifikasi claim ke backend (mis. `sub: X-User-Id`). |

---

## 9. `endpoints[]`

| Field | Tipe | Wajib | Default / Inheritance | Keterangan |
| --- | --- | --- | --- | --- |
| `path` | `string` | **Ya** | — | Pattern URL route (harus diawali `/`). |
| `method` | `string` | Tidak | `"GET"` | HTTP method: `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS`, atau `ANY`. Kombinasi `(method, path)` harus unik. Request `HEAD` otomatis jatuh ke route `GET` yang cocok (mengirim header tanpa body), dan response `405 Method Not Allowed` menyertakan header `Allow`. |
| `timeout` | `duration` | Tidak | Inherit `server.timeout` | Batas waktu eksekusi total endpoint (mencakup semua backend fan-out). |
| `max_body_bytes` | `usize` | Tidak | Inherit `server.max_body_bytes` | Batas maksimum body request & response buffered untuk endpoint ini. |
| `access_log` | `bool` | Tidak | Inherit `server.access_log` | Aktif/nonaktif structured access log khusus endpoint ini. |
| `compression` | `CompressionConfig` | Tidak | Inherit `server.compression` | Override kompresi khusus endpoint ini (`enabled: false` untuk mematikan). |
| `cors` | `CorsConfig` | Tidak | Inherit global `cors` | Override CORS khusus endpoint ini (`disabled: true` untuk mematikan). |
| `output_encoding` | `"json" \| "no-op"` | Tidak | `"json"` | Mode pemrosesan response (lihat [§9.3](#93-mode-output_encoding-json-vs-no-op)). |
| `input_headers` | `string[]` | Tidak | Inherit global `input_headers` | Whitelist header request yang diteruskan ke backend. Isi `["*"]` untuk meneruskan semua non-hop-by-hop, atau `[]` untuk mengosongkan. |
| `input_query_strings` | `string[]` | Tidak | Inherit global `input_query_strings` | Whitelist query string yang diteruskan ke backend. Isi `["*"]` untuk semua, atau `[]` untuk mengosongkan. |
| `response_headers` | `map<string, string>` | Tidak | Merge dgn global `response_headers` | Header statis pada response. Jika key sama dengan global (case-insensitive), nilai endpoint menang. |
| `cache_ttl` | `duration` | Tidak | `null` (mati) | Stateless in-memory TTL response cache (hanya untuk `GET` & `HEAD` tanpa `auth` dan tanpa `input_headers: ["*"]`, response `2xx`, maks 10.000 entri & batas `cache_max_bytes`). Menambahkan header `X-Axle-Cache: HIT \| MISS`. |
| `cache_max_bytes` | `usize` | Tidak | Inherit `server.cache_max_bytes` | Override anggaran memori (byte) maksimum untuk cache endpoint ini. Harus `> 0`. |
| `rate_limit` | `RateLimitConfig` | Tidak | Inherit global `rate_limit` | Override rate limiter (`disabled: true` untuk mematikan). |
| `auth` | `AuthConfig` | Tidak | Inherit global `auth` | Override auth (`disabled: true` untuk mematikan). |
| `backends` | `BackendConfig[]` | **Ya** | — | Daftar upstream backend (minimal 1; khusus `output_encoding: no-op` wajib tepat 1 backend). |

### 9.1 Aturan Inheritance & Override Global → Endpoint

- **Tidak diset di endpoint** → otomatis mewarisi nilai global (shared `Arc` untuk `auth`, `rate_limit`, dan `cors`).
- **Diset dengan value baru di endpoint** → menggantikan (replace) konfigurasi global untuk blok tersebut.
  - Khusus `response_headers`, perilaku adalah **merge**: seluruh header global tetap ikut, dan key yang sama akan ditimpa nilai dari endpoint.
- **Dimatikan di endpoint**:
  - `auth: { disabled: true }`
  - `rate_limit: { disabled: true }`
  - `cors: { disabled: true }`
  - `compression: { enabled: false }`
  - `access_log: false`
  - `input_headers: []` / `input_query_strings: []`

### 9.2 Syntax Route Path

Menggunakan radix-tree router `matchit`:
- **Named parameter**: `/v1/users/{id}/orders/{order_id}` → parameter `{id}` dan `{order_id}` bisa disubstitusikan di `backends[].url_pattern`.
- **Catch-all wildcard**: `/v1/proxy/{*rest}` → menangkap seluruh sisa path (termasuk `/`), dan di `url_pattern` direferensikan sebagai `/{rest}`.

### 9.3 Mode `output_encoding` (`json` vs `no-op`)

- **`json` (default)**:
  - Menjalankan seluruh `backends[]` secara paralel (fan-out), melakukan transformasi JSON (`target`, `is_collection`, `allow`/`deny`, `mapping`), lalu menggabungkannya menjadi satu payload JSON.
  - Mendukung `group`, `on_error: ignore`, `fallback`, dan response compression.
- **`no-op` (zero-copy streaming pass-through)**:
  - Wajib memiliki tepat **1 backend**.
  - Melewati parsing/serialisasi JSON sepenuhnya; meneruskan **request body maupun response body** secara **streaming chunk-by-chunk** tanpa buffering (sambil membatasi `max_body_bytes` secara inkremental dan mengembalikan `413` bila terlampaui sebelum response dimulai), termasuk request/response HTTP/2 trailers dan header `te: trailers` untuk **gRPC** (unary, client-streaming, server-streaming, & bidi, termasuk h2c via `backends[].http2_only: true`) serta **SSE**.
  - Mendukung full-duplex **WebSocket upgrade** (`Connection: Upgrade`, `Upgrade: websocket` -> `101 Switching Protocols`).
  - Retry pada mode `no-op` hanya berlaku ketika request body tidak di-stream (mis. `GET`/`HEAD` atau body kosong).
  - Jika `cache_ttl` diaktifkan pada endpoint `no-op`, response di-buffer untuk disimpan ke cache.

### 9.4 Keamanan Cache, Forwarding Headers, & Validasi Route Params

- **Aturan Response Cache (`cache_ttl`)**:
  - Endpoint yang memiliki `auth` aktif (baik global maupun per-endpoint) **selalu melewati cache** (bypass read & write) untuk mencegah kebocoran respons lintas user.
  - Endpoint dengan `input_headers: ["*"]` (wildcard) **selalu melewati cache** (bypass read & write) agar header bebas seperti `User-Agent` atau `Cookie` tidak meledakkan kardinalitas cache.
  - Response yang membawa header `Set-Cookie` atau `Cache-Control` dengan direktif `no-store` / `private` **tidak pernah disimpan** ke cache.
  - Cache key mencakup `method`, `path`, filtered query string, serta nilai header allowlist `input_headers` yang diteruskan (termasuk `Accept-Encoding` bila diteruskan), dengan **selalu mengecualikan `server.request_id_header`** agar endpoint yang meneruskan `X-Request-Id` tetap mendapatkan cache HIT.
- **Anti-Spoofing Header**:
  - Semua target header dari `auth.jwt.propagate_claims` selalu dihapus dari header client (termasuk jika claim tidak ada di token) sebelum diisi oleh gateway.
  - `backends[].extra_headers` selalu menimpa nilai header client dengan nama yang sama.
  - Header proxy dari client (`X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`, `X-Real-IP`, `Forwarded`) tidak pernah diteruskan mentah meski `input_headers: ["*"]`. Gateway selalu men-set nilai kanonis:
    - `X-Forwarded-For`: mempertahankan chain lama hanya jika peer adalah `trusted_proxies`, lalu append peer IP.
    - `X-Forwarded-Proto`: mempertahankan `http`/`https` dari peer jika peer adalah `trusted_proxies` dan nilainya valid (`http`/`https`); selain itu diturunkan dari status TLS gateway.
    - `X-Forwarded-Host`: mempertahankan dari peer jika peer adalah `trusted_proxies` dan non-kosong; selain itu memakai header `Host` / authority asli.
    - `X-Real-IP`: client IP hasil resolusi.
- **Perlindungan Path Traversal & Query Injection**:
  - Parameter route yang mengandung segmen `.` atau `..` — termasuk bentuk percent-encoded (`%2e`, `%2E`, campuran) dan matrix-parameter bypass (`..;`, `.;`, `..;x`, `%2e%2e;`, `..%3b`) — serta slash/backslash ter-encode (`%2f`, `%5c`) ditolak dengan `400 Bad Request`. Catch-all `{*rest}` mengizinkan `/` tetapi tetap menolak dot-segment dan `%2f`/`%5c`.
  - Parameter yang disubstitusi ke bagian query pada `url_pattern` otomatis di-percent-encode (`&`, `=`, `#`, `+`, `?`, spasi, dll.), sedangkan pada bagian path `?` dan `#` di-encode.

---

## 10. `endpoints[].backends[]`

| Field | Tipe | Wajib | Default | Keterangan |
| --- | --- | --- | --- | --- |
| `hosts` | `string[]` | Wajib jika `discovery` kosong | `[]` | Daftar base URL upstream (`http://...` atau `https://...`, minimal 1). Otomatis di-load-balance dengan lock-free round-robin. Mutually exclusive dengan `discovery`. |
| `discovery` | `DiscoveryConfig` | Wajib jika `hosts` kosong | `null` | Penemuan host dinamis berbasis DNS A/AAAA di background (`dns`, `port`, `scheme` default `"http"`, `refresh_interval` default `"30s"`). Daftar host ditukar lock-free via `ArcSwap`; gagal resolusi mempertahankan daftar terakhir yang valid, gagal resolusi awal membalas `503 Service Unavailable`. Jika `scheme: "https"` dan `tls.server_name` tidak diset (serta `insecure_skip_verify: false`), SNI/verifikasi sertifikat TLS otomatis memakai `discovery.dns`. Task berhenti otomatis saat `SIGHUP` reload; `health_check` dan `outlier_detection` otomatis berlaku pada host hasil discovery. Mutually exclusive dengan `hosts`. |
| `url_pattern` | `string` | **Ya** | — | Path/query template upstream (harus diawali `/`). Mendukung substitusi parameter route `{param}`, mis. `/users/{id}?org={org}`. |
| `method` | `string` | Tidak | Method request masuk | Override HTTP method saat memanggil backend (mis. client `POST`, backend dipanggil `GET`). |
| `timeout` | `duration` | Tidak | Inherit `endpoints[].timeout` | Override timeout khusus pemanggilan backend ini. Harus `> 0`. |
| `group` | `string` | Tidak | `null` | Membungkus hasil JSON backend ini di bawah key tertentu pada response gabungan (mis. `group: "profile"` → `{"profile": {...}}`). |
| `target` | `string` | Tidak | `null` | Mengekstrak sub-object bersarang (dot-notation, mis. `"data.user"`) dari JSON upstream sebelum transformasi lain. |
| `is_collection` | `bool` | Tidak | `false` | Jika response backend berupa JSON array `[...]`, membungkusnya menjadi `{"collection": [...]}`. |
| `allow` | `string[]` | Tidak | `[]` | Whitelist field JSON yang dipertahankan (mendukung dot-notation & array of objects). Tidak boleh dipakai bersamaan dengan `deny`. |
| `deny` | `string[]` | Tidak | `[]` | Blacklist field JSON yang dihapus (mendukung dot-notation & array of objects). Tidak boleh dipakai bersamaan dengan `allow`. |
| `mapping` | `map<string, string>` | Tidak | `{}` | Mengubah nama / memindahkan field JSON `source_path: target_path` (mendukung dot-notation penuh). |
| `extra_headers` | `map<string, string>` | Tidak | `{}` | Header statis yang selalu disuntikkan ke request menuju backend ini. |
| `on_error` | `"fail" \| "ignore"` | Tidak | `"fail"` | `"fail"` = gagal jika backend error; `"ignore"` = abaikan backend yang gagal dan tetap kembalikan hasil backend lain (graceful degradation). |
| `fallback` | `any (JSON)` | Tidak | `null` | Nilai JSON statis yang dikembalikan jika backend gagal (hanya mode `json`). Jika `group` diset, fallback dibungkus dalam `group` tersebut. Prioritas lebih tinggi daripada `on_error: ignore`. |
| `retries` | `u32` | Tidak | `0` | Jumlah percobaan ulang saat network error, timeout, atau HTTP `5xx`. Setiap retry otomatis berpindah ke host berikutnya di `hosts[]` (failover). Pada mode `no-op`, retry hanya aktif bila request body tidak di-stream (body kosong / `GET` / `HEAD`). |
| `retry_backoff` | `duration` | Tidak | `"50ms"` | Jeda dasar antar retry dengan exponential backoff (`retry_backoff * 2^(attempt-1)`, cap `2^5`). Set `"0ms"` untuk failover instan ke host lain. |
| `retry_non_idempotent` | `bool` | Tidak | `false` | Default hanya method idempotent (`GET`, `HEAD`, `PUT`, `DELETE`, `OPTIONS`) yang di-retry. Set `true` untuk mengizinkan retry pada `POST`/`PATCH`. |
| `circuit_breaker` | `CircuitBreakerConfig` | Tidak | `null` | Circuit breaker lock-free per backend. |
| `http2_only` | `bool` | Tidak | `false` | Memaksa koneksi upstream memakai prior-knowledge HTTP/2 (mendukung h2c ke upstream `http://` maupun HTTP/2-only ke `https://`, cocok untuk gRPC). Header `te: trailers` diteruskan otomatis, sedangkan nilai `te` lain dihapus. |
| `tls` | `BackendTlsConfig` | Tidak | `null` | Konfigurasi TLS/mTLS khusus backend ini: `ca_file` (PEM CA kustom), `client_cert_file` + `client_key_file` (wajib berpasangan untuk mTLS), `server_name` (override SNI/verifikasi sertifikat), dan `insecure_skip_verify` (default `false`; mencatat peringatan saat startup jika `true`). Satu HTTP client dibangun & dipakai ulang per konfigurasi TLS unik saat kompilasi. |
| `host_header` | `string` | Tidak | `null` | Mengirim nilai header `Host` tetap ke upstream (mutually exclusive dengan `preserve_host: true`). Default: `Host` diturunkan dari URL upstream. |
| `preserve_host` | `bool` | Tidak | `false` | Meneruskan header `Host` / `:authority` asli client ke upstream (mutually exclusive dengan `host_header`). |
| `health_check` | `HealthCheckConfig` | Tidak | `null` | Active HTTP health check periodik per host secara konkuren (terbatas maks 32 probe paralel) di background (`path`, `interval` default `10s`, `timeout` default `2s`, `healthy_threshold` default `2`, `unhealthy_threshold` default `3`, `expected_status` default `200`). Task otomatis dihentikan saat `SIGHUP` reload; status diekspos via `axle_backend_host_healthy` di `/__metrics`. |
| `outlier_detection` | `OutlierDetectionConfig` | Tidak | `null` | Passive outlier detection: mengeluarkan (eject) host setelah `consecutive_failures` (default `5`) error koneksi/timeout/`5xx` berturut-turut dengan durasi eksponensial `base_ejection_time` (default `30s`) s.d. `max_ejection_time` (default `300s`). Hitungan backoff meluruh bertahap (-1 per durasi sehat berkelanjutan `ejection_decay`, default `base_ejection_time`) sehingga host yang flapping tetap mendapat backoff eksponensial. Round-robin melewati host yang unhealthy/ejected; jika **semua** host unhealthy, gateway **fail open** (tetap mencoba host secara round-robin). |

### 10.1 Urutan Pipeline Transformasi JSON

Untuk setiap backend pada endpoint `output_encoding: json`, transformasi dijalankan dengan urutan tetap berikut:

1. **`target`** — unwrap sub-object bersarang (mis. `data.user`)
2. **`is_collection`** — jika hasil berupa array, bungkus ke `{"collection": [...]}`
3. **`allow` atau `deny`** — filter field (mendukung nested object & array of objects)
4. **`mapping`** — rename / pindah posisi field (flat ↔ nested)
5. **`group` & merge** — bungkus ke key `group` (bila ada) lalu gabungkan semua backend menjadi satu JSON response

### 10.2 Nested Dot-Notation (`target`, `allow`, `deny`, `mapping`)

Semua path dot-notation divalidasi saat `axle check` (tidak boleh kosong, diawali/diakhiri `.`, atau memiliki `..`).

- **Nested `allow` & `deny`** (bekerja pada nested object maupun array of objects):
  ```yaml
  allow:
    - "id"
    - "address.city"        # hanya ambil key `city` di dalam `address`
    - "address.geo.lat"     # nested lebih dalam
    - "items.name"          # jika `items` adalah array of objects, setiap elemen hanya disisakan `name`
  ```
- **Nested `mapping`** (mendukung 3 arah transformasi sekaligus otomatis menghapus parent object kosong yang ditinggalkan):
  ```yaml
  mapping:
    email: "contact.email"              # flat -> nested
    address.city: "city"                # nested -> flatten ke top-level
    address.geo.lat: "location.lat"     # nested -> nested
  ```

### 10.3 Retry, Failover, Circuit Breaker, & Fallback

Alur saat backend dipanggil:
1. Jika `circuit_breaker` sedang **Open**, request langsung ditolak (`503`) tanpa menghubungi upstream (dan masuk ke `fallback` / `on_error: ignore` jika ada).
2. Jika `retries > 0` dan method eligible, kegagalan koneksi / timeout / `5xx` akan dicoba ulang ke host berikutnya di `hosts[]` (`(start_idx + attempt) % hosts.len()`). Response `4xx` tidak di-retry.
3. Jika semua percobaan gagal, `circuit_breaker` mencatat 1 kegagalan.
4. Pada mode `json`: jika `fallback` diset → pakai JSON fallback (`200 OK`); jika tidak ada `fallback` dan `on_error: ignore` → field backend dilewati; selain itu → kembalikan status error (`502` / `503` / `504`).

### 10.4 `circuit_breaker`

```yaml
circuit_breaker:
  max_errors: 5
  timeout: "30s"
```

| Field | Tipe | Default | Keterangan |
| --- | --- | --- | --- |
| `max_errors` | `u32` | `5` | Jumlah kegagalan berturut-turut sebelum circuit berpindah dari `Closed` → `Open`. Harus `>= 1`. |
| `timeout` | `duration` | `"30s"` | Durasi circuit bertahan `Open` sebelum mengirim 1 request probe (`HalfOpen`). Jika probe sukses → kembali `Closed`; jika gagal → kembali `Open`. Harus `> 0`. |

---

## 11. Built-in Operational Endpoints (`/__health` & `/__metrics`)

Kedua endpoint ini tidak terkena auth, rate limit, ataupun mengotori metrik request bisnis.

### `GET /__health`

Aktif saat `server.health_enabled: true`:

```json
{
  "status": "ok",
  "gateway": "axle-gateway",
  "uptime_seconds": 3621,
  "in_flight": 4
}
```

### `GET /__metrics`

Aktif saat `server.metrics_enabled: true`, mengembalikan format teks **Prometheus 0.0.4**:

| Metric | Tipe | Keterangan |
| --- | --- | --- |
| `axle_uptime_seconds` | gauge | Uptime proses gateway (detik). |
| `axle_config_reloads_total` | counter | Jumlah hot reload `SIGHUP` yang berhasil. |
| `axle_http_requests_total` | counter | Total request HTTP yang masuk. |
| `axle_http_in_flight_requests` | gauge | Jumlah request yang sedang diproses saat ini. |
| `axle_http_responses_total{class="2xx\|3xx\|4xx\|5xx"}` | counter | Total response berdasarkan status class. |
| `axle_rate_limited_total` | counter | Total request ditolak oleh rate limiter (`429`). |
| `axle_auth_rejected_total` | counter | Total request ditolak oleh auth (`401`). |
| `axle_circuit_open_total` | counter | Total call upstream yang diputus circuit breaker (`503`). |
| `axle_cache_requests_total{result="hit\|miss"}` | counter | Statistik hit/miss in-memory response cache. |
| `axle_backend_requests_total` | counter | Total call keluar ke upstream backend. |
| `axle_backend_retries_total` | counter | Total percobaan retry ke upstream. |
| `axle_backend_errors_total` | counter | Total error/timeout/5xx dari upstream. |
| `axle_request_duration_seconds` | histogram | Histogram latensi end-to-end (bucket 1ms s.d. 1000ms + `+Inf`). |
| `axle_endpoint_requests_total{endpoint="...",class="..."}` | counter | Breakdown request per endpoint & status class. |
| `axle_endpoint_duration_seconds_sum{endpoint="..."}` | counter | Akumulasi latensi per endpoint (detik). |
| `axle_backend_host_healthy{endpoint="...",backend="...",host="..."}` | gauge | Status kesehatan per host upstream (`1` = sehat & aktif, `0` = unhealthy atau ejected). |

---

## 12. Contoh Konfigurasi Lengkap

```yaml
version: 1
name: axle-prod

server:
  listen: "0.0.0.0:8443"
  admin_listen: "127.0.0.1:9090"
  timeout: "3s"
  max_body_bytes: 2097152 # 2 MiB
  pool_max_idle_per_host: 128
  pool_idle_timeout: "90s"
  tcp_nodelay: true
  metrics_enabled: true
  health_enabled: true
  shutdown_timeout: "15s"
  access_log: true
  request_id_header: "X-Request-Id"
  trusted_proxies:
    - "10.0.0.0/8"
    - "127.0.0.1/32"
  compression:
    enabled: true
    min_bytes: 1024
    gzip: true
    brotli: true
  tls:
    cert_path: "${TLS_CERT_PATH:-/etc/axle/tls.crt}"
    key_path: "${TLS_KEY_PATH:-/etc/axle/tls.key}"

logging:
  level: "info"
  format: "json"

# Global defaults (diwarisi semua endpoint kecuali dioverride / disabled)
cors:
  allow_origins: ["https://app.example.com"]
  allow_methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
  allow_headers: ["Authorization", "Content-Type", "X-API-Key"]
  expose_headers: ["X-Request-Id", "X-Axle-Cache"]
  allow_credentials: true
  max_age: "12h"

rate_limit:
  per_second: 200
  burst: 400
  strategy: "ip"

auth:
  jwt:
    jwks_url: "${JWKS_URL:-https://auth.example.com/.well-known/jwks.json}"
    jwks_refresh_interval: "5m"
    algorithm: "RS256"
    issuer: "https://auth.example.com"
    audience: ["axle-api"]
    propagate_claims:
      sub: "X-User-Id"
      role: "X-User-Role"

input_headers: ["Accept", "Accept-Language", "X-Request-Id"]
input_query_strings: ["lang"]
response_headers:
  X-Gateway: "axle"
  X-Content-Type-Options: "nosniff"

endpoints:
  # 1. BFF Aggregation: inherit global auth/cors/rate_limit, tambah cache & nested mapping
  - path: "/v1/dashboard/{id}"
    method: "GET"
    timeout: "2s"
    cache_ttl: "15s"
    input_query_strings: ["lang", "limit"]
    backends:
      - hosts:
          - "http://users-1.internal:8080"
          - "http://users-2.internal:8080"
        url_pattern: "/api/users/{id}"
        group: "profile"
        target: "data"
        retries: 1
        retry_backoff: "20ms"
        allow: ["id", "name", "email", "address.city"]
        mapping:
          email: "contact.email"
          address.city: "city"
        extra_headers:
          X-Internal-Source: "axle"
        circuit_breaker:
          max_errors: 5
          timeout: "30s"

      - hosts: ["http://orders.internal:8080"]
        url_pattern: "/orders?user_id={id}"
        group: "orders"
        is_collection: true
        deny: ["collection.internal_cost"]
        fallback:
          collection: []
          degraded: true

  # 2. Public endpoint: matikan auth global, override rate limit lebih ketat
  - path: "/v1/public/catalog"
    method: "GET"
    auth:
      disabled: true
    rate_limit:
      per_second: 50
      burst: 100
      strategy: "ip"
    cors:
      allow_origins: ["*"]
    backends:
      - hosts: ["http://catalog.internal:8080"]
        url_pattern: "/catalog"

  # 3. Upload endpoint: override max_body_bytes besar, timeout panjang, matikan kompresi, ganti auth ke API Key
  - path: "/v1/files/upload"
    method: "POST"
    timeout: "30s"
    max_body_bytes: 52428800 # 50 MiB
    output_encoding: "no-op"
    compression:
      enabled: false
    auth:
      api_key:
        header: "X-API-Key"
        keys: ["${UPLOAD_API_KEY}"]
    input_headers: ["Content-Type", "X-File-Name"]
    backends:
      - hosts: ["http://storage.internal:9000"]
        url_pattern: "/upload"

  # 4. Realtime WebSocket / gRPC / SSE streaming pass-through
  - path: "/v1/realtime/{*rest}"
    method: "ANY"
    timeout: "1h"
    output_encoding: "no-op"
    cors:
      disabled: true
    input_headers: ["*"]
    input_query_strings: ["*"]
    backends:
      - hosts: ["http://realtime.internal:9001"]
        url_pattern: "/{rest}"
```
