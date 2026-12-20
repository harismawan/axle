#!/bin/sh
# Axle installer — downloads a verified prebuilt release binary from GitHub Releases.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/harismawan/axle/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/harismawan/axle/main/install.sh | sh -s -- --no-k8s
#   curl -fsSL https://raw.githubusercontent.com/harismawan/axle/main/install.sh | sudo sh -s -- --version v0.1.0 --dir /usr/local/bin
#
# Environment variables:
#   AXLE_VERSION      Version tag to install (default: latest; accepts 0.1.0 or v0.1.0)
#   AXLE_FLAVOR       Binary flavor: 'full' (default, includes `axle kube` & `axle pangolin`) or 'standalone' (YAML-only)
#   AXLE_NO_K8S       Set to '1' or 'true' to install the standalone binary (shorthand for AXLE_FLAVOR=standalone)
#   AXLE_VERIFY_SIG   Set to '1' or 'true' to verify checksums.txt keyless Cosign signature bundle (requires cosign)
#   AXLE_INSTALL_DIR  Target directory (default: /usr/local/bin for root, else $XDG_BIN_HOME or $HOME/.local/bin)
#   AXLE_REPO         GitHub repository (default: harismawan/axle)
#   AXLE_BASE_URL     Override release base URL (default: https://github.com/$AXLE_REPO)

set -eu

REPO="${AXLE_REPO:-harismawan/axle}"
VERSION="${AXLE_VERSION:-latest}"
FLAVOR="${AXLE_FLAVOR:-}"
FLAVOR_CLI="0"
NO_K8S="${AXLE_NO_K8S:-}"
VERIFY_SIG="${AXLE_VERIFY_SIG:-0}"
INSTALL_DIR="${AXLE_INSTALL_DIR:-}"
BASE_URL="${AXLE_BASE_URL:-}"
TMP_DIR=""
TMP_BIN=""

usage() {
    cat <<'EOF'
Install the Axle API Gateway prebuilt binary.

Usage:
  install.sh [OPTIONS]

Options:
  -v, --version <VERSION>  Version to install (default: latest; e.g. v0.1.0 or 0.1.0)
  -d, --dir <DIR>          Installation directory (default: ~/.local/bin, or /usr/local/bin as root)
      --standalone         Install standalone YAML-only binary (omits both K8s & Pangolin control planes; `--no-default-features`)
      --no-k8s             Alias for --standalone (omits both K8s & Pangolin control planes)
      --flavor <FLAVOR>    Binary flavor: 'full' (default) or 'standalone'
      --verify-sig         Verify checksums.txt with keyless Cosign Sigstore bundle (requires `cosign`)
      --repo <OWNER/REPO>  GitHub repository (default: harismawan/axle)
  -h, --help               Print this help message

Environment variables:
  AXLE_VERSION, AXLE_FLAVOR, AXLE_NO_K8S, AXLE_VERIFY_SIG, AXLE_INSTALL_DIR, AXLE_REPO, AXLE_BASE_URL
EOF
}

say() {
    printf '%s\n' "$*"
}

err() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

cleanup() {
    if [ -n "$TMP_BIN" ]; then
        rm -f -- "$TMP_BIN" 2>/dev/null || true
    fi
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf -- "$TMP_DIR" 2>/dev/null || true
    fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

need_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        err "required command '$1' not found in PATH"
    fi
}

# Parse CLI flags
while [ "$#" -gt 0 ]; do
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        -v|--version)
            [ "$#" -ge 2 ] || err "missing value for $1"
            [ -n "$2" ] || err "empty value for $1"
            VERSION="$2"
            shift 2
            ;;
        --version=*)
            VERSION="${1#--version=}"
            [ -n "$VERSION" ] || err "empty value for --version"
            shift
            ;;
        -d|--dir)
            [ "$#" -ge 2 ] || err "missing value for $1"
            [ -n "$2" ] || err "empty value for $1"
            INSTALL_DIR="$2"
            shift 2
            ;;
        --dir=*)
            INSTALL_DIR="${1#--dir=}"
            [ -n "$INSTALL_DIR" ] || err "empty value for --dir"
            shift
            ;;
        --repo)
            [ "$#" -ge 2 ] || err "missing value for $1"
            [ -n "$2" ] || err "empty value for $1"
            REPO="$2"
            shift 2
            ;;
        --repo=*)
            REPO="${1#--repo=}"
            [ -n "$REPO" ] || err "empty value for --repo"
            shift
            ;;
        --no-k8s|--standalone)
            FLAVOR="standalone"
            FLAVOR_CLI="1"
            shift
            ;;
        --flavor)
            [ "$#" -ge 2 ] || err "missing value for $1"
            [ -n "$2" ] || err "empty value for $1"
            FLAVOR="$2"
            FLAVOR_CLI="1"
            shift 2
            ;;
        --flavor=*)
            FLAVOR="${1#--flavor=}"
            [ -n "$FLAVOR" ] || err "empty value for --flavor"
            FLAVOR_CLI="1"
            shift
            ;;
        --verify-sig)
            VERIFY_SIG="1"
            shift
            ;;
        *)
            err "unknown option: $1 (try --help)"
            ;;
    esac
done

case "$VERIFY_SIG" in
    1|true|TRUE|yes|YES)
        VERIFY_SIG="1"
        ;;
    0|false|FALSE|no|NO|"")
        VERIFY_SIG="0"
        ;;
    *)
        err "invalid AXLE_VERIFY_SIG value: '$VERIFY_SIG' (expected 1/0 or true/false)"
        ;;
esac

# Resolve and validate binary flavor (`full` default, or `standalone` opt-out without K8s)
if [ "$FLAVOR_CLI" = "0" ] && [ -n "$NO_K8S" ]; then
    case "$NO_K8S" in
        1|true|TRUE|yes|YES)
            no_k8s_flavor="standalone"
            ;;
        0|false|FALSE|no|NO)
            no_k8s_flavor="full"
            ;;
        *)
            err "invalid AXLE_NO_K8S value: '$NO_K8S' (expected 1/0 or true/false)"
            ;;
    esac
    if [ -n "$FLAVOR" ] && [ "$FLAVOR" != "$no_k8s_flavor" ]; then
        err "conflicting AXLE_FLAVOR='$FLAVOR' and AXLE_NO_K8S='$NO_K8S' environment variables"
    fi
    FLAVOR="$no_k8s_flavor"
fi
if [ -z "$FLAVOR" ]; then
    FLAVOR="full"
fi

case "$FLAVOR" in
    full|standalone)
        ;;
    *)
        err "invalid flavor: '$FLAVOR' (supported: full, standalone)"
        ;;
esac

# Validate repository name (must be owner/name with no traversal or extra slashes)
case "$REPO" in
    *[!A-Za-z0-9._/-]*|"")
        err "invalid repository name: '$REPO'"
        ;;
    */*/*|/*|*/)
        err "invalid repository name: '$REPO' (expected owner/repo)"
        ;;
    */*)
        repo_owner="${REPO%%/*}"
        repo_name="${REPO#*/}"
        case "$repo_owner" in
            ""|"."|"..") err "invalid repository owner in '$REPO'" ;;
        esac
        case "$repo_name" in
            ""|"."|"..") err "invalid repository name in '$REPO'" ;;
        esac
        ;;
    *)
        err "invalid repository name: '$REPO' (expected owner/repo)"
        ;;
esac

if [ -z "$BASE_URL" ]; then
    BASE_URL="https://github.com/${REPO}"
fi
BASE_URL="${BASE_URL%/}"

case "$BASE_URL" in
    https://*)
        case "$BASE_URL" in
            *[[:space:]]*)
                err "invalid AXLE_BASE_URL: must not contain whitespace"
                ;;
        esac
        ;;
    http://*)
        if [ "${AXLE_ALLOW_INSECURE_HTTP:-0}" != "1" ]; then
            err "refusing cleartext http:// AXLE_BASE_URL (use https://, or set AXLE_ALLOW_INSECURE_HTTP=1 explicitly)"
        fi
        case "$BASE_URL" in
            *[[:space:]]*)
                err "invalid AXLE_BASE_URL: must not contain whitespace"
                ;;
        esac
        ;;
    *)
        err "invalid AXLE_BASE_URL: '$BASE_URL' (must start with https://)"
        ;;
esac

if [ -z "$INSTALL_DIR" ]; then
    if [ "$(id -u)" -eq 0 ]; then
        INSTALL_DIR="/usr/local/bin"
    elif [ -n "${XDG_BIN_HOME:-}" ]; then
        INSTALL_DIR="$XDG_BIN_HOME"
    elif [ -n "${HOME:-}" ]; then
        INSTALL_DIR="${HOME}/.local/bin"
    else
        err "cannot determine install directory; set AXLE_INSTALL_DIR or pass --dir"
    fi
fi

# Strip trailing slash unless installing to root "/"
if [ "$INSTALL_DIR" != "/" ]; then
    INSTALL_DIR="${INSTALL_DIR%/}"
fi

# Detect downloader (curl preferred, wget fallback)
DOWNLOADER=""
WGET_IS_GNU="0"
if command -v curl >/dev/null 2>&1; then
    DOWNLOADER="curl"
elif command -v wget >/dev/null 2>&1; then
    DOWNLOADER="wget"
    case "$(wget --help 2>&1 || true)" in
        *--https-only*)
            WGET_IS_GNU="1"
            ;;
    esac
else
    err "either 'curl' or 'wget' is required to download Axle"
fi

need_cmd tar
need_cmd mktemp
need_cmd uname
need_cmd awk
need_cmd tr

download_file() {
    url="$1"
    dest="$2"
    if [ "$DOWNLOADER" = "curl" ]; then
        case "$url" in
            https://*)
                curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 300 --retry 3 --retry-delay 1 -o "$dest" -- "$url"
                ;;
            *)
                curl -fsSL --proto '=http,https' --connect-timeout 15 --max-time 300 --retry 3 --retry-delay 1 -o "$dest" -- "$url"
                ;;
        esac
    elif [ "$WGET_IS_GNU" = "1" ]; then
        case "$url" in
            https://*)
                wget -q --https-only --secure-protocol=TLSv1_2 --timeout=30 --tries=3 -O "$dest" -- "$url"
                ;;
            *)
                wget -q --timeout=30 --tries=3 -O "$dest" -- "$url"
                ;;
        esac
    else
        err "BusyBox wget does not support --https-only / TLS 1.2 enforcement; install curl or GNU wget"
    fi
}

resolve_latest_tag() {
    latest_url="${BASE_URL}/releases/latest"
    if [ "$DOWNLOADER" = "curl" ]; then
        case "$latest_url" in
            https://*)
                eff_url="$(curl -fsSLI --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 30 --retry 3 --retry-delay 1 -o /dev/null -w '%{url_effective}' -- "$latest_url")" \
                    || err "failed to resolve latest release from ${latest_url}"
                ;;
            *)
                eff_url="$(curl -fsSLI --proto '=http,https' --connect-timeout 15 --max-time 30 --retry 3 --retry-delay 1 -o /dev/null -w '%{url_effective}' -- "$latest_url")" \
                    || err "failed to resolve latest release from ${latest_url}"
                ;;
        esac
    else
        if [ "$WGET_IS_GNU" = "1" ]; then
            case "$latest_url" in
                https://*)
                    wget_out="$(wget --spider --https-only --secure-protocol=TLSv1_2 --timeout=30 --tries=3 --max-redirect=5 -S -- "$latest_url" 2>&1)" \
                        || err "failed to resolve latest release from ${latest_url}"
                    ;;
                *)
                    wget_out="$(wget --spider --timeout=30 --tries=3 --max-redirect=5 -S -- "$latest_url" 2>&1)" \
                        || err "failed to resolve latest release from ${latest_url}"
                    ;;
            esac
        else
            err "BusyBox wget does not support --https-only / TLS 1.2 enforcement; install curl or GNU wget"
        fi
        eff_url="$(printf '%s\n' "$wget_out" | awk '
            {
                sub(/\r$/, "")
                if (tolower($1) == "location:") {
                    loc = $2
                }
            }
            END { print loc }
        ')"
    fi

    # Strip query string, fragment, and trailing slash
    eff_url="${eff_url%%\?*}"
    eff_url="${eff_url%%#*}"
    eff_url="${eff_url%/}"

    case "$eff_url" in
        */releases/tag/*)
            tag="${eff_url##*/releases/tag/}"
            ;;
        *)
            err "no published GitHub release found at ${latest_url} (specify a tag with --version if using a prerelease)"
            ;;
    esac
    printf '%s' "$tag"
}

detect_target() {
    os="$(uname -s)"
    arch="$(uname -m)"

    case "$os" in
        Linux)
            case "$arch" in
                x86_64|amd64)
                    printf 'x86_64-unknown-linux-musl'
                    ;;
                aarch64|arm64)
                    printf 'aarch64-unknown-linux-musl'
                    ;;
                *)
                    err "unsupported Linux architecture: '$arch' (supported: x86_64, aarch64)"
                    ;;
            esac
            ;;
        Darwin)
            # Prefer native Apple Silicon binary when running under Rosetta 2
            if [ "$arch" = "x86_64" ]; then
                sysctl_bin=""
                if command -v sysctl >/dev/null 2>&1; then
                    sysctl_bin="sysctl"
                elif [ -x /usr/sbin/sysctl ]; then
                    sysctl_bin="/usr/sbin/sysctl"
                fi
                if [ -n "$sysctl_bin" ]; then
                    if [ "$("$sysctl_bin" -n sysctl.proc_translated 2>/dev/null || printf '0')" = "1" ]; then
                        arch="arm64"
                    fi
                fi
            fi
            case "$arch" in
                arm64|aarch64)
                    printf 'aarch64-apple-darwin'
                    ;;
                x86_64|amd64)
                    printf 'x86_64-apple-darwin'
                    ;;
                *)
                    err "unsupported macOS architecture: '$arch' (supported: arm64, x86_64)"
                    ;;
            esac
            ;;
        *)
            err "unsupported operating system: '$os' (supported: Linux, macOS)"
            ;;
    esac
}

sha256_file() {
    file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$file" | awk '{print $1}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$file" | awk '{print $NF}'
    else
        err "cannot verify SHA-256 checksum: none of 'sha256sum', 'shasum', or 'openssl' found"
    fi
}

is_sha256_hex() {
    val="$1"
    [ "${#val}" -eq 64 ] || return 1
    case "$val" in
        *[!0-9a-f]*) return 1 ;;
        *) return 0 ;;
    esac
}

# Fail fast if Cosign verification was requested but `cosign` is unavailable
if [ "$VERIFY_SIG" = "1" ]; then
    need_cmd cosign
fi

# Resolve and validate version tag
if [ "$VERSION" = "latest" ]; then
    say "==> Resolving latest Axle release from ${BASE_URL}..."
    TAG="$(resolve_latest_tag)"
else
    case "$VERSION" in
        v*) TAG="$VERSION" ;;
        *)  TAG="v${VERSION}" ;;
    esac
fi

case "$TAG" in
    *[!A-Za-z0-9._-]*|*..*|""|"v")
        err "invalid release tag: '$TAG'"
        ;;
    v[0-9]*)
        ;;
    *)
        err "invalid release tag: '$TAG' (expected semver tag like v0.1.0)"
        ;;
esac

# Validate install directory before downloading
mkdir -p -- "$INSTALL_DIR" 2>/dev/null \
    || err "cannot create install directory '${INSTALL_DIR}' (re-run with sudo or specify --dir ~/.local/bin)"
if [ ! -w "$INSTALL_DIR" ]; then
    err "install directory '${INSTALL_DIR}' is not writable (re-run with sudo or specify --dir ~/.local/bin)"
fi

TARGET="$(detect_target)"
if [ "$FLAVOR" = "standalone" ]; then
    ARCHIVE="axle-${TAG}-${TARGET}-standalone.tar.gz"
    FLAVOR_DESC="standalone, no k8s/pangolin"
else
    ARCHIVE="axle-${TAG}-${TARGET}.tar.gz"
    FLAVOR_DESC="full"
fi
DOWNLOAD_BASE="${BASE_URL}/releases/download/${TAG}"
ARCHIVE_URL="${DOWNLOAD_BASE}/${ARCHIVE}"
CHECKSUMS_URL="${DOWNLOAD_BASE}/checksums.txt"
CHECKSUMS_BUNDLE_URL="${DOWNLOAD_BASE}/checksums.txt.sigstore.json"

tmp_base="${TMPDIR:-/tmp}"
TMP_DIR="$(mktemp -d "${tmp_base%/}/axle.XXXXXXXXXX")"

say "==> Downloading ${ARCHIVE} (${TAG} / ${TARGET} / ${FLAVOR_DESC})..."
download_file "$ARCHIVE_URL" "${TMP_DIR}/${ARCHIVE}" \
    || err "failed to download ${ARCHIVE_URL}"

say "==> Downloading and verifying SHA-256 checksum..."
download_file "$CHECKSUMS_URL" "${TMP_DIR}/checksums.txt" \
    || err "failed to download ${CHECKSUMS_URL}"

if [ "$VERIFY_SIG" = "1" ]; then
    say "==> Downloading and verifying Cosign signature bundle..."
    download_file "$CHECKSUMS_BUNDLE_URL" "${TMP_DIR}/checksums.txt.sigstore.json" \
        || err "failed to download ${CHECKSUMS_BUNDLE_URL}"
    cosign verify-blob \
        --bundle "${TMP_DIR}/checksums.txt.sigstore.json" \
        --certificate-identity "https://github.com/${REPO}/.github/workflows/release.yml@refs/tags/${TAG}" \
        --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
        "${TMP_DIR}/checksums.txt" \
        || err "Cosign signature verification failed for checksums.txt"
    say "    Cosign signature verified"
fi

CHECKSUM_RES="$(awk -v file="$ARCHIVE" '
    {
        sub(/\r$/, "")
        if (NF != 2) next
        name = $2
        sub(/^\*/, "", name)
        if (name == file) {
            count++
            hash = tolower($1)
        }
    }
    END {
        if (count == 1) {
            print hash
        } else if (count > 1) {
            print "DUPLICATE"
        }
    }
' "${TMP_DIR}/checksums.txt")"

if [ "$CHECKSUM_RES" = "DUPLICATE" ]; then
    err "multiple conflicting checksum entries for '${ARCHIVE}' in checksums.txt"
fi
if [ -z "$CHECKSUM_RES" ] || ! is_sha256_hex "$CHECKSUM_RES"; then
    err "valid SHA-256 checksum entry for '${ARCHIVE}' not found in checksums.txt"
fi
EXPECTED_SHA="$CHECKSUM_RES"

ACTUAL_SHA="$(sha256_file "${TMP_DIR}/${ARCHIVE}" | tr '[:upper:]' '[:lower:]')"
if ! is_sha256_hex "$ACTUAL_SHA"; then
    err "failed to compute valid SHA-256 checksum for ${ARCHIVE}"
fi
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
    err "SHA-256 mismatch for ${ARCHIVE}: expected ${EXPECTED_SHA}, got ${ACTUAL_SHA}"
fi
say "    Checksum verified (${ACTUAL_SHA})"

mkdir -p -- "${TMP_DIR}/extract"
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}/extract" axle

if [ -L "${TMP_DIR}/extract/axle" ] || [ ! -f "${TMP_DIR}/extract/axle" ]; then
    err "archive ${ARCHIVE} did not contain expected regular 'axle' binary"
fi

TMP_BIN="$(mktemp "${INSTALL_DIR}/.axle.tmp.XXXXXXXXXX")"
cat < "${TMP_DIR}/extract/axle" > "$TMP_BIN"
chmod 0755 -- "$TMP_BIN"
mv -f -- "$TMP_BIN" "${INSTALL_DIR}/axle"
TMP_BIN=""

INSTALLED_VER="$("${INSTALL_DIR}/axle" --version 2>/dev/null || true)"
say "==> Installed ${INSTALLED_VER:-axle} to ${INSTALL_DIR}/axle"

case ":${PATH:-}:" in
    *":${INSTALL_DIR}:"*)
        ;;
    *)
        say ""
        say "NOTE: '${INSTALL_DIR}' is not in your PATH. Add it to your shell profile:"
        say "  export PATH=\"${INSTALL_DIR}:\$PATH\""
        ;;
esac
