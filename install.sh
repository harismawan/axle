#!/bin/sh
# Axle installer — downloads a verified prebuilt release binary from GitHub Releases.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/harismawan/axle/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/harismawan/axle/main/install.sh | sh -s -- --version v0.1.0 --dir /usr/local/bin
#
# Environment variables:
#   AXLE_VERSION      Version tag to install (default: latest; accepts 0.1.0 or v0.1.0)
#   AXLE_INSTALL_DIR  Target directory (default: /usr/local/bin for root, else $XDG_BIN_HOME or $HOME/.local/bin)
#   AXLE_REPO         GitHub repository (default: harismawan/axle)
#   AXLE_BASE_URL     Override release base URL (default: https://github.com/$AXLE_REPO)

set -eu

REPO="${AXLE_REPO:-harismawan/axle}"
VERSION="${AXLE_VERSION:-latest}"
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
      --repo <OWNER/REPO>  GitHub repository (default: harismawan/axle)
  -h, --help               Print this help message

Environment variables:
  AXLE_VERSION, AXLE_INSTALL_DIR, AXLE_REPO, AXLE_BASE_URL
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
    if [ -n "$TMP_BIN" ] && [ -e "$TMP_BIN" ]; then
        rm -f "$TMP_BIN" 2>/dev/null || true
    fi
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf "$TMP_DIR" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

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
            VERSION="$2"
            shift 2
            ;;
        --version=*)
            VERSION="${1#--version=}"
            shift
            ;;
        -d|--dir)
            [ "$#" -ge 2 ] || err "missing value for $1"
            INSTALL_DIR="$2"
            shift 2
            ;;
        --dir=*)
            INSTALL_DIR="${1#--dir=}"
            shift
            ;;
        --repo)
            [ "$#" -ge 2 ] || err "missing value for $1"
            REPO="$2"
            shift 2
            ;;
        --repo=*)
            REPO="${1#--repo=}"
            shift
            ;;
        *)
            err "unknown option: $1 (try --help)"
            ;;
    esac
done

# Validate repository name
case "$REPO" in
    *[!A-Za-z0-9._/-]*|"")
        err "invalid repository name: '$REPO'"
        ;;
esac

if [ -z "$BASE_URL" ]; then
    BASE_URL="https://github.com/${REPO}"
fi
BASE_URL="${BASE_URL%/}"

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

# Detect downloader (curl preferred, wget fallback)
DOWNLOADER=""
if command -v curl >/dev/null 2>&1; then
    DOWNLOADER="curl"
elif command -v wget >/dev/null 2>&1; then
    DOWNLOADER="wget"
else
    err "either 'curl' or 'wget' is required to download Axle"
fi

need_cmd tar
need_cmd mktemp
need_cmd uname

download_file() {
    url="$1"
    dest="$2"
    if [ "$DOWNLOADER" = "curl" ]; then
        case "$url" in
            https://*)
                curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --retry-delay 1 -o "$dest" "$url"
                ;;
            *)
                curl -fsSL --retry 3 --retry-delay 1 -o "$dest" "$url"
                ;;
        esac
    else
        wget -qO "$dest" "$url"
    fi
}

resolve_latest_tag() {
    latest_url="${BASE_URL}/releases/latest"
    if [ "$DOWNLOADER" = "curl" ]; then
        case "$latest_url" in
            https://*)
                eff_url="$(curl -fsSLI --proto '=https' --tlsv1.2 -o /dev/null -w '%{url_effective}' "$latest_url")"
                ;;
            *)
                eff_url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$latest_url")"
                ;;
        esac
    else
        eff_url="$(wget --spider --max-redirect=5 -S "$latest_url" 2>&1 | awk '/^[[:space:]]*[Ll]ocation:/ {loc=$2} END {print loc}' | tr -d '\r')"
    fi

    tag="${eff_url##*/}"
    case "$eff_url" in
        */releases/tag/*)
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
            if [ "$arch" = "x86_64" ] && command -v sysctl >/dev/null 2>&1; then
                if [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || printf '0')" = "1" ]; then
                    arch="arm64"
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
    *[!A-Za-z0-9._-]*|"v"|"")
        err "invalid release tag: '$TAG'"
        ;;
esac

TARGET="$(detect_target)"
ARCHIVE="axle-${TAG}-${TARGET}.tar.gz"
DOWNLOAD_BASE="${BASE_URL}/releases/download/${TAG}"
ARCHIVE_URL="${DOWNLOAD_BASE}/${ARCHIVE}"
CHECKSUMS_URL="${DOWNLOAD_BASE}/checksums.txt"

TMP_DIR="$(mktemp -d)"

say "==> Downloading ${ARCHIVE} (${TAG} / ${TARGET})..."
download_file "$ARCHIVE_URL" "${TMP_DIR}/${ARCHIVE}" \
    || err "failed to download ${ARCHIVE_URL}"

say "==> Downloading and verifying SHA-256 checksum..."
download_file "$CHECKSUMS_URL" "${TMP_DIR}/checksums.txt" \
    || err "failed to download ${CHECKSUMS_URL}"

EXPECTED_SHA="$(awk -v file="$ARCHIVE" '
    {
        name = $2
        sub(/^\*/, "", name)
        if (name == file) {
            print tolower($1)
            exit
        }
    }
' "${TMP_DIR}/checksums.txt")"

if [ -z "$EXPECTED_SHA" ]; then
    err "checksum entry for '${ARCHIVE}' not found in checksums.txt"
fi

ACTUAL_SHA="$(sha256_file "${TMP_DIR}/${ARCHIVE}" | tr '[:upper:]' '[:lower:]')"
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
    err "SHA-256 mismatch for ${ARCHIVE}: expected ${EXPECTED_SHA}, got ${ACTUAL_SHA}"
fi
say "    Checksum verified (${ACTUAL_SHA})"

mkdir -p "${TMP_DIR}/extract"
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}/extract"

if [ ! -f "${TMP_DIR}/extract/axle" ]; then
    err "archive ${ARCHIVE} did not contain expected 'axle' binary"
fi

mkdir -p "$INSTALL_DIR"
TMP_BIN="${INSTALL_DIR}/.axle.tmp.$$"
cp "${TMP_DIR}/extract/axle" "$TMP_BIN"
chmod 0755 "$TMP_BIN"
mv -f "$TMP_BIN" "${INSTALL_DIR}/axle"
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
