#!/bin/sh
set -eu

REPO="${TERMSHARK_REPO:-0x0FACED/termshark}"
API_BASE="${TERMSHARK_API_BASE:-https://api.github.com}"
DOWNLOAD_BASE="${TERMSHARK_DOWNLOAD_BASE:-https://github.com}"
INSTALL_DIR="${TERMSHARK_INSTALL_DIR:-${HOME}/.local/bin}"
VERSION="${TERMSHARK_VERSION:-}"
PRERELEASE=0

usage() {
    cat <<'EOF'
Install termshark without sudo (Linux / macOS).

Usage:
  install.sh [options]

Options:
  -v, --version <tag>   Install a specific version (e.g. v2.5.0 or v2.5.0-rc.1)
  -d, --dir <path>      Target directory for the binary (default: ~/.local/bin)
      --prerelease      Allow selecting the latest prerelease when no version is given
  -h, --help            Show this help

Environment variables:
  TERMSHARK_VERSION     Same as --version
  TERMSHARK_INSTALL_DIR Same as --dir
EOF
}

say() {
    printf '%s\n' "$*"
}

err() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || err "required command not found: $1"
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        -v|--version)
            [ "$#" -ge 2 ] || err "missing value for $1"
            VERSION="$2"
            shift 2
            ;;
        -d|--dir)
            [ "$#" -ge 2 ] || err "missing value for $1"
            INSTALL_DIR="$2"
            shift 2
            ;;
        --prerelease)
            PRERELEASE=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            err "unknown option: $1 (try --help)"
            ;;
    esac
done

need_cmd uname
need_cmd mktemp
need_cmd tar

fetch_to() {
    url="$1"
    dest="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL -H "Accept: application/vnd.github+json" -o "$dest" "$url"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$dest" "$url"
    else
        err "curl or wget is required to download release files"
    fi
}

fetch_stdout() {
    url="$1"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL -H "Accept: application/vnd.github+json" "$url"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO- "$url"
    else
        err "curl or wget is required to query GitHub releases"
    fi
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
        err "sha256sum, shasum, or openssl is required for SHA-256 verification"
    fi
}

detect_os() {
    case "$(uname -s)" in
        Linux) printf 'linux' ;;
        Darwin) printf 'macOS' ;;
        *) err "unsupported OS '$(uname -s)'; install.sh supports Linux and macOS (see README.md for Windows)" ;;
    esac
}

detect_arch() {
    arch="$(uname -m)"
    case "$arch" in
        x86_64|amd64) printf 'x64' ;;
        arm64|aarch64) printf 'arm64' ;;
        armv6l|armv7l|arm)
            [ "$1" = "linux" ] || err "unsupported architecture '$arch' on $1"
            printf 'armv6'
            ;;
        *) err "unsupported architecture: $arch" ;;
    esac
}

resolve_version() {
    if [ -n "$VERSION" ]; then
        case "$VERSION" in
            v*) printf '%s' "$VERSION" ;;
            *) printf 'v%s' "$VERSION" ;;
        esac
        return
    fi

    if [ "$PRERELEASE" -eq 1 ]; then
        json=$(fetch_stdout "${API_BASE}/repos/${REPO}/releases?per_page=1") ||
            err "failed to query releases from ${API_BASE}/repos/${REPO}/releases"
    else
        json=$(fetch_stdout "${API_BASE}/repos/${REPO}/releases/latest") ||
            err "no stable release found yet; pass --version <tag> (e.g. --version v2.5.0-rc.1) or --prerelease"
    fi

    tag=$(printf '%s' "$json" | tr '\n' ' ' | grep -o '"tag_name"[[:space:]]*:[[:space:]]*"[^"]*"' | head -n 1 | sed 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)"/\1/')
    [ -n "$tag" ] || err "could not determine release tag from GitHub API response"
    printf '%s' "$tag"
}

[ "$INSTALL_DIR" != "/" ] && INSTALL_DIR="${INSTALL_DIR%/}"
os="$(detect_os)"
arch="$(detect_arch "$os")"
tag="$(resolve_version)"
ver="${tag#v}"
ver_safe="$(printf '%s' "$ver" | tr '+' '_')"

stem="termshark_${ver_safe}_${os}_${arch}"
archive="${stem}.tar.gz"
base_url="${DOWNLOAD_BASE}/${REPO}/releases/download/${tag}"

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT INT TERM

say "Downloading termshark ${tag} (${os}/${arch})..."
fetch_to "${base_url}/${archive}" "${tmpdir}/${archive}" ||
    err "failed to download ${base_url}/${archive}"
fetch_to "${base_url}/checksums.txt" "${tmpdir}/checksums.txt" ||
    err "failed to download ${base_url}/checksums.txt"

expected_sha=$(awk -v target="$archive" '
    {
        sub(/\r$/, "")
        name = $2
        sub(/^\.\//, "", name)
        if (name == target) {
            print tolower($1)
            exit
        }
    }
' "${tmpdir}/checksums.txt")

[ -n "$expected_sha" ] || err "checksum entry for ${archive} not found in checksums.txt"

actual_sha="$(sha256_file "${tmpdir}/${archive}" | tr '[:upper:]' '[:lower:]')"
if [ "$actual_sha" != "$expected_sha" ]; then
    err "SHA-256 mismatch for ${archive}: expected ${expected_sha}, got ${actual_sha}"
fi
say "Verified SHA-256 checksum."

mkdir -p "${tmpdir}/unpack"
tar -xzf "${tmpdir}/${archive}" -C "${tmpdir}/unpack"

bin_src="${tmpdir}/unpack/${stem}/termshark"
if [ ! -f "$bin_src" ]; then
    bin_src="$(find "${tmpdir}/unpack" -maxdepth 2 -type f -name termshark | head -n 1 || true)"
fi
[ -f "$bin_src" ] || err "termshark binary not found inside ${archive}"

mkdir -p "$INSTALL_DIR"
tmp_dst="${INSTALL_DIR}/.termshark.tmp.$$"
cp "$bin_src" "$tmp_dst"
chmod 0755 "$tmp_dst"
mv -f "$tmp_dst" "${INSTALL_DIR}/termshark"

say "Installed termshark to ${INSTALL_DIR}/termshark"

case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
        say ""
        say "Hint: ${INSTALL_DIR} is not in your PATH."
        say "Add it to your shell profile (~/.bashrc, ~/.zshrc, etc.):"
        say "  export PATH=\"${INSTALL_DIR}:\$PATH\""
        ;;
esac

if ! command -v tshark >/dev/null 2>&1; then
    say ""
    say "Hint: tshark was not found in PATH. Termshark requires TShark (from Wireshark) at runtime."
    if [ "$os" = "macOS" ]; then
        say "Install Wireshark/TShark on macOS, e.g.:"
        say "  brew install wireshark"
    else
        say "Install tshark with your distribution's package manager, e.g.:"
        say "  sudo apt install tshark   # Debian/Ubuntu"
        say "  sudo dnf install wireshark-cli   # Fedora/RHEL"
    fi
elif [ "$os" = "linux" ]; then
    say ""
    say "Note: for live packet capture without root on Linux, ensure your user has dumpcap capture privileges"
    say "(e.g. membership in the 'wireshark' group after 'dpkg-reconfigure wireshark-common')."
fi
