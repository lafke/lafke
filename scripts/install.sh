#!/bin/sh
set -eu

REPO="${REPO:-lafke/lafke}"
BINARY="${BINARY:-lafke}"
INSTALL_DIR="${INSTALL_DIR:-}"
VERSION="${VERSION:-}"
SKIP_ATTESTATION="${SKIP_ATTESTATION:-}"
SKIP_ENGINE="${SKIP_ENGINE:-}"

while [ $# -gt 0 ]; do
  case "$1" in
    --version)
      VERSION=$2
      shift 2
      ;;
    --skip-attestation)
      SKIP_ATTESTATION=1
      shift
      ;;
    --skip-engine)
      SKIP_ENGINE=1
      shift
      ;;
    *)
      echo "unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

os=$(uname -s)
arch=$(uname -m)

case "$os" in
  Darwin) os=darwin ;;
  Linux) os=linux ;;
  MINGW*|MSYS*|CYGWIN*)
    echo "on Windows, run this in PowerShell: irm https://lafke.sh/install.ps1 | iex" >&2
    exit 1
    ;;
  *)
    echo "unsupported OS: $os" >&2
    exit 1
    ;;
esac

case "$arch" in
  x86_64|amd64) arch=amd64 ;;
  arm64|aarch64) arch=arm64 ;;
  *)
    echo "unsupported architecture: $arch" >&2
    exit 1
    ;;
esac

resolve_latest() {
  if command -v gh >/dev/null 2>&1; then
    gh release view --repo "$REPO" --json tagName --jq .tagName
    return 0
  fi
  url="https://github.com/${REPO}/releases/latest"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSLI -o /dev/null -w '%{url_effective}' "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget --max-redirect=0 --server-response "$url" 2>&1 | awk 'tolower($1) == "location:" { print $2; exit }'
  else
    echo "curl, wget, or gh is required" >&2
    exit 1
  fi
}

if [ -z "$VERSION" ]; then
  latest=$(resolve_latest)
  VERSION=${latest##*/}
fi
if [ -z "$VERSION" ]; then
  echo "could not resolve latest release" >&2
  exit 1
fi

archive="${BINARY}_${os}_${arch}.tar.gz"
base="https://github.com/${REPO}/releases/download/${VERSION}"
archive_url="${base}/${archive}"
checksums_url="${base}/checksums.txt"

if [ -z "$INSTALL_DIR" ]; then
  if [ -w /usr/local/bin ]; then
    INSTALL_DIR=/usr/local/bin
  else
    INSTALL_DIR="${HOME}/.local/bin"
  fi
fi

say() {
  printf '%s\n' "$*"
}

say "lafke ${VERSION} (${os}/${arch})"
say "install dir: ${INSTALL_DIR}"

mkdir -p "$INSTALL_DIR"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

download() {
  url=$1
  dest=$2
  token="${GH_TOKEN:-${GITHUB_TOKEN:-}}"
  if command -v curl >/dev/null 2>&1; then
    if [ -n "$token" ]; then
      curl -fsSL -H "Authorization: Bearer ${token}" -H "Accept: application/octet-stream" "$url" -o "$dest"
    else
      curl -fsSL "$url" -o "$dest"
    fi
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dest" "$url"
  else
    echo "curl or wget is required" >&2
    exit 1
  fi
}

fetch_assets() {
  if command -v gh >/dev/null 2>&1; then
    gh release download "$VERSION" --repo "$REPO" --pattern "$archive" --pattern checksums.txt --dir "$tmp"
    return 0
  fi
  download "$checksums_url" "${tmp}/checksums.txt"
  download "$archive_url" "${tmp}/${archive}"
}

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo "sha256sum or shasum is required" >&2
    exit 1
  fi
}

say "downloading ${archive}"
fetch_assets

expected=$(awk -v name="$archive" '$2 == name { print $1; exit }' "${tmp}/checksums.txt")
if [ -z "$expected" ]; then
  echo "no checksum for ${archive}" >&2
  exit 1
fi

got=$(sha256 "${tmp}/${archive}")
if [ "$got" != "$expected" ]; then
  echo "checksum mismatch for ${archive}" >&2
  echo "expected ${expected}" >&2
  echo "got      ${got}" >&2
  exit 1
fi

say "checksum ok: sha256:${got}"

verify_attestation() {
  if ! gh attestation verify "$1" --repo "$REPO"; then
    echo "attestation verification failed for $2" >&2
    echo "if gh is not signed in, run: gh auth login" >&2
    exit 1
  fi
}

# The archive and the executable in it must carry a valid GitHub attestation from REPO.
# Nothing is installed until they do.
if [ -n "$SKIP_ATTESTATION" ]; then
  echo "warning: attestation verification skipped" >&2
else
  if ! command -v gh >/dev/null 2>&1; then
    echo "error: the GitHub CLI (gh) is required to verify provenance" >&2
    echo "install gh, or pass --skip-attestation (SKIP_ATTESTATION=1) to install without it" >&2
    exit 1
  fi
  say "verifying attestation from ${REPO}"
  verify_attestation "${tmp}/${archive}" "$archive"
fi

tar -xzf "${tmp}/${archive}" -C "$tmp"

if [ -z "$SKIP_ATTESTATION" ]; then
  verify_attestation "${tmp}/${BINARY}" "$BINARY"
  say "attestation ok"
fi

install -m 0755 "${tmp}/${BINARY}" "${INSTALL_DIR}/${BINARY}"

say ""
say "installed:"
say "  ${INSTALL_DIR}/${BINARY}"
"${INSTALL_DIR}/${BINARY}" version

# The analysis engine is released separately; the CLI downloads and verifies it.
if [ -n "$SKIP_ENGINE" ]; then
  say ""
  say "skipped the analysis engine; install it later with: ${BINARY} engine install"
elif [ -n "$SKIP_ATTESTATION" ]; then
  "${INSTALL_DIR}/${BINARY}" engine install --skip-attestation
else
  "${INSTALL_DIR}/${BINARY}" engine install
fi

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    say ""
    say "${INSTALL_DIR} is not on your PATH; add it with:"
    say "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac

say ""
say "get started: lafke --help"
