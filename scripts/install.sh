#!/usr/bin/env sh
set -eu

TUTELA_REPO="${TUTELA_REPO:-YOUR_GITHUB_USER/tutela}"
INSTALL_DIR="${TUTELA_INSTALL_DIR:-$HOME/.local/bin}"

if [ "$TUTELA_REPO" = "YOUR_GITHUB_USER/tutela" ]; then
  echo "Warning: TUTELA_REPO is set to placeholder 'YOUR_GITHUB_USER/tutela'." >&2
  echo "Set TUTELA_REPO=<owner/repo> or update scripts/install.sh before running." >&2
fi

detect_os() {
  case "$(uname -s)" in
    Linux*)  echo "linux" ;;
    Darwin*) echo "darwin" ;;
    *)
      echo "Unsupported OS: $(uname -s)" >&2
      exit 1
      ;;
  esac
}

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64)  echo "amd64" ;;
    arm64|aarch64) echo "arm64" ;;
    *)
      echo "Unsupported architecture: $(uname -m)" >&2
      exit 1
      ;;
  esac
}

fetch_latest_tag() {
  if [ -n "${TUTELA_VERSION:-}" ]; then
    echo "$TUTELA_VERSION"
    return
  fi
  api_url="https://api.github.com/repos/${TUTELA_REPO}/releases/latest"
  tag="$(curl -fsSL "$api_url" | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
  if [ -z "$tag" ]; then
    echo "Failed to determine latest release tag from ${api_url}" >&2
    exit 1
  fi
  echo "$tag"
}

compute_sha256() {
  file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print $1}'
  else
    echo "Neither sha256sum nor shasum is available to verify checksum." >&2
    exit 1
  fi
}

add_to_path_if_missing() {
  dir="$1"
  case ":${PATH}:" in
    *":${dir}:"*) return 0 ;;
  esac
  line="export PATH=\"\$HOME/.local/bin:\$PATH\""
  if [ "$dir" != "$HOME/.local/bin" ]; then
    line="export PATH=\"${dir}:\$PATH\""
  fi
  for profile in "$HOME/.zshrc" "$HOME/.bashrc" "$HOME/.profile"; do
    if [ -f "$profile" ]; then
      if ! grep -Fq "$dir" "$profile" 2>/dev/null; then
        printf '\n%s\n' "$line" >> "$profile"
      fi
    fi
  done
  if [ ! -f "$HOME/.zshrc" ] && [ ! -f "$HOME/.bashrc" ] && [ ! -f "$HOME/.profile" ]; then
    printf '%s\n' "$line" >> "$HOME/.profile"
  fi
  export PATH="${dir}:${PATH}"
}

OS="$(detect_os)"
ARCH="$(detect_arch)"
TAG="$(fetch_latest_tag)"
VERSION="${TAG#v}"
ARCHIVE="tutela_${VERSION}_${OS}_${ARCH}.tar.gz"
BASE_URL="https://github.com/${TUTELA_REPO}/releases/download/${TAG}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

echo "Downloading Tutela ${TAG} (${OS}/${ARCH})..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/checksums.txt" -o "${TMP_DIR}/checksums.txt"

EXPECTED_SHA="$(awk -v file="$ARCHIVE" '$2 == file {print $1}' "${TMP_DIR}/checksums.txt")"
if [ -z "$EXPECTED_SHA" ]; then
  echo "Checksum entry for ${ARCHIVE} not found in checksums.txt" >&2
  exit 1
fi
ACTUAL_SHA="$(compute_sha256 "${TMP_DIR}/${ARCHIVE}")"
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
  echo "SHA-256 verification failed for ${ARCHIVE}!" >&2
  echo "  expected: ${EXPECTED_SHA}" >&2
  echo "  actual:   ${ACTUAL_SHA}" >&2
  exit 1
fi
echo "SHA-256 verified (${ACTUAL_SHA})."

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"
mkdir -p "$INSTALL_DIR"
install -m 0755 "${TMP_DIR}/tutela" "${INSTALL_DIR}/tutela"

add_to_path_if_missing "$INSTALL_DIR"

echo "Installed to ${INSTALL_DIR}/tutela"
"${INSTALL_DIR}/tutela" version
