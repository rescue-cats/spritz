#!/usr/bin/env bash
set -euo pipefail

# Build a Debian/Ubuntu .deb package from a compiled static musl spritz binary using dpkg-deb.
# Usage:
#   ./scripts/package-deb.sh --version 1.0.0 --arch amd64 --binary dist/x86_64-unknown-linux-musl/spritz --out-dir dist/release-assets

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

VERSION=""
ARCH=""
BINARY=""
OUT_DIR="${ROOT_DIR}/dist/deb"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      VERSION="${2:?--version requires a value}"
      shift 2
      ;;
    --arch)
      ARCH="${2:?--arch requires a value (amd64 or arm64)}"
      shift 2
      ;;
    --binary)
      BINARY="${2:?--binary requires a path}"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="${2:?--out-dir requires a path}"
      shift 2
      ;;
    -h|--help)
      sed -n '3,6p' "$0"
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument '$1'" >&2
      exit 1
      ;;
  esac
done

if [[ -z "${VERSION}" || -z "${ARCH}" || -z "${BINARY}" ]]; then
  echo "ERROR: --version, --arch, and --binary are required" >&2
  exit 1
fi

case "${ARCH}" in
  amd64|arm64) ;;
  *)
    echo "ERROR: unsupported Debian arch '${ARCH}' (expected amd64 or arm64)" >&2
    exit 1
    ;;
esac

if [[ ! -f "${BINARY}" ]]; then
  echo "ERROR: binary '${BINARY}' does not exist" >&2
  exit 1
fi

# Strip optional leading 'v' and convert SemVer pre-release '-' to Debian '~'
# so pre-releases (e.g. 1.0.0~rc.1) sort strictly before final 1.0.0 in APT.
CLEAN_VER="${VERSION#v}"
DEB_VER="${CLEAN_VER/-/\~}"

if ! [[ "${DEB_VER}" =~ ^[0-9]+\.[0-9]+\.[0-9]+([~.+][0-9A-Za-z.+~-]+)?$ ]]; then
  echo "ERROR: invalid Debian version '${DEB_VER}' (derived from '${VERSION}')" >&2
  exit 1
fi

STAGE="$(mktemp -d)"
trap 'rm -rf "${STAGE}"' EXIT

PKG_ROOT="${STAGE}/spritz_${DEB_VER}_${ARCH}"
install -d -m 0755 \
  "${PKG_ROOT}/DEBIAN" \
  "${PKG_ROOT}/usr/bin" \
  "${PKG_ROOT}/etc/spritz" \
  "${PKG_ROOT}/etc/spritz/jails.d" \
  "${PKG_ROOT}/lib/systemd/system" \
  "${PKG_ROOT}/usr/share/doc/spritz"

install -m 0755 "${BINARY}" "${PKG_ROOT}/usr/bin/spritz"
install -m 0644 "${ROOT_DIR}/spritz.toml.example" "${PKG_ROOT}/etc/spritz/spritz.toml"

# Reuse contrib/spritz.service as the single source of truth, adjusting the binary path to /usr/bin/spritz
sed 's|/usr/local/bin/spritz|/usr/bin/spritz|g' "${ROOT_DIR}/contrib/spritz.service" \
  > "${PKG_ROOT}/lib/systemd/system/spritz.service"
chmod 0644 "${PKG_ROOT}/lib/systemd/system/spritz.service"

install -m 0644 "${ROOT_DIR}/README.md" "${PKG_ROOT}/usr/share/doc/spritz/README.md"
install -m 0644 "${ROOT_DIR}/CHANGELOG.md" "${PKG_ROOT}/usr/share/doc/spritz/CHANGELOG.md"
install -m 0644 "${ROOT_DIR}/docs/CONFIGURATION.md" "${PKG_ROOT}/usr/share/doc/spritz/CONFIGURATION.md"
install -m 0644 "${ROOT_DIR}/packaging/deb/copyright" "${PKG_ROOT}/usr/share/doc/spritz/copyright"

install -m 0755 "${ROOT_DIR}/packaging/deb/postinst" "${PKG_ROOT}/DEBIAN/postinst"
install -m 0755 "${ROOT_DIR}/packaging/deb/prerm" "${PKG_ROOT}/DEBIAN/prerm"
install -m 0755 "${ROOT_DIR}/packaging/deb/postrm" "${PKG_ROOT}/DEBIAN/postrm"

printf '/etc/spritz/spritz.toml\n' > "${PKG_ROOT}/DEBIAN/conffiles"
chmod 0644 "${PKG_ROOT}/DEBIAN/conffiles"

INSTALLED_SIZE="$(du -sk "${PKG_ROOT}" --exclude="${PKG_ROOT}/DEBIAN" | awk '{print $1}')"

cat > "${PKG_ROOT}/DEBIAN/control" << CONTROL
Package: spritz
Version: ${DEB_VER}
Section: net
Priority: optional
Architecture: ${ARCH}
Depends: nftables
Recommends: systemd
Installed-Size: ${INSTALLED_SIZE}
Maintainer: rescue-cats <https://github.com/rescue-cats/spritz>
Homepage: https://github.com/rescue-cats/spritz
Description: Lightweight Fail2Ban replacement using Linux nftables timeout sets
 spritz tails log files and systemd-journald with linear-time Rust regexes
 and offloads ban expiration to kernel nftables timeout sets. Zero database,
 zero userspace unban timers, and lockout-proof by default.
CONTROL
chmod 0644 "${PKG_ROOT}/DEBIAN/control"

mkdir -p "${OUT_DIR}"
OUT_DEB="${OUT_DIR}/spritz_${DEB_VER}_${ARCH}.deb"
dpkg-deb --root-owner-group --build "${PKG_ROOT}" "${OUT_DEB}" >/dev/null

echo "Built ${OUT_DEB} ($(du -h "${OUT_DEB}" | awk '{print $1}'))"
