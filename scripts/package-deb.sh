#!/usr/bin/env bash
set -euo pipefail

# Build a Debian/Ubuntu .deb package from a compiled static musl spritz or spritz-cloud binary using dpkg-deb.
# Usage:
#   ./scripts/package-deb.sh [--package spritz|spritz-cloud] --version 2.1.0 --arch amd64 --binary dist/x86_64-unknown-linux-musl/spritz --out-dir dist/release-assets

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

PACKAGE="spritz"
VERSION=""
ARCH=""
BINARY=""
OUT_DIR="${ROOT_DIR}/dist/deb"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --package)
      PACKAGE="${2:?--package requires a value (spritz or spritz-cloud)}"
      shift 2
      ;;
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

case "${PACKAGE}" in
  spritz|spritz-cloud) ;;
  *)
    echo "ERROR: unsupported package '${PACKAGE}' (expected spritz or spritz-cloud)" >&2
    exit 1
    ;;
esac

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
# so pre-releases (e.g. 2.1.0~rc.1) sort strictly before final 2.1.0 in APT.
CLEAN_VER="${VERSION#v}"
DEB_VER="${CLEAN_VER/-/\~}"

if ! [[ "${DEB_VER}" =~ ^[0-9]+\.[0-9]+\.[0-9]+([~.+][0-9A-Za-z.+~-]+)?$ ]]; then
  echo "ERROR: invalid Debian version '${DEB_VER}' (derived from '${VERSION}')" >&2
  exit 1
fi

STAGE="$(mktemp -d)"
trap 'rm -rf "${STAGE}"' EXIT

PKG_ROOT="${STAGE}/${PACKAGE}_${DEB_VER}_${ARCH}"

if [[ "${PACKAGE}" == "spritz" ]]; then
  install -d -m 0755 \
    "${PKG_ROOT}/DEBIAN" \
    "${PKG_ROOT}/usr/bin" \
    "${PKG_ROOT}/etc/spritz" \
    "${PKG_ROOT}/etc/spritz/jails.d" \
    "${PKG_ROOT}/usr/lib/systemd/system" \
    "${PKG_ROOT}/usr/share/spritz/jails" \
    "${PKG_ROOT}/usr/share/doc/spritz"

  install -m 0755 "${BINARY}" "${PKG_ROOT}/usr/bin/spritz"
  install -m 0644 "${ROOT_DIR}/spritz.toml.example" "${PKG_ROOT}/etc/spritz/spritz.toml"
  install -m 0644 "${ROOT_DIR}"/jails/*.toml "${PKG_ROOT}/usr/share/spritz/jails/"

  sed 's|/usr/local/bin/spritz|/usr/bin/spritz|g' "${ROOT_DIR}/contrib/spritz.service" \
    > "${PKG_ROOT}/usr/lib/systemd/system/spritz.service"
  chmod 0644 "${PKG_ROOT}/usr/lib/systemd/system/spritz.service"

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
Suggests: spritz-cloud
Installed-Size: ${INSTALLED_SIZE}
Maintainer: rescue-cats <noreply@github.com>
Homepage: https://github.com/rescue-cats/spritz
Description: Lightweight Fail2Ban replacement using Linux nftables timeout sets
 spritz tails log files and systemd-journald with linear-time Rust regexes
 and offloads ban expiration to kernel nftables timeout sets. Zero database,
 zero userspace unban timers, and lockout-proof by default.
CONTROL
else
  install -d -m 0755 \
    "${PKG_ROOT}/DEBIAN" \
    "${PKG_ROOT}/usr/bin" \
    "${PKG_ROOT}/etc/spritz" \
    "${PKG_ROOT}/usr/lib/systemd/system" \
    "${PKG_ROOT}/usr/lib/systemd/system/spritz.service.d" \
    "${PKG_ROOT}/usr/share/doc/spritz-cloud"

  install -m 0755 "${BINARY}" "${PKG_ROOT}/usr/bin/spritz-cloud"
  install -m 0600 "${ROOT_DIR}/cloud.toml.example" "${PKG_ROOT}/etc/spritz/cloud.toml"

  sed 's|/usr/local/bin/spritz-cloud|/usr/bin/spritz-cloud|g' "${ROOT_DIR}/contrib/spritz-cloud.service" \
    > "${PKG_ROOT}/usr/lib/systemd/system/spritz-cloud.service"
  chmod 0644 "${PKG_ROOT}/usr/lib/systemd/system/spritz-cloud.service"
  install -m 0644 "${ROOT_DIR}/contrib/spritz-cloud-dropin.conf" \
    "${PKG_ROOT}/usr/lib/systemd/system/spritz.service.d/10-spritz-cloud.conf"

  install -m 0644 "${ROOT_DIR}/packaging/deb/copyright" "${PKG_ROOT}/usr/share/doc/spritz-cloud/copyright"

  install -m 0755 "${ROOT_DIR}/packaging/deb/cloud-postinst" "${PKG_ROOT}/DEBIAN/postinst"
  install -m 0755 "${ROOT_DIR}/packaging/deb/cloud-prerm" "${PKG_ROOT}/DEBIAN/prerm"
  install -m 0755 "${ROOT_DIR}/packaging/deb/cloud-postrm" "${PKG_ROOT}/DEBIAN/postrm"

  printf '/etc/spritz/cloud.toml\n' > "${PKG_ROOT}/DEBIAN/conffiles"
  chmod 0644 "${PKG_ROOT}/DEBIAN/conffiles"

  INSTALLED_SIZE="$(du -sk "${PKG_ROOT}" --exclude="${PKG_ROOT}/DEBIAN" | awk '{print $1}')"

  cat > "${PKG_ROOT}/DEBIAN/control" << CONTROL
Package: spritz-cloud
Version: ${DEB_VER}
Section: net
Priority: optional
Architecture: ${ARCH}
Depends: spritz (>= ${DEB_VER})
Recommends: systemd
Installed-Size: ${INSTALLED_SIZE}
Maintainer: rescue-cats <noreply@github.com>
Homepage: https://github.com/rescue-cats/spritz
Description: Unprivileged HTTPS threat feed sync companion for spritz
 spritz-cloud runs with zero Linux capabilities to fetch HTTPS threat
 intelligence blocklists and write them atomically for spritz to verify
 and enforce in kernel nftables interval sets.
CONTROL
fi

chmod 0644 "${PKG_ROOT}/DEBIAN/control"

# Generate DEBIAN/md5sums for all non-conffile regular files (Debian policy / dpkg --verify)
(
  cd "${PKG_ROOT}"
  find . -type f ! -path './DEBIAN/*' ! -path './etc/*' -printf '%P\0' \
    | LC_ALL=C sort -z \
    | xargs -0 -r md5sum > "${PKG_ROOT}/DEBIAN/md5sums"
)
chmod 0644 "${PKG_ROOT}/DEBIAN/md5sums"

mkdir -p "${OUT_DIR}"
OUT_DEB="${OUT_DIR}/${PACKAGE}_${DEB_VER}_${ARCH}.deb"
# Force xz compression so packages built on Ubuntu CI remain compatible with Debian 11 / Ubuntu 20.04 (dpkg < 1.21.18)
dpkg-deb --root-owner-group -Zxz --build "${PKG_ROOT}" "${OUT_DEB}" >/dev/null

echo "Built ${OUT_DEB} ($(du -h "${OUT_DEB}" | awk '{print $1}'))"
