#!/usr/bin/env bash
set -euo pipefail

# Build an RPM (.rpm) package from a compiled static musl spritz or spritz-cloud binary using rpmbuild.
# Usage:
#   ./scripts/package-rpm.sh [--package spritz|spritz-cloud] --version 2.1.0 --arch x86_64 --binary dist/x86_64-unknown-linux-musl/spritz --out-dir dist/release-assets

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

PACKAGE="spritz"
VERSION=""
RELEASE="1"
ARCH=""
BINARY=""
OUT_DIR="${ROOT_DIR}/dist/rpm"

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
    --release)
      RELEASE="${2:?--release requires a value}"
      shift 2
      ;;
    --arch)
      ARCH="${2:?--arch requires a value (x86_64 or aarch64)}"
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
  x86_64|aarch64) ;;
  *)
    echo "ERROR: unsupported RPM arch '${ARCH}' (expected x86_64 or aarch64)" >&2
    exit 1
    ;;
esac

if ! [[ "${RELEASE}" =~ ^[0-9]+([.][0-9A-Za-z]+)?$ ]]; then
  echo "ERROR: invalid RPM release '${RELEASE}'" >&2
  exit 1
fi

if [[ ! -f "${BINARY}" ]]; then
  echo "ERROR: binary '${BINARY}' does not exist" >&2
  exit 1
fi

if ! command -v rpmbuild >/dev/null 2>&1; then
  echo "ERROR: rpmbuild not found in PATH (install rpm / rpm-build)" >&2
  exit 1
fi

# Strip optional leading 'v', replace SemVer pre-release '-' with RPM '~'
# (so pre-releases like 2.1.0~rc.1 sort strictly before 2.1.0), and '+' with '^'
# (RPM post-release/build separator, avoiding illegal characters in Version).
CLEAN_VER="${VERSION#v}"
RPM_VER="${CLEAN_VER/-/\~}"
RPM_VER="${RPM_VER/+/\^}"

if ! [[ "${RPM_VER}" =~ ^[0-9]+\.[0-9]+\.[0-9]+([~.^][0-9A-Za-z.~^]+)?$ ]]; then
  echo "ERROR: invalid RPM version '${RPM_VER}' (derived from '${VERSION}')" >&2
  exit 1
fi

BINARY_ABS="$(cd "$(dirname "${BINARY}")" && pwd)/$(basename "${BINARY}")"
STAGE="$(mktemp -d)"
trap 'rm -rf "${STAGE}"' EXIT

TOPDIR="${STAGE}/rpmbuild"
mkdir -p "${TOPDIR}"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS}

SPEC_FILE="${TOPDIR}/SPECS/${PACKAGE}.spec"

if [[ "${PACKAGE}" == "spritz" ]]; then
  cat > "${SPEC_FILE}" << SPEC
%global debug_package %{nil}
%global _build_id_links none
%global __brp_strip %{nil}
%global __brp_strip_static_archive %{nil}
%global __brp_strip_comment_note %{nil}
%global __os_install_post %{nil}

Name:           spritz
Version:        ${RPM_VER}
Release:        ${RELEASE}
Summary:        Lightweight Fail2Ban replacement using Linux nftables timeout sets
License:        MIT
URL:            https://github.com/rescue-cats/spritz
AutoReqProv:    no
Requires:       nftables
Recommends:     systemd
Suggests:       spritz-cloud

%description
spritz tails log files and systemd-journald with linear-time Rust regexes
and offloads ban expiration to kernel nftables timeout sets. Zero database,
zero userspace unban timers, and lockout-proof by default.

%install
rm -rf %{buildroot}
install -d -m 0755 \
  %{buildroot}/usr/bin \
  %{buildroot}/etc/spritz \
  %{buildroot}/etc/spritz/jails.d \
  %{buildroot}/usr/lib/systemd/system \
  %{buildroot}/usr/share/spritz/jails \
  %{buildroot}/usr/share/doc/spritz \
  %{buildroot}/usr/share/licenses/spritz

install -m 0755 "${BINARY_ABS}" %{buildroot}/usr/bin/spritz
install -m 0644 "${ROOT_DIR}/spritz.toml.example" %{buildroot}/etc/spritz/spritz.toml
install -m 0644 "${ROOT_DIR}"/jails/*.toml %{buildroot}/usr/share/spritz/jails/

sed 's|/usr/local/bin/spritz|/usr/bin/spritz|g' "${ROOT_DIR}/contrib/spritz.service" \
  > %{buildroot}/usr/lib/systemd/system/spritz.service
chmod 0644 %{buildroot}/usr/lib/systemd/system/spritz.service

install -m 0644 "${ROOT_DIR}/README.md" %{buildroot}/usr/share/doc/spritz/README.md
install -m 0644 "${ROOT_DIR}/CHANGELOG.md" %{buildroot}/usr/share/doc/spritz/CHANGELOG.md
install -m 0644 "${ROOT_DIR}/docs/CONFIGURATION.md" %{buildroot}/usr/share/doc/spritz/CONFIGURATION.md
install -m 0644 "${ROOT_DIR}/LICENSE" %{buildroot}/usr/share/licenses/spritz/LICENSE

%post
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || :
    if [ "\$1" -ge 2 ] && systemctl is-active --quiet spritz.service; then
        systemctl try-restart spritz.service >/dev/null 2>&1 || :
    fi
fi

%preun
if [ "\$1" -eq 0 ] && [ -d /run/systemd/system ]; then
    systemctl stop spritz.service >/dev/null 2>&1 || :
    systemctl disable spritz.service >/dev/null 2>&1 || :
fi

%postun
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || :
fi

%files
%attr(0755, root, root) /usr/bin/spritz
%dir %attr(0755, root, root) /etc/spritz
%dir %attr(0755, root, root) /etc/spritz/jails.d
%config(noreplace) %attr(0644, root, root) /etc/spritz/spritz.toml
%attr(0644, root, root) /usr/lib/systemd/system/spritz.service
%dir %attr(0755, root, root) /usr/share/spritz
%dir %attr(0755, root, root) /usr/share/spritz/jails
%attr(0644, root, root) /usr/share/spritz/jails/*.toml
%doc /usr/share/doc/spritz/README.md
%doc /usr/share/doc/spritz/CHANGELOG.md
%doc /usr/share/doc/spritz/CONFIGURATION.md
%license /usr/share/licenses/spritz/LICENSE
SPEC
else
  cat > "${SPEC_FILE}" << SPEC
%global debug_package %{nil}
%global _build_id_links none
%global __brp_strip %{nil}
%global __brp_strip_static_archive %{nil}
%global __brp_strip_comment_note %{nil}
%global __os_install_post %{nil}

Name:           spritz-cloud
Version:        ${RPM_VER}
Release:        ${RELEASE}
Summary:        Unprivileged HTTPS threat feed sync and webhook companion for spritz
License:        MIT
URL:            https://github.com/rescue-cats/spritz
AutoReqProv:    no
Requires:       spritz >= ${RPM_VER}, ca-certificates
Requires(pre):  shadow-utils
Recommends:     systemd

%description
spritz-cloud runs with zero Linux capabilities to fetch HTTPS threat
intelligence blocklists and allowlists, write them atomically for spritz
to verify and enforce in kernel nftables interval sets, and deliver
optional HTTPS webhook alerts from local spritz ban signals.

%install
rm -rf %{buildroot}
install -d -m 0755 \
  %{buildroot}/usr/bin \
  %{buildroot}/etc/spritz \
  %{buildroot}/usr/lib/systemd/system \
  %{buildroot}/usr/lib/systemd/system/spritz.service.d \
  %{buildroot}/var/lib/spritz/feeds \
  %{buildroot}/usr/share/licenses/spritz-cloud

install -m 0755 "${BINARY_ABS}" %{buildroot}/usr/bin/spritz-cloud
install -m 0600 "${ROOT_DIR}/cloud.toml.example" %{buildroot}/etc/spritz/cloud.toml

sed 's|/usr/local/bin/spritz-cloud|/usr/bin/spritz-cloud|g' "${ROOT_DIR}/contrib/spritz-cloud.service" \
  > %{buildroot}/usr/lib/systemd/system/spritz-cloud.service
chmod 0644 %{buildroot}/usr/lib/systemd/system/spritz-cloud.service
install -m 0644 "${ROOT_DIR}/contrib/spritz-cloud-dropin.conf" \
  %{buildroot}/usr/lib/systemd/system/spritz.service.d/10-spritz-cloud.conf
install -m 0644 "${ROOT_DIR}/LICENSE" %{buildroot}/usr/share/licenses/spritz-cloud/LICENSE

%pre
getent group spritz >/dev/null 2>&1 || groupadd --system spritz
getent passwd spritz-cloud >/dev/null 2>&1 || useradd --system --gid spritz --no-create-home --home-dir /nonexistent --shell /sbin/nologin spritz-cloud

%post
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || :
    if systemctl is-active --quiet spritz.service; then
        systemctl try-restart spritz.service >/dev/null 2>&1 || :
    fi
    if [ "\$1" -ge 2 ] && systemctl is-active --quiet spritz-cloud.service; then
        systemctl try-restart spritz-cloud.service >/dev/null 2>&1 || :
    fi
fi

%preun
if [ "\$1" -eq 0 ] && [ -d /run/systemd/system ]; then
    systemctl stop spritz-cloud.service >/dev/null 2>&1 || :
    systemctl disable spritz-cloud.service >/dev/null 2>&1 || :
fi

%postun
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || :
fi

%files
%attr(0755, root, root) /usr/bin/spritz-cloud
%config(noreplace) %attr(0600, spritz-cloud, root) /etc/spritz/cloud.toml
%attr(0644, root, root) /usr/lib/systemd/system/spritz-cloud.service
%dir %attr(0755, root, root) /usr/lib/systemd/system/spritz.service.d
%attr(0644, root, root) /usr/lib/systemd/system/spritz.service.d/10-spritz-cloud.conf
%dir %attr(0755, root, root) /var/lib/spritz
%dir %attr(0750, spritz-cloud, spritz) /var/lib/spritz/feeds
%license /usr/share/licenses/spritz-cloud/LICENSE
SPEC
fi

rpmbuild -bb \
  --target "${ARCH}-linux" \
  --define "_topdir ${TOPDIR}" \
  --define "_rpmfilename %%{NAME}-%%{VERSION}-%%{RELEASE}.%%{ARCH}.rpm" \
  "${SPEC_FILE}" >/dev/null

mkdir -p "${OUT_DIR}"
BUILT_RPM="${TOPDIR}/RPMS/${PACKAGE}-${RPM_VER}-${RELEASE}.${ARCH}.rpm"
if [[ ! -f "${BUILT_RPM}" ]]; then
  echo "ERROR: expected built RPM at '${BUILT_RPM}' not found" >&2
  ls -laR "${TOPDIR}/RPMS" >&2
  exit 1
fi

OUT_RPM="${OUT_DIR}/${PACKAGE}-${RPM_VER}-${RELEASE}.${ARCH}.rpm"
cp "${BUILT_RPM}" "${OUT_RPM}"
echo "Built ${OUT_RPM} ($(du -h "${OUT_RPM}" | awk '{print $1}'))"
