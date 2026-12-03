#!/usr/bin/env bash
set -euo pipefail
export DOCKER_BUILDKIT=1

# End-to-end Docker test for RPM (.rpm) packaging, GPG-signed YUM/DNF repository hosting,
# dnf installation, upgrade conffile preservation, and clean removal inside AlmaLinux 9:
# 1. Builds static musl release binaries via Docker
# 2. Packages spritz & spritz-cloud .rpm files via scripts/package-rpm.sh (native + cross-arch check)
# 3. Builds a GPG-signed DNF repository via scripts/build-rpm-repo.sh (signed RPMs + repomd.xml.asc)
# 4. Installs both packages via dnf from the signed repo (gpgcheck=1, repo_gpgcheck=1)
# 5. Verifies binaries, permissions, systemd unit/drop-in paths, and config validation
# 6. Verifies %config(noreplace) preservation on signed dnf upgrade and clean dnf remove

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILDER_IMAGE="spritz-builder:rpm-test"
HOST_ARCH="$(uname -m)"
case "${HOST_ARCH}" in
  x86_64)  RPM_ARCH="x86_64"; CROSS_ARCH="aarch64" ;;
  aarch64) RPM_ARCH="aarch64"; CROSS_ARCH="x86_64" ;;
  *)
    echo "ERROR: unsupported host architecture '${HOST_ARCH}'" >&2
    exit 1
    ;;
esac

CARGO_VER="$(sed -n 's/^version = "\([^"]*\)"/\1/p' "${ROOT_DIR}/Cargo.toml" | head -n1)"

echo "==> [1/2] Building static musl spritz + spritz-cloud binaries via Docker..."
docker build --target builder -t "${BUILDER_IMAGE}" "${ROOT_DIR}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

CID="$(docker create "${BUILDER_IMAGE}")"
docker cp "${CID}:/usr/local/bin/spritz" "${TMP_DIR}/spritz"
docker cp "${CID}:/usr/local/bin/spritz-cloud" "${TMP_DIR}/spritz-cloud"
docker rm -f "${CID}" >/dev/null

echo "==> [2/2] Testing rpmbuild packaging (spritz + spritz-cloud), dnf install, upgrade conffile preservation, and removal inside AlmaLinux 9..."
docker run --rm \
  -v "${ROOT_DIR}:/src:ro" \
  -v "${TMP_DIR}:/work" \
  -e "RPM_ARCH=${RPM_ARCH}" \
  -e "CROSS_ARCH=${CROSS_ARCH}" \
  -e "CARGO_VER=${CARGO_VER}" \
  almalinux:9 /bin/bash -euo pipefail -c '
    dnf install -y -q rpm-build rpm-sign createrepo_c gnupg2 >/dev/null

    mkdir -p /tmp/pkg-src /tmp/rpms /tmp/rpm-repo
    cp -a /src/scripts /src/contrib /src/docs /src/jails /src/spritz.toml.example /src/cloud.toml.example /src/README.md /src/CHANGELOG.md /src/LICENSE /tmp/pkg-src/

    # Build native spritz and spritz-cloud RPMs
    /tmp/pkg-src/scripts/package-rpm.sh \
      --package spritz \
      --version "${CARGO_VER}" \
      --arch "${RPM_ARCH}" \
      --binary /work/spritz \
      --out-dir /tmp/rpms
    /tmp/pkg-src/scripts/package-rpm.sh \
      --package spritz-cloud \
      --version "${CARGO_VER}" \
      --arch "${RPM_ARCH}" \
      --binary /work/spritz-cloud \
      --out-dir /tmp/rpms

    # Also verify cross-arch rpmbuild metadata generation (as used in release CI)
    /tmp/pkg-src/scripts/package-rpm.sh \
      --package spritz \
      --version "${CARGO_VER}" \
      --arch "${CROSS_ARCH}" \
      --binary /work/spritz \
      --out-dir /tmp/rpms-cross

    RPM_VER="${CARGO_VER/-/\~}"
    RPM_VER="${RPM_VER/+/\^}"
    SPRITZ_RPM="/tmp/rpms/spritz-${RPM_VER}-1.${RPM_ARCH}.rpm"
    CLOUD_RPM="/tmp/rpms/spritz-cloud-${RPM_VER}-1.${RPM_ARCH}.rpm"
    CROSS_RPM="/tmp/rpms-cross/spritz-${RPM_VER}-1.${CROSS_ARCH}.rpm"

    SPRITZ_INFO="$(rpm -qpi "${SPRITZ_RPM}")"
    SPRITZ_FILES="$(rpm -qpl "${SPRITZ_RPM}")"
    grep -Fq "Name        : spritz" <<< "${SPRITZ_INFO}"
    grep -Fq "Architecture: ${RPM_ARCH}" <<< "${SPRITZ_INFO}"
    grep -Fq "/usr/bin/spritz" <<< "${SPRITZ_FILES}"
    grep -Fq "/etc/spritz/spritz.toml" <<< "${SPRITZ_FILES}"
    grep -Fq "/etc/spritz/jails.d" <<< "${SPRITZ_FILES}"
    grep -Fq "/usr/share/spritz/jails/sshd.toml" <<< "${SPRITZ_FILES}"
    grep -Fq "/usr/lib/systemd/system/spritz.service" <<< "${SPRITZ_FILES}"

    CLOUD_INFO="$(rpm -qpi "${CLOUD_RPM}")"
    CLOUD_FILES="$(rpm -qpl "${CLOUD_RPM}")"
    grep -Fq "Name        : spritz-cloud" <<< "${CLOUD_INFO}"
    grep -Fq "/usr/bin/spritz-cloud" <<< "${CLOUD_FILES}"
    grep -Fq "/etc/spritz/cloud.toml" <<< "${CLOUD_FILES}"
    grep -Fq "/usr/lib/systemd/system/spritz-cloud.service" <<< "${CLOUD_FILES}"
    grep -Fq "/usr/lib/systemd/system/spritz.service.d/10-spritz-cloud.conf" <<< "${CLOUD_FILES}"
    grep -Fq "/var/lib/spritz/feeds" <<< "${CLOUD_FILES}"

    rpm -qpi "${CROSS_RPM}" | grep -Fq "Architecture: ${CROSS_ARCH}"

    # Generate an ephemeral GPG key and build a GPG-signed DNF repository
    export GNUPGHOME="$(mktemp -d)"
    chmod 700 "${GNUPGHOME}"
    gpg --batch --passphrase "" --quick-generate-key "spritz RPM Test <test@spritz.invalid>" rsa3072 sign 1d
    KEY_FPR="$(gpg --list-secret-keys --with-colons | awk -F: "/^fpr:/ {print \$10; exit}")"

    /tmp/pkg-src/scripts/build-rpm-repo.sh \
      --repo-dir /tmp/rpm-repo \
      --rpms-dir /tmp/rpms \
      --gpg-key-id "${KEY_FPR}" \
      --repo-url "file:///tmp/rpm-repo"

    test -f "/tmp/rpm-repo/rpm/gpg.key"
    test -f "/tmp/rpm-repo/rpm/spritz.repo"
    test -f "/tmp/rpm-repo/rpm/${RPM_ARCH}/repodata/repomd.xml.asc"
    cp /tmp/rpm-repo/rpm/spritz.repo /etc/yum.repos.d/spritz.repo
    rpm --import /tmp/rpm-repo/rpm/gpg.key

    # Install both RPMs from the GPG-signed DNF repository (gpgcheck=1 + repo_gpgcheck=1)
    dnf install -y -q --disablerepo="*" --enablerepo="spritz,baseos,appstream" spritz spritz-cloud >/dev/null

    # Verify binaries, permissions, systemd unit paths, and config checks
    /usr/bin/spritz --version | grep -Fq "spritz ${CARGO_VER}"
    /usr/bin/spritz-cloud --version | grep -Fq "spritz-cloud ${CARGO_VER}"
    test -x /usr/sbin/nft
    grep -Fq "ExecStart=/usr/bin/spritz run -c /etc/spritz/spritz.toml" /usr/lib/systemd/system/spritz.service
    grep -Fq "ExecReload=/usr/bin/spritz check -c /etc/spritz/spritz.toml" /usr/lib/systemd/system/spritz.service
    ! grep -Fq "/usr/local/bin/spritz" /usr/lib/systemd/system/spritz.service
    grep -Fq "ExecStart=/usr/bin/spritz-cloud run -c /etc/spritz/cloud.toml" /usr/lib/systemd/system/spritz-cloud.service
    grep -Fq "SupplementaryGroups=spritz" /usr/lib/systemd/system/spritz.service.d/10-spritz-cloud.conf
    grep -Fq "ReadWritePaths=-/run/spritz" /usr/lib/systemd/system/spritz.service.d/10-spritz-cloud.conf
    test -d /etc/spritz/jails.d
    test -f /usr/share/spritz/jails/sshd.toml
    test -d /var/lib/spritz/feeds
    test "$(stat -c %a /etc/spritz/cloud.toml)" = "600"
    test "$(stat -c %U:%G /etc/spritz/cloud.toml)" = "spritz-cloud:root"
    test "$(stat -c %a /var/lib/spritz/feeds)" = "750"
    test "$(stat -c %U:%G /var/lib/spritz/feeds)" = "spritz-cloud:spritz"
    /usr/bin/spritz check -c /etc/spritz/spritz.toml --include-disabled --strict >/dev/null
    /usr/bin/spritz-cloud check -c /etc/spritz/cloud.toml >/dev/null

    # Verify %config(noreplace) preservation on signed DNF upgrade
    echo "# user-custom-marker" >> /etc/spritz/spritz.toml
    echo "# cloud-custom-marker" >> /etc/spritz/cloud.toml
    mkdir -p /tmp/rpms-v2
    /tmp/pkg-src/scripts/package-rpm.sh \
      --package spritz \
      --version "${CARGO_VER}" \
      --release 2 \
      --arch "${RPM_ARCH}" \
      --binary /work/spritz \
      --out-dir /tmp/rpms-v2
    /tmp/pkg-src/scripts/package-rpm.sh \
      --package spritz-cloud \
      --version "${CARGO_VER}" \
      --release 2 \
      --arch "${RPM_ARCH}" \
      --binary /work/spritz-cloud \
      --out-dir /tmp/rpms-v2

    /tmp/pkg-src/scripts/build-rpm-repo.sh \
      --repo-dir /tmp/rpm-repo \
      --rpms-dir /tmp/rpms-v2 \
      --gpg-key-id "${KEY_FPR}" \
      --repo-url "file:///tmp/rpm-repo"

    dnf clean expire-cache -q
    dnf upgrade -y -q --disablerepo="*" --enablerepo="spritz" spritz spritz-cloud >/dev/null
    grep -Fq "# user-custom-marker" /etc/spritz/spritz.toml
    grep -Fq "# cloud-custom-marker" /etc/spritz/cloud.toml

    # Verify clean removal removes binaries and systemd units
    dnf remove -y -q spritz-cloud spritz >/dev/null
    test ! -e /usr/bin/spritz
    test ! -e /usr/bin/spritz-cloud
    test ! -e /usr/lib/systemd/system/spritz.service
    test ! -e /usr/lib/systemd/system/spritz-cloud.service
    test ! -e /usr/lib/systemd/system/spritz.service.d/10-spritz-cloud.conf

    echo "    Verified spritz + spritz-cloud .rpm builds (native + cross-arch), GPG-signed DNF repo, dnf install/upgrade, %config(noreplace) preservation, and clean removal!"
  '

echo "RPM E2E TEST PASSED!"
