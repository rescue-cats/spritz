#!/usr/bin/env bash
set -euo pipefail
export DOCKER_BUILDKIT=1

# End-to-end Docker test for Debian .deb packaging and GPG-signed APT repository installation:
# 1. Builds static musl release binary via Docker
# 2. Packages .deb via scripts/package-deb.sh inside debian:bookworm-slim
# 3. Generates an ephemeral GPG key + signed APT repo via scripts/build-apt-repo.sh
# 4. Installs spritz via `apt-get update && apt-get install -y spritz` with `[signed-by=...]`
# 5. Verifies binary, systemd unit path, conffile preservation on upgrade, and clean purge

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILDER_IMAGE="spritz-builder:deb-test"
HOST_ARCH="$(uname -m)"
case "${HOST_ARCH}" in
  x86_64)  DEB_ARCH="amd64" ;;
  aarch64) DEB_ARCH="arm64" ;;
  *)
    echo "ERROR: unsupported host architecture '${HOST_ARCH}'" >&2
    exit 1
    ;;
esac

CARGO_VER="$(sed -n 's/^version = "\([^"]*\)"/\1/p' "${ROOT_DIR}/Cargo.toml" | head -n1)"

echo "==> [1/2] Building static musl spritz binary via Docker..."
docker build --target builder -t "${BUILDER_IMAGE}" "${ROOT_DIR}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

CID="$(docker create "${BUILDER_IMAGE}")"
docker cp "${CID}:/usr/local/bin/spritz" "${TMP_DIR}/spritz"
docker cp "${CID}:/usr/local/bin/spritz-cloud" "${TMP_DIR}/spritz-cloud"
docker rm -f "${CID}" >/dev/null

echo "==> [2/2] Testing dpkg-deb packaging (spritz + spritz-cloud), GPG-signed APT repo, apt-get install, conffile preservation, and purge inside Debian..."
docker run --rm \
  -v "${ROOT_DIR}:/src:ro" \
  -v "${TMP_DIR}:/work" \
  -e "DEB_ARCH=${DEB_ARCH}" \
  -e "CARGO_VER=${CARGO_VER}" \
  debian:bookworm-slim /bin/bash -euo pipefail -c '
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends apt-utils gnupg ca-certificates >/dev/null

    # Copy repo scripts & packaging files into writable workspace
    mkdir -p /tmp/pkg-src /tmp/debs /tmp/apt-repo
    cp -a /src/scripts /src/packaging /src/contrib /src/docs /src/jails /src/spritz.toml.example /src/cloud.toml.example /src/README.md /src/CHANGELOG.md /tmp/pkg-src/

    # Build both spritz and spritz-cloud .deb packages
    /tmp/pkg-src/scripts/package-deb.sh \
      --package spritz \
      --version "${CARGO_VER}" \
      --arch "${DEB_ARCH}" \
      --binary /work/spritz \
      --out-dir /tmp/debs
    /tmp/pkg-src/scripts/package-deb.sh \
      --package spritz-cloud \
      --version "${CARGO_VER}" \
      --arch "${DEB_ARCH}" \
      --binary /work/spritz-cloud \
      --out-dir /tmp/debs

    DEB_VER="${CARGO_VER/-/\~}"
    DEB_FILE="/tmp/debs/spritz_${DEB_VER}_${DEB_ARCH}.deb"
    DEB_INFO="$(dpkg-deb -I "${DEB_FILE}")"
    DEB_FILES="$(dpkg-deb -c "${DEB_FILE}")"
    grep -Fq "Package: spritz" <<< "${DEB_INFO}"
    grep -Fq "Depends: nftables" <<< "${DEB_INFO}"
    grep -Fq "./usr/bin/spritz" <<< "${DEB_FILES}"
    grep -Fq "./etc/spritz/spritz.toml" <<< "${DEB_FILES}"
    grep -Fq "./etc/spritz/jails.d/" <<< "${DEB_FILES}"
    grep -Fq "./usr/share/spritz/jails/sshd.toml" <<< "${DEB_FILES}"
    grep -Fq "./usr/lib/systemd/system/spritz.service" <<< "${DEB_FILES}"
    dpkg-deb -I "${DEB_FILE}" md5sums | grep -Fq "usr/bin/spritz"
    grep -aFq "data.tar.xz" "${DEB_FILE}"

    CLOUD_DEB="/tmp/debs/spritz-cloud_${DEB_VER}_${DEB_ARCH}.deb"
    CLOUD_INFO="$(dpkg-deb -I "${CLOUD_DEB}")"
    CLOUD_FILES="$(dpkg-deb -c "${CLOUD_DEB}")"
    grep -Fq "Package: spritz-cloud" <<< "${CLOUD_INFO}"
    grep -Fq "./usr/bin/spritz-cloud" <<< "${CLOUD_FILES}"
    grep -Fq "./etc/spritz/cloud.toml" <<< "${CLOUD_FILES}"
    grep -Fq "./usr/lib/systemd/system/spritz-cloud.service" <<< "${CLOUD_FILES}"
    grep -Fq "./usr/lib/systemd/system/spritz.service.d/10-spritz-cloud.conf" <<< "${CLOUD_FILES}"
    dpkg-deb -I "${CLOUD_DEB}" md5sums | grep -Fq "usr/bin/spritz-cloud"
    grep -aFq "data.tar.xz" "${CLOUD_DEB}"

    # Generate ephemeral GPG signing key and build a signed APT repo
    export GNUPGHOME="$(mktemp -d)"
    chmod 700 "${GNUPGHOME}"
    gpg --batch --passphrase "" --quick-generate-key "spritz test signing <test@example.com>" default default never >/dev/null 2>&1
    KEY_FPR="$(gpg --list-secret-keys --with-colons | awk -F: "/^fpr:/ {print \$10; exit}")"

    /tmp/pkg-src/scripts/build-apt-repo.sh \
      --repo-dir /tmp/apt-repo \
      --debs-dir /tmp/debs \
      --gpg-key-id "${KEY_FPR}" \
      --repo-url "file:///tmp/apt-repo"

    # Configure APT using the exact production signed-by pattern
    gpg --dearmor -o /usr/share/keyrings/spritz.gpg < /tmp/apt-repo/gpg.key
    echo "deb [signed-by=/usr/share/keyrings/spritz.gpg] file:///tmp/apt-repo stable main" \
      > /etc/apt/sources.list.d/spritz.list

    apt-get update -qq
    apt-get install -y -qq spritz spritz-cloud >/dev/null

    # Verify installed binaries, permissions, systemd unit paths, and config validation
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
    test "$(stat -c %a /etc/spritz/cloud.toml)" = "640"
    test "$(stat -c %U:%G /etc/spritz/cloud.toml)" = "root:spritz-cloud"
    test "$(stat -c %a /var/lib/spritz/feeds)" = "750"
    test "$(stat -c %U:%G /var/lib/spritz/feeds)" = "spritz-cloud:spritz"
    /usr/bin/spritz check -c /etc/spritz/spritz.toml --include-disabled --strict >/dev/null
    /usr/bin/spritz-cloud check -c /etc/spritz/cloud.toml >/dev/null

    # Verify conffile preservation on upgrade to a newer version
    echo "# user-custom-marker" >> /etc/spritz/spritz.toml
    UPGRADE_VER="${CARGO_VER}+upgrade1"
    /tmp/pkg-src/scripts/package-deb.sh \
      --package spritz \
      --version "${UPGRADE_VER}" \
      --arch "${DEB_ARCH}" \
      --binary /work/spritz \
      --out-dir /tmp/debs
    /tmp/pkg-src/scripts/package-deb.sh \
      --package spritz-cloud \
      --version "${UPGRADE_VER}" \
      --arch "${DEB_ARCH}" \
      --binary /work/spritz-cloud \
      --out-dir /tmp/debs
    /tmp/pkg-src/scripts/build-apt-repo.sh \
      --repo-dir /tmp/apt-repo \
      --debs-dir /tmp/debs \
      --gpg-key-id "${KEY_FPR}" \
      --repo-url "file:///tmp/apt-repo"

    apt-get update -qq
    apt-get install -y -qq -o Dpkg::Options::="--force-confold" spritz spritz-cloud >/dev/null
    grep -Fq "# user-custom-marker" /etc/spritz/spritz.toml

    # Verify clean purge removes binaries, units, and configs
    apt-get purge -y -qq spritz-cloud spritz >/dev/null
    test ! -e /usr/bin/spritz
    test ! -e /usr/bin/spritz-cloud
    test ! -e /usr/lib/systemd/system/spritz.service
    test ! -e /usr/lib/systemd/system/spritz-cloud.service
    test ! -e /usr/lib/systemd/system/spritz.service.d/10-spritz-cloud.conf
    test ! -e /etc/spritz/spritz.toml
    test ! -e /etc/spritz/cloud.toml
    test ! -d /etc/spritz
    test ! -d /var/lib/spritz/feeds

    echo "    Verified spritz + spritz-cloud .deb builds, signed APT repo, privilege-separated permissions, conffile preservation, and clean purge!"
  '

echo "DEB & APT REPO E2E TEST PASSED!"
