#!/usr/bin/env bash
set -euo pipefail

# Build or update a static GPG-signed YUM/DNF RPM repository (suitable for GitHub Pages)
# with per-architecture repodata (`rpm/x86_64`, `rpm/aarch64`), signed RPM headers,
# detached `repomd.xml.asc` signatures, `rpm/gpg.key`, and a ready-to-use `rpm/spritz.repo`.
#
# Usage:
#   ./scripts/build-rpm-repo.sh --repo-dir <DIR> --rpms-dir <DIR> [--gpg-key-id <FPR>] [--repo-url <URL>]
#
# Optional environment variables:
#   RPM_GPG_PASSPHRASE  Passphrase for the GPG signing key (falls back to APT_GPG_PASSPHRASE)

REPO_DIR=""
RPMS_DIR=""
GPG_KEY_ID=""
REPO_URL="https://rescue-cats.github.io/spritz"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo-dir)
      REPO_DIR="${2:?--repo-dir requires a path}"
      shift 2
      ;;
    --rpms-dir)
      RPMS_DIR="${2:?--rpms-dir requires a path}"
      shift 2
      ;;
    --gpg-key-id)
      GPG_KEY_ID="${2:?--gpg-key-id requires a key ID or fingerprint}"
      shift 2
      ;;
    --repo-url)
      REPO_URL="${2:?--repo-url requires a URL}"
      shift 2
      ;;
    -h|--help)
      sed -n '3,13p' "$0"
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument '$1'" >&2
      exit 1
      ;;
  esac
done

if [[ -z "${REPO_DIR}" || -z "${RPMS_DIR}" ]]; then
  echo "ERROR: --repo-dir and --rpms-dir are required" >&2
  exit 1
fi

REPO_URL="${REPO_URL%/}"
REPO_URL_RE='^(https|file)://[^[:space:]"'"'"'<>]+$'
if ! [[ "${REPO_URL}" =~ ${REPO_URL_RE} ]]; then
  echo "ERROR: invalid --repo-url '${REPO_URL}'" >&2
  exit 1
fi

if [[ -n "${GPG_KEY_ID}" ]] && ! [[ "${GPG_KEY_ID}" =~ ^[0-9A-Fa-f]{8,40}$ ]]; then
  echo "ERROR: invalid --gpg-key-id '${GPG_KEY_ID}' (expected 8..40 hex characters)" >&2
  exit 1
fi

if ! command -v createrepo_c >/dev/null 2>&1; then
  echo "ERROR: createrepo_c is required to build RPM repository metadata" >&2
  exit 1
fi

shopt -s nullglob
RPMS=("${RPMS_DIR}"/*.rpm)
shopt -u nullglob
if [[ ${#RPMS[@]} -eq 0 ]]; then
  echo "ERROR: no .rpm files found in '${RPMS_DIR}'" >&2
  exit 1
fi

PASSPHRASE="${RPM_GPG_PASSPHRASE:-${APT_GPG_PASSPHRASE:-}}"
PASS_FILE=""
VERIFY_DB=""
cleanup_tmp() {
  if [[ -n "${PASS_FILE}" && -f "${PASS_FILE}" ]]; then
    rm -f "${PASS_FILE}"
  fi
  if [[ -n "${VERIFY_DB}" && -d "${VERIFY_DB}" ]]; then
    rm -rf "${VERIFY_DB}"
  fi
}
trap cleanup_tmp EXIT INT TERM

mkdir -p "${REPO_DIR}/rpm/x86_64" "${REPO_DIR}/rpm/aarch64"
touch "${REPO_DIR}/.nojekyll"

COPIED=0
STAGED_RPMS=()
for rpm_pkg in "${RPMS[@]}"; do
  base="$(basename "${rpm_pkg}")"
  case "${base}" in
    *.x86_64.rpm)
      dest="${REPO_DIR}/rpm/x86_64/${base}"
      cp -f "${rpm_pkg}" "${dest}"
      STAGED_RPMS+=("${dest}")
      COPIED=$((COPIED + 1))
      ;;
    *.aarch64.rpm)
      dest="${REPO_DIR}/rpm/aarch64/${base}"
      cp -f "${rpm_pkg}" "${dest}"
      STAGED_RPMS+=("${dest}")
      COPIED=$((COPIED + 1))
      ;;
    *)
      echo "WARNING: skipping RPM with unrecognized architecture suffix: ${base}" >&2
      ;;
  esac
done

if [[ "${COPIED}" -eq 0 ]]; then
  echo "ERROR: no x86_64 or aarch64 .rpm packages found in '${RPMS_DIR}'" >&2
  exit 1
fi

if [[ -n "${GPG_KEY_ID}" ]]; then
  if ! GPG_BIN="$(command -v gpg)"; then
    echo "ERROR: gpg is required when --gpg-key-id is provided" >&2
    exit 1
  fi
  if ! command -v rpmsign >/dev/null 2>&1; then
    echo "ERROR: rpmsign is required when --gpg-key-id is provided" >&2
    exit 1
  fi

  if [[ -n "${PASSPHRASE}" ]]; then
    PASS_FILE="$(mktemp)"
    chmod 600 "${PASS_FILE}"
    printf '%s' "${PASSPHRASE}" > "${PASS_FILE}"
    GPG_EXTRA_ARGS="--batch --yes --pinentry-mode loopback --passphrase-file '${PASS_FILE}'"
  else
    GPG_EXTRA_ARGS="--batch --yes"
  fi

  rpmsign \
    --define "_gpg_name ${GPG_KEY_ID}" \
    --define "__gpg ${GPG_BIN}" \
    --define "_gpg_digest_algo sha256" \
    --define "_gpg_sign_cmd_extra_args ${GPG_EXTRA_ARGS}" \
    --addsign "${STAGED_RPMS[@]}" >/dev/null

  if [[ -n "${PASS_FILE}" && -f "${PASS_FILE}" ]]; then
    rm -f "${PASS_FILE}"
    PASS_FILE=""
  fi

  gpg --batch --yes --armor --export "${GPG_KEY_ID}" > "${REPO_DIR}/rpm/gpg.key"

  VERIFY_DB="$(mktemp -d)"
  rpm --dbpath "${VERIFY_DB}" --import "${REPO_DIR}/rpm/gpg.key"
  rpm --dbpath "${VERIFY_DB}" -K "${STAGED_RPMS[@]}" >/dev/null
  rm -rf "${VERIFY_DB}"
  VERIFY_DB=""
fi

for arch in x86_64 aarch64; do
  ARCH_DIR="${REPO_DIR}/rpm/${arch}"
  rm -f "${ARCH_DIR}/repodata/repomd.xml.asc"
  if [[ -d "${ARCH_DIR}/repodata" ]]; then
    createrepo_c --quiet --update "${ARCH_DIR}"
  else
    createrepo_c --quiet "${ARCH_DIR}"
  fi

  if [[ -n "${GPG_KEY_ID}" ]]; then
    GPG_ARGS=(--batch --yes --digest-algo SHA256 -u "${GPG_KEY_ID}")
    if [[ -n "${PASSPHRASE}" ]]; then
      printf '%s' "${PASSPHRASE}" | gpg "${GPG_ARGS[@]}" --pinentry-mode loopback --passphrase-fd 0 \
        --armor --detach-sign -o "${ARCH_DIR}/repodata/repomd.xml.asc" "${ARCH_DIR}/repodata/repomd.xml"
    else
      gpg "${GPG_ARGS[@]}" \
        --armor --detach-sign -o "${ARCH_DIR}/repodata/repomd.xml.asc" "${ARCH_DIR}/repodata/repomd.xml"
    fi
    gpg --batch --verify "${ARCH_DIR}/repodata/repomd.xml.asc" "${ARCH_DIR}/repodata/repomd.xml"
  fi
done

if [[ -n "${GPG_KEY_ID}" ]]; then
  GPG_CHECK=1
else
  GPG_CHECK=0
fi

cat > "${REPO_DIR}/rpm/spritz.repo" << REPO
[spritz]
name=spritz Official RPM Repository
baseurl=${REPO_URL}/rpm/\$basearch
enabled=1
gpgcheck=${GPG_CHECK}
repo_gpgcheck=${GPG_CHECK}
gpgkey=${REPO_URL}/rpm/gpg.key
REPO

cat > "${REPO_DIR}/rpm/index.html" << HTML
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>spritz RPM Repository</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; max-width: 780px; margin: 3rem auto; padding: 0 1.25rem; line-height: 1.6; color: #151c2c; }
    pre { background: #151c2c; color: #ebfbfc; padding: 1rem; border-radius: 8px; overflow-x: auto; }
    a { color: #0b7ea4; }
  </style>
</head>
<body>
  <h1>spritz RPM Repository</h1>
  <p>Official RHEL, Fedora, AlmaLinux &amp; Rocky Linux repository for <a href="https://github.com/rescue-cats/spritz">spritz</a> (<code>x86_64</code> and <code>aarch64</code>).</p>
  <pre><code>sudo curl -fsSL ${REPO_URL}/rpm/spritz.repo -o /etc/yum.repos.d/spritz.repo
sudo dnf install -y spritz
# Optional zero-capability HTTPS feed sync &amp; webhook companion:
# sudo dnf install -y spritz-cloud
sudo systemctl enable --now spritz</code></pre>
</body>
</html>
HTML

echo "Built RPM repository in ${REPO_DIR}/rpm (${COPIED} package(s) staged)"
