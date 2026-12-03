#!/usr/bin/env bash
set -euo pipefail

# Build or update a static Debian/Ubuntu APT repository (suitable for GitHub Pages)
# and sign it with GPG (`InRelease`, `Release.gpg`, and `gpg.key`).
#
# Usage:
#   ./scripts/build-apt-repo.sh --repo-dir <DIR> --debs-dir <DIR> [--gpg-key-id <FPR>] [--repo-url <URL>]
#
# Optional environment variables:
#   APT_GPG_PASSPHRASE  Passphrase for the GPG signing key (omit or leave empty if key has no passphrase)

REPO_DIR=""
DEBS_DIR=""
GPG_KEY_ID=""
REPO_URL="https://rescue-cats.github.io/spritz"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo-dir)
      REPO_DIR="${2:?--repo-dir requires a path}"
      shift 2
      ;;
    --debs-dir)
      DEBS_DIR="${2:?--debs-dir requires a path}"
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
      sed -n '3,11p' "$0"
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument '$1'" >&2
      exit 1
      ;;
  esac
done

if [[ -z "${REPO_DIR}" || -z "${DEBS_DIR}" ]]; then
  echo "ERROR: --repo-dir and --debs-dir are required" >&2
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

shopt -s nullglob
DEBS=("${DEBS_DIR}"/*.deb)
shopt -u nullglob
if [[ ${#DEBS[@]} -eq 0 ]]; then
  echo "ERROR: no .deb files found in '${DEBS_DIR}'" >&2
  exit 1
fi

mkdir -p \
  "${REPO_DIR}/pool/main/s/spritz" \
  "${REPO_DIR}/dists/stable/main/binary-amd64" \
  "${REPO_DIR}/dists/stable/main/binary-arm64"

for deb in "${DEBS[@]}"; do
  cp -f "${deb}" "${REPO_DIR}/pool/main/s/spritz/$(basename "${deb}")"
done

# Ensure GitHub Pages serves static files verbatim without Jekyll processing
touch "${REPO_DIR}/.nojekyll"

(
  cd "${REPO_DIR}"

  for arch in amd64 arm64; do
    BIN_DIR="dists/stable/main/binary-${arch}"
    apt-ftparchive --arch "${arch}" packages pool/main > "${BIN_DIR}/Packages"
    gzip -9kfn "${BIN_DIR}/Packages"
  done

  rm -f dists/stable/Release dists/stable/Release.gpg dists/stable/InRelease

  apt-ftparchive \
    -o APT::FTPArchive::Release::Origin="spritz" \
    -o APT::FTPArchive::Release::Label="spritz" \
    -o APT::FTPArchive::Release::Suite="stable" \
    -o APT::FTPArchive::Release::Codename="stable" \
    -o APT::FTPArchive::Release::Architectures="amd64 arm64" \
    -o APT::FTPArchive::Release::Components="main" \
    -o APT::FTPArchive::Release::Description="Official spritz APT repository" \
    release dists/stable > dists/stable/Release

  if [[ -n "${GPG_KEY_ID}" ]]; then
    GPG_ARGS=(--batch --yes --digest-algo SHA256 -u "${GPG_KEY_ID}")
    if [[ -n "${APT_GPG_PASSPHRASE:-}" ]]; then
      printf '%s' "${APT_GPG_PASSPHRASE}" | gpg "${GPG_ARGS[@]}" --pinentry-mode loopback --passphrase-fd 0 \
        --armor --detach-sign -o dists/stable/Release.gpg dists/stable/Release
      printf '%s' "${APT_GPG_PASSPHRASE}" | gpg "${GPG_ARGS[@]}" --pinentry-mode loopback --passphrase-fd 0 \
        --clearsign -o dists/stable/InRelease dists/stable/Release
    else
      gpg "${GPG_ARGS[@]}" --armor --detach-sign -o dists/stable/Release.gpg dists/stable/Release
      gpg "${GPG_ARGS[@]}" --clearsign -o dists/stable/InRelease dists/stable/Release
    fi

    gpg --batch --yes --armor --export "${GPG_KEY_ID}" > gpg.key

    # Verify generated signatures immediately
    gpg --batch --verify dists/stable/Release.gpg dists/stable/Release
    gpg --batch --verify dists/stable/InRelease
  fi
)

cat > "${REPO_DIR}/index.html" << HTML
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>spritz APT Repository</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; max-width: 780px; margin: 3rem auto; padding: 0 1.25rem; line-height: 1.6; color: #151c2c; }
    pre { background: #151c2c; color: #ebfbfc; padding: 1rem; border-radius: 8px; overflow-x: auto; }
    a { color: #0b7ea4; }
  </style>
</head>
<body>
  <h1>spritz Package Repositories</h1>
  <p>Official Debian &amp; Ubuntu APT repository for <a href="https://github.com/rescue-cats/spritz">spritz</a> (<code>amd64</code> and <code>arm64</code>). For RHEL, Fedora, AlmaLinux &amp; Rocky Linux, see the <a href="${REPO_URL}/rpm/">RPM repository</a>.</p>
  <pre><code>curl -fsSL ${REPO_URL}/gpg.key | sudo gpg --dearmor --yes -o /usr/share/keyrings/spritz.gpg
echo "deb [signed-by=/usr/share/keyrings/spritz.gpg] ${REPO_URL} stable main" | sudo tee /etc/apt/sources.list.d/spritz.list
sudo apt-get update &amp;&amp; sudo apt-get install -y spritz
sudo systemctl enable --now spritz</code></pre>
</body>
</html>
HTML

echo "Built APT repository in ${REPO_DIR} ($(ls -1 "${REPO_DIR}/pool/main/s/spritz"/*.deb | wc -l) package(s))"
