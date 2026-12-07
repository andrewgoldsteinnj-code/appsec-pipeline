# Install gitleaks into $RUNNER_TEMP: pinned release, sha256 checked before use.
cd "$RUNNER_TEMP"
tarball="gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
curl -sSfLO "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/${tarball}"
echo "${GITLEAKS_SHA256}  ${tarball}" | sha256sum -c -
tar xzf "${tarball}" gitleaks
