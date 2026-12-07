# Install Syft into $RUNNER_TEMP: pinned release, sha256 checked before use.
cd "$RUNNER_TEMP"
tarball="syft_${SYFT_VERSION}_linux_amd64.tar.gz"
curl -sSfLO "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/${tarball}"
echo "${SYFT_SHA256}  ${tarball}" | sha256sum -c -
tar xzf "${tarball}" syft
