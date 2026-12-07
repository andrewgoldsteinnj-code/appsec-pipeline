# Install OSV-Scanner into $RUNNER_TEMP: pinned release, sha256 checked before use.
cd "$RUNNER_TEMP"
bin="osv-scanner_linux_amd64"
curl -sSfLO "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/${bin}"
echo "${OSV_SCANNER_SHA256}  ${bin}" | sha256sum -c -
install -m 0755 "${bin}" ./osv-scanner
