# Run Semgrep from its pinned image. Configs come from $SEMGREP_CONFIGS (DECISIONS D7).
args=()
for cfg in $SEMGREP_CONFIGS; do
  # Registry packs (p/..., r/...) or a rule file in the repo. Nothing that looks like a flag.
  if ! printf '%s' "$cfg" | grep -Eq '^((p|r)/[A-Za-z0-9._-]+|[A-Za-z0-9._][A-Za-z0-9._/-]*[.]ya?ml)$'; then
    echo "semgrep-configs entry not allowed: $cfg"; exit 2
  fi
  args+=(--config "$cfg")
done
[ "${#args[@]}" -gt 0 ] || { echo "semgrep-configs is empty"; exit 2; }
code=0
docker run --rm -e SEMGREP_SEND_METRICS=off -v "$GITHUB_WORKSPACE:/src" -w /src "$SEMGREP_IMAGE" semgrep scan "${args[@]}" --metrics=off --json --output /src/.semgrep-out.json . || code=$?
# 0 = ran (findings or not); the gate decides. Anything else is a scan error.
if [ "$code" -ne 0 ] && [ "$code" -ne 1 ]; then
  echo "semgrep failed with exit code $code"; exit 1
fi
mv "$GITHUB_WORKSPACE/.semgrep-out.json" "$RUNNER_TEMP/semgrep.json"
