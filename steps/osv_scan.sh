# Run OSV-Scanner. Lockfiles come from $OSV_LOCKFILES, one per line (DECISIONS D7).
args=()
if [ -n "$(printf '%s' "$OSV_LOCKFILES" | tr -d '[:space:]')" ]; then
  while IFS= read -r line; do
    line="$(printf '%s' "$line" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
    [ -z "$line" ] && continue
    case "$line" in -*) echo "osv-lockfiles entry may not start with '-': $line"; exit 2;; esac
    args+=(--lockfile "$line")
  done <<< "$OSV_LOCKFILES"
else
  args+=(-r .)
fi
code=0
# JSON goes to stdout; everything else goes to stderr.
"$RUNNER_TEMP/osv-scanner" scan source --format json "${args[@]}" > "$RUNNER_TEMP/osv.json" || code=$?
# 0 = no findings, 1 = findings (the gate decides). Anything else is a scanner
# error, including 128 = no lockfiles found. Fail closed; turn the job off instead.
if [ "$code" -ne 0 ] && [ "$code" -ne 1 ]; then
  echo "osv-scanner failed with exit code $code"; exit 1
fi
