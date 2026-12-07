# OWASP ZAP baseline scan (DECISIONS D10, D11). Passive only: ZAP spiders the
# target and inspects responses; it sends no attacks.
# Inputs come from env (DECISIONS D7): $DAST_TARGET, $DAST_START, $DAST_RULES (DECISIONS D14).

# Local targets only. The pipeline never points a scanner at a host it doesn't run.
if ! printf '%s' "$DAST_TARGET" | grep -Eq '^https?://(localhost|127[.]0[.]0[.]1)(:[0-9]{1,5})?(/[A-Za-z0-9._~/%-]*)?$'; then
  echo "dast-target must be an http(s) URL on localhost or 127.0.0.1: $DAST_TARGET"; exit 2
fi

# Optional rules file: lines like  10096<TAB>IGNORE<TAB>(reason it is safe to ignore).
# Only IGNORE is allowed, and every line needs a reason, so a silenced rule is on the record.
if [ -n "$DAST_RULES" ]; then
  case "$DAST_RULES" in *..*) echo "dast-rules may not contain '..': $DAST_RULES"; exit 2;; esac
  if ! printf '%s' "$DAST_RULES" | grep -Eq '^[A-Za-z0-9_][A-Za-z0-9._/-]*$'; then
    echo "dast-rules must be a file path in the repo: $DAST_RULES"; exit 2
  fi
  [ -f "$DAST_RULES" ] || { echo "dast-rules not found: $DAST_RULES"; exit 2; }
  bad="$(grep -Ev '^[[:space:]]*(#.*)?$|^[0-9]+[[:space:]]+IGNORE[[:space:]]+[(][^)]*[A-Za-z0-9][^)]*[)][[:space:]]*$' "$DAST_RULES" || true)"
  if [ -n "$bad" ]; then
    echo "dast-rules lines must look like: 10096<TAB>IGNORE<TAB>(reason). Not accepted:"; echo "$bad"; exit 2
  fi
  echo "Ignoring $(grep -Ec '^[0-9]+[[:space:]]+IGNORE' "$DAST_RULES" || true) ZAP rule(s) listed in $DAST_RULES."
fi

app_pid=""
stop_app() { if [ -n "$app_pid" ]; then kill "$app_pid" 2>/dev/null || true; fi; }
trap stop_app EXIT

if [ -n "$DAST_START" ]; then
  # A shell script in the repo, run with bash. Not a command line, not a flag.
  # It must keep running while the app serves (end it with exec, not &).
  case "$DAST_START" in *..*) echo "dast-start may not contain '..': $DAST_START"; exit 2;; esac
  if ! printf '%s' "$DAST_START" | grep -Eq '^[A-Za-z0-9_][A-Za-z0-9._/-]*[.]sh$'; then
    echo "dast-start must be a .sh file in the repo: $DAST_START"; exit 2
  fi
  [ -f "$DAST_START" ] || { echo "dast-start not found: $DAST_START"; exit 2; }
  bash "$DAST_START" > "$RUNNER_TEMP/dast-app.log" 2>&1 &
  app_pid=$!
else
  echo "No dast-start given; expecting the target to be running already."
fi

up=""
for _ in $(seq 1 60); do
  if curl -sS --noproxy '*' -o /dev/null --max-time 5 "$DAST_TARGET" 2>/dev/null; then up=1; break; fi
  if [ -n "$app_pid" ] && ! kill -0 "$app_pid" 2>/dev/null; then break; fi
  sleep 2
done
if [ -z "$up" ]; then
  echo "The target never answered at $DAST_TARGET."
  [ -f "$RUNNER_TEMP/dast-app.log" ] && tail -n 40 "$RUNNER_TEMP/dast-app.log"
  exit 1
fi

# ZAP runs as uid 1000 inside the image and writes its report to /zap/wrk.
wrk="$RUNNER_TEMP/zap-wrk"
mkdir -p "$wrk"
chmod 777 "$wrk"
rules_args=()
if [ -n "$DAST_RULES" ]; then
  cp "$DAST_RULES" "$wrk/zap-rules.tsv"
  rules_args=(-c zap-rules.tsv)
fi
code=0
# -silent: no add-on updates or other calls home, so only the pinned image runs.
docker run --rm --network host -v "$wrk:/zap/wrk:rw" "$ZAP_IMAGE" zap-baseline.py -t "$DAST_TARGET" -J zap.json -s "${rules_args[@]}" -z "-silent" || code=$?
# 0 = clean, 1 = FAIL rules, 2 = WARN rules; the gate decides. 3 or anything
# else is a scan error. Fail closed.
if [ "$code" -gt 2 ]; then
  echo "zap-baseline failed with exit code $code"; exit 1
fi
# If the app died (for example the port was already taken), whatever answered
# was something else, and the report is about the wrong thing.
if [ -n "$app_pid" ] && ! kill -0 "$app_pid" 2>/dev/null; then
  echo "dast-start exited before the scan finished; the scan may not be of this app."
  tail -n 40 "$RUNNER_TEMP/dast-app.log"
  exit 1
fi
mv "$wrk/zap.json" "$RUNNER_TEMP/zap.json"
