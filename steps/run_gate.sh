# Run a blocking gate, keep its exit code, and copy its output to the job summary
# when $GITHUB_STEP_SUMMARY is set (DECISIONS D14). Needs GATE_TITLE, GATE_PY, GATE_REPORT.
out="$RUNNER_TEMP/gate-output.txt"
status=0
python3 "$GATE_PY" "$GATE_REPORT" > "$out" 2>&1 || status=$?
cat "$out"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  if [ "$status" -eq 0 ]; then verdict="pass"; else verdict="FAIL"; fi
  {
    echo "### $GATE_TITLE: $verdict"
    echo
    echo '~~~text'
    # Capped, and with the fence marker removed, so a long or odd line can't break the page.
    head -c 6000 "$out" | sed 's/~~~/---/g'
    echo
    echo '~~~'
    echo
  } >> "$GITHUB_STEP_SUMMARY"
fi
exit "$status"
