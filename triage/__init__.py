"""Triage harness for AppSec findings (DECISIONS D19). Standard library only.

A model sorts each finding into fix, false_positive or needs_human. This package builds the
prompt, reads the answer strictly, renders a PR comment and measures the answers against a
labelled set. It holds no model client and no API key: tests use a scripted model.
"""
VERDICTS = ("fix", "false_positive", "needs_human")
