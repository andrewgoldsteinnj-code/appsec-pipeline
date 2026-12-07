"""ZAP baseline threshold (DECISIONS D10). Block on High; report the rest."""
import json

import pytest

from gates import zap_gate


def alert(risk, confidence="2", name="Missing Anti-clickjacking Header", pluginid="10020"):
    return {"pluginid": pluginid, "name": name, "riskcode": risk, "confidence": confidence, "count": "1",
            "instances": [{"uri": "http://127.0.0.1:8080/", "method": "GET"}]}


def report(*alerts, sites=None):
    if sites is None:
        sites = [{"@name": "http://127.0.0.1:8080", "alerts": list(alerts)}]
    return {"@programName": "ZAP", "@version": "2.17.1", "site": sites}


def write(tmp_path, data):
    p = tmp_path / "zap.json"
    p.write_text(json.dumps(data))
    return str(p)


def test_clean_scan_passes(tmp_path, capsys):
    assert zap_gate.main([write(tmp_path, report())]) == 0
    assert "No blocking ZAP alerts" in capsys.readouterr().out


def test_high_risk_blocks(tmp_path, capsys):
    assert zap_gate.main([write(tmp_path, report(alert("3", name="PII Disclosure", pluginid="10062")))]) == 1
    out = capsys.readouterr().out
    assert "BLOCK  HIGH [10062] PII Disclosure" in out and "http://127.0.0.1:8080/" in out


@pytest.mark.parametrize("risk", ["0", "1", "2"])
def test_lower_risks_are_reported_not_blocking(tmp_path, capsys, risk):
    assert zap_gate.main([write(tmp_path, report(alert(risk)))]) == 0
    assert "REPORT" in capsys.readouterr().out


# The shape of a real ZAP 2.17.1 baseline run on a small Node demo app (two Medium, one Info).
def test_real_demo_app_shape_passes(tmp_path, capsys):
    data = report(alert("2", "3", "CSP: Failure to Define Directive with No Fallback", "10055"),
                  alert("2", "2"), alert("0", "2", "Modern Web Application", "10109"))
    assert zap_gate.main([write(tmp_path, data)]) == 0
    assert "3 non-blocking alert(s)" in capsys.readouterr().out


@pytest.mark.parametrize("risk", ["4", "", "High", None])
def test_unknown_risk_blocks(tmp_path, risk):
    a = alert("3")
    a["riskcode"] = risk
    assert zap_gate.main([write(tmp_path, report(a))]) == 1


def test_high_risk_that_zap_marks_false_positive_is_reported(tmp_path, capsys):
    assert zap_gate.main([write(tmp_path, report(alert("3", confidence="0")))]) == 0
    assert "false positive" in capsys.readouterr().out


def test_no_sites_means_nothing_was_scanned(tmp_path, capsys):
    assert zap_gate.main([write(tmp_path, report(sites=[]))]) == 1
    assert "never scanned" in capsys.readouterr().out


def test_one_high_among_many_sites_blocks(tmp_path):
    sites = [{"@name": "http://127.0.0.1:8080", "alerts": [alert("1")]},
             {"@name": "http://localhost:8080", "alerts": [alert("3")]}]
    assert zap_gate.main([write(tmp_path, report(sites=sites))]) == 1


def test_alert_without_instances_still_counts(tmp_path):
    a = alert("3")
    del a["instances"]
    assert zap_gate.main([write(tmp_path, report(a))]) == 1


@pytest.mark.parametrize("content", [None, "not json", "[]", '{"site": {}}', '{"insights": []}',
                                     '{"site": ["x"]}', '{"site": [{"alerts": {}}]}'])
def test_unreadable_report_fails_closed(tmp_path, content):
    p = tmp_path / "zap.json"
    if content is not None:
        p.write_text(content)
    assert zap_gate.main([str(p)]) == 2


def test_wrong_arguments(tmp_path):
    assert zap_gate.main([]) == 2
