import json
from pathlib import Path

from ioc2hunt.cli import main

EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "sample_report.txt"
ALLOW = EXAMPLE.parent / "allowlist.txt"


def test_markdown_output(tmp_path):
    out = tmp_path / "q.md"
    assert main([str(EXAMPLE), "-a", str(ALLOW), "-o", str(out)]) == 0
    text = out.read_text()
    assert "## Splunk (SPL)" in text and "## Microsoft Defender XDR (KQL)" in text and "## Cortex XDR (XQL)" in text
    assert "evil-c2[.]net" in text  # defanged list
    assert "www.microsoft.com" not in text.split("## Splunk")[1]


def test_json_output(tmp_path, capsys):
    assert main([str(EXAMPLE), "-t", "kql", "-f", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert set(data["queries"]) == {"kql"}
    assert "185.220.101.45" in data["iocs"]["ipv4"]


def test_no_iocs(tmp_path):
    f = tmp_path / "empty.txt"
    f.write_text("nothing here")
    assert main([str(f)]) == 1
