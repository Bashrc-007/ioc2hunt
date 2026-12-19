from ioc2hunt.generators import kql, splunk, xql
from ioc2hunt.parser import parse

IOCS = parse(
    "hxxps://dl[.]bad[.]com/x.exe evil-c2[.]net 185.220.101[.]45 "
    "3f79bb7b435b05321651daefd374cdc681dc06faa65e374e38337b88ca046dea "
    "44d88612fea8a8f36de82e1278abb02f"
)


def test_splunk_queries():
    qs = dict(splunk(IOCS, "7d", "main"))
    raw = qs["Raw sweep across all sourcetypes (presence check)"]
    assert raw.startswith("index=main earliest=-7d (")
    assert '"185.220.101.45"' in raw
    dns = next(q for t, q in qs.items() if "Network_Resolution" in t)
    assert 'DNS.query="*.evil-c2.net"' in dns and 'DNS.query="evil-c2.net"' in dns
    assert 'DNS.query="dl.bad.com"' in dns  # host from the URL is hunted too
    assert any("Endpoint.Processes" in t for t in qs)


def test_kql_queries():
    qs = dict(kql(IOCS, "14d"))
    hashes = qs["File / process / module events by hash"]
    assert "ago(14d)" in hashes and "SHA256 in~" in hashes and "MD5 in~" in hashes
    assert '"185.220.101.45"' in qs["Network connections to IPs"]


def test_xql_query():
    [(title, q)] = xql(IOCS, "30d")
    assert "config timeframe = 30d" in q
    assert "action_remote_ip in (\"185.220.101.45\")" in q
    assert '"(^|[.])(evil-c2[.]net|dl[.]bad[.]com)$"' in q
    assert "\\" not in q


def test_quote_escaping():
    weird = parse('http://bad.com/a"b')
    raw = dict(splunk(weird))["Raw sweep across all sourcetypes (presence check)"]
    assert '\\"' in raw or '"b' not in raw


def test_empty_types_skipped():
    only_ip = parse("185.220.101.45")
    titles = [t for t, _ in kql(only_ip)]
    assert titles == ["Network connections to IPs"]
