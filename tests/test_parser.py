from ioc2hunt.parser import defang, parse, refang

SAMPLE = """
hxxps://cdn-update[.]bad[.]com/a/setup.exe
update-check[.]evil-c2[.]net 185.220.101[.]45 10.0.0.5
billing[at]portal[.]bad[.]com
3f79bb7b435b05321651daefd374cdc681dc06faa65e374e38337b88ca046dea
44D88612FEA8A8F36DE82E1278ABB02F
3395856ce81f2b7382dee72602f798b642f14140
setup.exe invoice.pdf www.microsoft.com
"""


def test_refang():
    assert refang("hxxp://a[.]b(.)c[:]80") == "http://a.b.c:80"


def test_defang_roundtrip():
    assert refang(defang("https://evil.com/x")) == "https://evil.com/x"


def test_types_detected():
    iocs = parse(SAMPLE, allowlist={"microsoft.com"})
    assert iocs.items["url"] == ["https://cdn-update.bad.com/a/setup.exe"]
    assert iocs.items["domain"] == ["update-check.evil-c2.net"]
    assert iocs.items["ipv4"] == ["185.220.101.45"]
    assert iocs.items["email"] == ["billing@portal.bad.com"]
    assert iocs.items["sha256"] == ["3f79bb7b435b05321651daefd374cdc681dc06faa65e374e38337b88ca046dea"]
    assert iocs.items["md5"] == ["44d88612fea8a8f36de82e1278abb02f"]
    assert iocs.items["sha1"] == ["3395856ce81f2b7382dee72602f798b642f14140"]


def test_drops_are_explained():
    iocs = parse(SAMPLE, allowlist={"microsoft.com"})
    reasons = dict(iocs.dropped)
    assert reasons["10.0.0.5"] == "private/reserved IP"
    assert reasons["setup.exe"] == "looks like a file name"
    assert reasons["www.microsoft.com"] == "allowlisted"


def test_url_host_not_double_counted():
    iocs = parse("hxxp://evil[.]com/x")
    assert iocs.items["domain"] == []
    assert iocs.items["url"] == ["http://evil.com/x"]


def test_dedup_and_case():
    iocs = parse("EVIL.com evil.com Evil.COM")
    assert iocs.items["domain"] == ["evil.com"]


def test_keep_private_ips():
    assert parse("10.1.1.1", keep_private_ips=True).items["ipv4"] == ["10.1.1.1"]


def test_file_tld_override():
    assert parse("badguy.zip").items["domain"] == []
    assert parse("badguy.zip", allow_file_tlds=True).items["domain"] == ["badguy.zip"]
