"""Query generators for Splunk (SPL), Microsoft Defender XDR (KQL) and Cortex XDR (XQL)."""
from __future__ import annotations

import re

from .parser import IoCSet


def _q(value: str) -> str:
    """Quote a value for SPL / KQL / XQL string literals."""
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _qlist(values: list[str]) -> str:
    return ", ".join(_q(v) for v in values)


def _url_hosts(iocs: IoCSet) -> list[str]:
    hosts = []
    for url in iocs.items["url"]:
        host = re.sub(r"^https?://", "", url, flags=re.I).split("/")[0].split(":")[0].lower()
        if host and host not in hosts:
            hosts.append(host)
    return hosts


def _domains_and_hosts(iocs: IoCSet) -> list[str]:
    out = list(iocs.items["domain"])
    for h in _url_hosts(iocs):
        if h not in out and not re.fullmatch(r"[\d.]+", h):
            out.append(h)
    return out


def _all_ips(iocs: IoCSet) -> list[str]:
    ips = iocs.items["ipv4"] + iocs.items["ipv6"]
    for h in _url_hosts(iocs):
        if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", h) and h not in ips:
            ips.append(h)
    return ips


def _or(field: str, values: list[str], wildcard: str = "") -> str:
    """field="v1" OR field="v2" (with optional *wildcards*)."""
    def wrap(v: str) -> str:
        if wildcard == "both":
            return _q(f"*{v}*")
        if wildcard == "suffix":
            return _q(f"*.{v}")
        return _q(v)
    parts = [f"{field}={wrap(v)}" for v in values]
    if wildcard == "suffix":
        parts += [f"{field}={_q(v)}" for v in values]
    return "(" + " OR ".join(parts) + ")"


# --------------------------------------------------------------------------- Splunk


def splunk(iocs: IoCSet, lookback: str = "30d", index: str = "*") -> list[tuple[str, str]]:
    """Return (title, SPL) pairs. Raw term sweep first, then CIM tstats per IoC type."""
    queries: list[tuple[str, str]] = []
    every = [v for t in iocs.items.values() for v in t]
    if every:
        terms = " OR ".join(_q(v) for v in every)
        queries.append((
            "Raw sweep across all sourcetypes (presence check)",
            f"index={index} earliest=-{lookback} ({terms})\n"
            "| stats count min(_time) AS first_seen max(_time) AS last_seen dc(host) AS hosts "
            "values(host) AS host_list BY index sourcetype\n"
            "| convert ctime(first_seen) ctime(last_seen)\n"
            "| sort - count",
        ))

    ips = _all_ips(iocs)
    if ips:
        cond = _or("All_Traffic.dest_ip", ips) + " OR " + _or("All_Traffic.src_ip", ips)
        queries.append((
            "Network traffic to/from IPs (CIM Network_Traffic)",
            f"| tstats summariesonly=false count min(_time) AS first_seen max(_time) AS last_seen\n"
            f"    from datamodel=Network_Traffic where earliest=-{lookback} ({cond})\n"
            "    by All_Traffic.src_ip All_Traffic.dest_ip All_Traffic.dest_port All_Traffic.action\n"
            "| rename All_Traffic.* AS *\n"
            "| convert ctime(first_seen) ctime(last_seen)",
        ))

    domains = _domains_and_hosts(iocs)
    if domains:
        queries.append((
            "DNS resolution of domains incl. subdomains (CIM Network_Resolution)",
            f"| tstats summariesonly=false count min(_time) AS first_seen max(_time) AS last_seen\n"
            f"    from datamodel=Network_Resolution where earliest=-{lookback} "
            f"{_or('DNS.query', domains, wildcard='suffix')}\n"
            "    by DNS.src DNS.query DNS.answer\n"
            "| rename DNS.* AS *\n"
            "| convert ctime(first_seen) ctime(last_seen)",
        ))
        queries.append((
            "Web / proxy access to domains (CIM Web)",
            f"| tstats summariesonly=false count min(_time) AS first_seen max(_time) AS last_seen\n"
            f"    from datamodel=Web where earliest=-{lookback} "
            f"({_or('Web.dest', domains, wildcard='suffix')} OR {_or('Web.url', domains, wildcard='both')})\n"
            "    by Web.src Web.user Web.dest Web.url Web.action\n"
            "| rename Web.* AS *\n"
            "| convert ctime(first_seen) ctime(last_seen)",
        ))

    hashes = iocs.items["sha256"] + iocs.items["sha1"] + iocs.items["md5"]
    if hashes:
        queries.append((
            "Process executions by hash (CIM Endpoint.Processes)",
            f"| tstats summariesonly=false count min(_time) AS first_seen max(_time) AS last_seen\n"
            f"    from datamodel=Endpoint.Processes where earliest=-{lookback} "
            f"{_or('Processes.process_hash', hashes, wildcard='both')}\n"
            "    by Processes.dest Processes.user Processes.process_name Processes.process_path Processes.process_hash\n"
            "| rename Processes.* AS *\n"
            "| convert ctime(first_seen) ctime(last_seen)",
        ))
    return queries


# --------------------------------------------------------------------------- KQL


def kql(iocs: IoCSet, lookback: str = "30d") -> list[tuple[str, str]]:
    """Return (title, KQL) pairs for Microsoft Defender XDR advanced hunting."""
    queries: list[tuple[str, str]] = []
    clauses = []
    for col, key in (("SHA256", "sha256"), ("SHA1", "sha1"), ("MD5", "md5")):
        if iocs.items[key]:
            clauses.append(f"{col} in~ ({_qlist(iocs.items[key])})")
    if clauses:
        queries.append((
            "File / process / module events by hash",
            "union withsource=Table DeviceProcessEvents, DeviceFileEvents, DeviceImageLoadEvents\n"
            f"| where Timestamp > ago({lookback})\n"
            f"| where {' or '.join(clauses)}\n"
            "| project Timestamp, Table, DeviceName, ActionType, FileName, FolderPath, SHA256, SHA1, MD5,\n"
            "          InitiatingProcessFileName, InitiatingProcessCommandLine\n"
            "| order by Timestamp desc",
        ))

    ips = _all_ips(iocs)
    if ips:
        queries.append((
            "Network connections to IPs",
            "DeviceNetworkEvents\n"
            f"| where Timestamp > ago({lookback})\n"
            f"| where RemoteIP in ({_qlist(ips)})\n"
            "| summarize Connections=count(), FirstSeen=min(Timestamp), LastSeen=max(Timestamp),\n"
            "            Ports=make_set(RemotePort, 20) by DeviceName, RemoteIP, InitiatingProcessFileName",
        ))

    domains = _domains_and_hosts(iocs)
    if domains:
        queries.append((
            "Network connections to domains (incl. subdomains)",
            f"let iocs = dynamic([{_qlist(domains)}]);\n"
            "DeviceNetworkEvents\n"
            f"| where Timestamp > ago({lookback})\n"
            "| where isnotempty(RemoteUrl)\n"
            "| extend Host = tolower(extract(@\"^(?:[a-zA-Z]+://)?([^/:]+)\", 1, RemoteUrl))\n"
            "| mv-apply ioc = iocs to typeof(string) on (where Host == ioc or Host endswith strcat(\".\", ioc))\n"
            "| summarize Connections=count(), FirstSeen=min(Timestamp), LastSeen=max(Timestamp)\n"
            "            by DeviceName, Host, ioc, InitiatingProcessFileName",
        ))
    if iocs.items["url"]:
        queries.append((
            "URLs delivered by email (Defender for Office 365)",
            "EmailUrlInfo\n"
            f"| where Timestamp > ago({lookback})\n"
            f"| where Url in~ ({_qlist(iocs.items['url'])})\n"
            "| join kind=inner (EmailEvents | project NetworkMessageId, SenderFromAddress, RecipientEmailAddress, Subject, DeliveryAction) on NetworkMessageId\n"
            "| project Timestamp, Url, SenderFromAddress, RecipientEmailAddress, Subject, DeliveryAction",
        ))
    if iocs.items["email"]:
        queries.append((
            "Emails from sender addresses",
            "EmailEvents\n"
            f"| where Timestamp > ago({lookback})\n"
            f"| where SenderFromAddress in~ ({_qlist(iocs.items['email'])})\n"
            "| project Timestamp, SenderFromAddress, RecipientEmailAddress, Subject, DeliveryAction, ThreatTypes",
        ))
    return queries


# --------------------------------------------------------------------------- XQL


def xql(iocs: IoCSet, lookback: str = "30d") -> list[tuple[str, str]]:
    """Return (title, XQL) pairs for Palo Alto Cortex XDR."""
    clauses = []
    if iocs.items["sha256"]:
        v = _qlist(iocs.items["sha256"])
        clauses += [f"action_file_sha256 in ({v})", f"action_module_sha256 in ({v})",
                    f"action_process_image_sha256 in ({v})"]
    if iocs.items["md5"]:
        v = _qlist(iocs.items["md5"])
        clauses += [f"action_file_md5 in ({v})", f"action_process_image_md5 in ({v})"]
    ips = _all_ips(iocs)
    if ips:
        clauses.append(f"action_remote_ip in ({_qlist(ips)})")
    domains = _domains_and_hosts(iocs)
    if domains:
        # Domains only contain [a-z0-9.-]; use [.] instead of \. so no string escaping is needed.
        alt = "|".join(d.replace(".", "[.]") for d in domains)
        rx = f'"(^|[.])({alt})$"'
        clauses += [f"dns_query_name ~= {rx}", f"action_external_hostname ~= {rx}"]
    if not clauses:
        return []
    body = "\n      or ".join(clauses)
    query = (
        "config case_sensitive = false\n"
        f"| config timeframe = {lookback}\n"
        "| dataset = xdr_data\n"
        f"| filter {body}\n"
        "| fields _time, agent_hostname, agent_ip_addresses, causality_actor_process_image_path,\n"
        "         actor_process_image_path, action_file_path, action_file_sha256, action_module_sha256,\n"
        "         action_remote_ip, dns_query_name, action_external_hostname\n"
        "| sort desc _time"
    )
    note = ""
    if iocs.items["sha1"]:
        note = " (SHA1 values skipped: xdr_data has no common SHA1 fields)"
    return [("Combined IoC sweep (xdr_data)" + note, query)]


GENERATORS = {"splunk": splunk, "kql": kql, "xql": xql}
