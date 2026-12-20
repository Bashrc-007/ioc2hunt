# ioc2hunt

![ci](https://github.com/Bashrc-007/ioc2hunt/actions/workflows/ci.yml/badge.svg)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![license](https://img.shields.io/badge/license-MIT-green)

**Turn raw threat-intel IoCs into ready-to-run hunt queries in seconds.**

Paste an IoC list or a chunk of a threat report, defanged or not, and get IoC sweep queries for:

- **Splunk (SPL):** raw cross-sourcetype presence sweep, plus CIM `tstats` for Network_Traffic, Network_Resolution, Web, and Endpoint
- **Microsoft Defender XDR (KQL):** hash, IP, domain (with subdomains), email URL, and sender hunts
- **Palo Alto Cortex XDR (XQL):** one combined `xdr_data` sweep

No dependencies, no API keys, nothing leaves your machine.

## Why

Every intel-driven hunt starts the same way: copy IoCs out of a PDF, refang them, drop the noise, and
hand-write the same `IN (...)` query for three platforms. That takes 15–30 minutes and is easy to get
wrong: a `.pdf` file name gets parsed as a domain, an RFC1918 IP floods the results, or subdomains are
missed. `ioc2hunt` does this step consistently, so the analyst's time goes into triage.

## Install

```bash
pip install git+https://github.com/Bashrc-007/ioc2hunt.git
# or, from a clone
pip install -e .
```

## Usage

```bash
# From a file (text, CSV, report excerpt), all platforms, Markdown output
ioc2hunt report.txt -o queries.md

# From the clipboard / stdin, Splunk only, 7-day lookback, specific index
pbpaste | ioc2hunt -t splunk -l 7d -i edr

# Ignore known-good domains, JSON output for automation (SOAR, n8n, ...)
ioc2hunt report.txt -a allowlist.txt -f json
```

| Option | Description |
|---|---|
| `-t, --targets` | `splunk`, `kql`, `xql` (default: all) |
| `-l, --lookback` | e.g. `30d`, `12h` (default `30d`) |
| `-i, --index` | Splunk index for the raw sweep (default `*`) |
| `-a, --allowlist` | File of domains to ignore (subdomains included) |
| `--keep-private-ips` | Keep RFC1918 / reserved IPs (dropped by default) |
| `--allow-file-tlds` | Keep domains ending in `.zip`, `.mov`, etc. (treated as file names by default) |
| `-f, --format` | `md` (default) or `json` |

See [`examples/sample_output.md`](examples/sample_output.md) for full output from [`examples/sample_report.txt`](examples/sample_report.txt).

## What it handles

- **Refanging:** `hxxp`, `[.]`, `(.)`, `{.}`, `[dot]`, `[:]`, `[at]`
- **Types:** SHA256, SHA1, MD5, IPv4, IPv6, domains, URLs, emails
- **Noise control:** drops private and reserved IPs, file names that look like domains (`invoice.pdf`), and allowlisted domains. Every dropped value is listed with the reason, so nothing disappears silently.
- **No double-counting:** URL hosts are not re-added as domains, but they are still hunted in DNS and web queries.
- **Safe output:** the IoC list in the report is defanged; queries use correctly quoted and escaped literals.

## Design notes

- Hits are reported as **Suspicious** until triage confirms them. An IoC match is evidence, not a verdict.
- The Splunk raw sweep is deliberately broad, to answer "does this IoC appear **anywhere**?". The CIM queries then tell you **where** and **who**.
- XQL domain regexes use `[.]` instead of `\.` so they paste cleanly into the Cortex query builder.

## Roadmap

- [ ] Trend Vision One and Microsoft Sentinel (ASIM) query output
- [ ] STIX 2.1 / MISP JSON input
- [ ] Splitting very large IoC lists into multiple queries

## Related

- [threat-hunting-playbooks](https://github.com/Bashrc-007/threat-hunting-playbooks): hypothesis-driven hunt plays
- [threat-detection-rules](https://github.com/Bashrc-007/threat-detection-rules): YARA, Sigma, and XQL detections

## License

MIT © Ahmeda Rusdan
