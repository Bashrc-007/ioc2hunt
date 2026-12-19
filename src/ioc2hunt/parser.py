"""Extract, refang, classify and de-duplicate IoCs from free text."""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

# Extensions that look like TLDs in threat reports but are almost always file names.
# Note: .zip and .mov are real TLDs; pass allow_file_tlds=True to keep them as domains.
FILE_EXTENSIONS = {
    "exe", "dll", "sys", "scr", "msi", "bat", "cmd", "ps1", "vbs", "js", "jse", "hta", "lnk",
    "iso", "img", "vhd", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pdf",
    "rtf", "txt", "log", "ini", "cfg", "dat", "bin", "tmp", "jpg", "jpeg", "png", "gif", "bmp",
    "zip", "rar", "7z", "gz", "tar", "html", "htm", "php", "aspx", "asp", "jsp", "py", "sh",
    "elf", "so", "jar", "apk", "dmp", "csv", "json", "xml", "yar", "yara", "mov",
}

_REFANG = [
    (re.compile(r"h[xX]{2}p(s?)://", re.I), r"http\1://"),
    (re.compile(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[dot\]|\(dot\)", re.I), "."),
    (re.compile(r"\[\s*:\s*\]"), ":"),
    (re.compile(r"\[\s*@\s*\]|\[at\]|\(at\)", re.I), "@"),
    (re.compile(r"\[\s*/\s*\]"), "/"),
]

_RE_URL = re.compile(r"\bhttps?://[^\s\"'<>]+", re.I)
_RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b")
_RE_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_RE_IPV6 = re.compile(r"(?<![:\w])(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{0,4}(?![:\w])")
_RE_HASH = re.compile(r"\b[A-Fa-f0-9]{32,64}\b")
_RE_DOMAIN = re.compile(
    r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]{1,23}\b"
)

HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256"}
IOC_TYPES = ("sha256", "sha1", "md5", "ipv4", "ipv6", "domain", "url", "email")


def refang(text: str) -> str:
    """Undo common defanging: hxxp, [.], (.), [:], [at], ..."""
    for pattern, repl in _REFANG:
        text = pattern.sub(repl, text)
    return text


def defang(value: str) -> str:
    """Defang a single IoC for safe sharing in reports and chat."""
    value = re.sub(r"^http", "hxxp", value, flags=re.I)
    return value.replace(".", "[.]")


@dataclass
class IoCSet:
    """De-duplicated IoCs grouped by type, plus anything that was dropped and why."""

    items: dict[str, list[str]] = field(default_factory=lambda: {t: [] for t in IOC_TYPES})
    dropped: list[tuple[str, str]] = field(default_factory=list)

    def add(self, ioc_type: str, value: str) -> None:
        if value not in self.items[ioc_type]:
            self.items[ioc_type].append(value)

    def __len__(self) -> int:
        return sum(len(v) for v in self.items.values())

    def summary(self) -> dict[str, int]:
        return {t: len(v) for t, v in self.items.items() if v}


def _is_public_ip(value: str) -> bool:
    ip = ipaddress.ip_address(value)
    return ip.is_global


def parse(
    text: str,
    *,
    keep_private_ips: bool = False,
    allow_file_tlds: bool = False,
    allowlist: set[str] | None = None,
) -> IoCSet:
    """Parse free text (report excerpt, CSV, one-per-line list) into an IoCSet."""
    allowlist = {a.lower() for a in (allowlist or set())}
    text = refang(text)
    result = IoCSet()
    consumed: list[tuple[int, int]] = []

    def taken(span: tuple[int, int]) -> bool:
        return any(s <= span[0] and span[1] <= e for s, e in consumed)

    def allowed(value: str) -> bool:
        v = value.lower()
        return not any(v == a or v.endswith("." + a) for a in allowlist)

    # Order matters: URLs and emails first so their host parts are not re-parsed as domains.
    for m in _RE_URL.finditer(text):
        url = m.group(0).rstrip(".,;)]")
        consumed.append((m.start(), m.start() + len(url)))
        host = re.sub(r"^https?://", "", url, flags=re.I).split("/")[0].split(":")[0]
        if allowed(host):
            result.add("url", url)
        else:
            result.dropped.append((url, "allowlisted"))

    for m in _RE_EMAIL.finditer(text):
        consumed.append(m.span())
        result.add("email", m.group(0).lower())

    for m in _RE_HASH.finditer(text):
        if taken(m.span()):
            continue
        h = m.group(0)
        if len(h) in HASH_TYPES:
            result.add(HASH_TYPES[len(h)], h.lower())
            consumed.append(m.span())

    for regex, kind in ((_RE_IPV4, "ipv4"), (_RE_IPV6, "ipv6")):
        for m in regex.finditer(text):
            if taken(m.span()):
                continue
            value = m.group(0)
            try:
                public = _is_public_ip(value)
            except ValueError:
                continue
            consumed.append(m.span())
            if public or keep_private_ips:
                result.add(kind, value.lower())
            else:
                result.dropped.append((value, "private/reserved IP"))

    for m in _RE_DOMAIN.finditer(text):
        if taken(m.span()):
            continue
        value = m.group(0).lower().rstrip(".")
        tld = value.rsplit(".", 1)[-1]
        if tld.isdigit():
            continue
        if not allow_file_tlds and tld in FILE_EXTENSIONS:
            result.dropped.append((value, "looks like a file name"))
            continue
        if not allowed(value):
            result.dropped.append((value, "allowlisted"))
            continue
        result.add("domain", value)

    return result
