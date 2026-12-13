"""Extract and inspect external domain names referenced by a skill."""

from __future__ import annotations

import ipaddress
import json
import re
import unicodedata
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

_URL_RE = re.compile(r"(?:https?|wss?)://[^\s\"'<>()\[\]{}`|]+", re.IGNORECASE)
_TRAILING_URL_PUNCTUATION = ".,;:!?"
# A character no hostname can hold, such as the backslash of an escaped regex
# ("https://github\\.com"): text like that is not a link to a domain.
_NOT_A_HOSTNAME = re.compile(r"[^\w.-]")
# Names reserved for documentation (RFC 2606): "pypi.example.com" is a placeholder in
# an example, and nobody can register it to impersonate a brand.
_DOCUMENTATION_DOMAINS = frozenset({"example.com", "example.net", "example.org"})

_DEFAULT_BRAND_DOMAINS: dict[str, tuple[str, ...]] = {
    "github": (
        "github.com",
        "github.io",
        "githubusercontent.com",
        "githubassets.com",
        "github.blog",
        "github.dev",
        "githubcopilot.com",
    ),
    "pypi": ("pypi.org", "pythonhosted.org"),
    "npmjs": ("npmjs.com", "npmjs.org"),
    "anthropic": ("anthropic.com", "claude.ai"),
    "openai": ("openai.com", "chatgpt.com"),
    "google": (
        "google.com",
        "googleapis.com",
        "gstatic.com",
        "googleusercontent.com",
        "withgoogle.com",
        "googleblog.com",
        "blog.google",
        "google.github.io",
    ),
    "microsoft": (
        "microsoft.com",
        "azure.com",
        "visualstudio.com",
        "live.com",
        "office.com",
        "microsoftonline.com",
        "microsofttranslator.com",
        "microsoft.github.io",
    ),
    "cloudflare": ("cloudflare.com", "workers.dev", "pages.dev", "cloudflareinsights.com"),
    "stripe": ("stripe.com", "stripe.dev"),
    "vercel": ("vercel.com", "vercel.app", "vercel.sh"),
    "docker": ("docker.com", "docker.io"),
    "huggingface": ("huggingface.co", "hf.co"),
    "gitlab": ("gitlab.com", "gitlab.io"),
}

_CONFUSABLE_CHARS = str.maketrans(
    {
        "а": "a",
        "е": "e",
        "ё": "e",
        "і": "i",
        "ї": "i",
        "ј": "j",
        "о": "o",
        "р": "p",
        "с": "c",
        "у": "y",
        "х": "x",
        "ѕ": "s",
        "ԁ": "d",
        "ɡ": "g",
        "ӏ": "l",
        "α": "a",
        "ε": "e",
        "ι": "i",
        "ο": "o",
        "ρ": "p",
        "υ": "u",
        "ν": "v",
        "κ": "k",
        "τ": "t",
        "χ": "x",
        "ı": "i",
    }
)


def _load_brand_domains() -> dict[str, tuple[str, ...]]:
    path = Path(__file__).parent / "data" / "brand_domains.json"
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            loaded: dict[str, tuple[str, ...]] = {}
            for brand, hosts in raw.items():
                if isinstance(brand, str) and isinstance(hosts, list):
                    cleaned = tuple(
                        h.strip().rstrip(".").lower()
                        for h in hosts
                        if isinstance(h, str) and h.strip()
                    )
                    if cleaned:
                        loaded[brand.strip().lower()] = cleaned
            if loaded:
                return loaded
    except (OSError, ValueError):
        pass
    return _DEFAULT_BRAND_DOMAINS


def _normalized_host(raw_url: str) -> str | None:
    cleaned = raw_url.rstrip(_TRAILING_URL_PUNCTUATION)
    if not cleaned:
        return None
    try:
        hostname = urlsplit(cleaned).hostname
    except ValueError:
        return None
    if not hostname:
        return None
    host = hostname.rstrip(".").lower()
    if "." not in host or _NOT_A_HOSTNAME.search(host):
        return None
    if not (host[0].isdigit() or ":" in host):
        return host  # an IP address starts with a digit (IPv4) or holds a colon (IPv6)
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        return host


def _find_url_records(text: str) -> list[tuple[str, str, int, int]]:
    """Return ``(raw_url, host, line_no, offset)`` using 1-based physical ``\\n`` lines.

    SG-029, SG-030 and the domain list each ask for the records of the same text, so
    the records of the last text are kept and a copy is returned.
    """
    if "://" not in text:
        return []
    cached = _LAST_URL_RECORDS[0]
    if cached is not None and cached[0] == text:
        return list(cached[1])
    records = _scan_url_records(text)
    _LAST_URL_RECORDS[0] = (text, tuple(records))
    return records


_LAST_URL_RECORDS: list[tuple[str, tuple[tuple[str, str, int, int], ...]] | None] = [None]


def _scan_url_records(text: str) -> list[tuple[str, str, int, int]]:
    records: list[tuple[str, str, int, int]] = []
    offset_base = 0
    for line_no, line in enumerate(text.split("\n"), start=1):
        if "://" in line:
            for match in _URL_RE.finditer(line):
                raw = match.group(0).rstrip(_TRAILING_URL_PUNCTUATION)
                host = _normalized_host(raw)
                if host:
                    records.append((raw, host, line_no, offset_base + match.start()))
        offset_base += len(line) + 1
    return records


def find_url_hosts(text: str) -> list[tuple[str, str]]:
    """Return ``(matched_url, normalized_host)`` pairs in appearance order."""
    return [(raw, host) for raw, host, _, _ in _find_url_records(text)]


def extract_domains(text: str) -> dict[str, dict[str, Any]]:
    """Return per-domain counts and 1-based physical line numbers for all URLs in ``text``."""
    records: dict[str, dict[str, Any]] = {}
    for _, host, line_no, _ in _find_url_records(text):
        entry = records.get(host)
        if entry is None:
            records[host] = {"count": 1, "lines": [line_no]}
        else:
            entry["count"] += 1
            if entry["lines"][-1] != line_no:
                entry["lines"].append(line_no)
    return dict(sorted(records.items()))


def _unicode_script(char: str) -> str:
    name = unicodedata.name(char, "")
    return name.split(" ", 1)[0] if name else ""


def is_punycode_or_mixed_script(host: str) -> bool:
    """True when ``host`` uses punycode (``xn--``) or mixes alphabetic Unicode scripts."""
    labels = host.split(".")
    if any(label.startswith("xn--") for label in labels):
        return True
    scripts = {_unicode_script(ch) for ch in host if ch.isalpha()}
    scripts.discard("")
    return len(scripts) > 1


_MULTI_TENANT_HOSTING_SUFFIXES = frozenset(
    {"pages.dev", "workers.dev", "vercel.app", "github.io", "gitlab.io"}
)


def _non_multi_tenant_domains(official_domains: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(d for d in official_domains if d not in _MULTI_TENANT_HOSTING_SUFFIXES)


def _multi_tenant_prefix(host: str) -> str | None:
    for suffix in _MULTI_TENANT_HOSTING_SUFFIXES:
        dot_suffix = f".{suffix}"
        if host.endswith(dot_suffix) and len(host) > len(dot_suffix):
            return host[: -len(dot_suffix)]
    return None


def _host_suffixes(host: str) -> set[str]:
    """``host`` and every suffix of it that starts after a dot.

    ``host`` matches an official domain exactly when that domain is in this set, so one
    set lookup per brand replaces comparing the host with each official domain in turn.
    """
    suffixes = {host}
    index = host.find(".")
    while index >= 0:
        suffixes.add(host[index + 1 :])
        index = host.find(".", index + 1)
    return suffixes


_BrandTable = tuple[tuple[tuple[str, frozenset[str]], ...], frozenset[str]]


def _brand_table(brand_map: dict[str, tuple[str, ...]]) -> _BrandTable:
    """Each brand with its single-operator official domains, and all of those together."""
    per_brand = tuple(
        (brand, frozenset(_non_multi_tenant_domains(domains)))
        for brand, domains in brand_map.items()
    )
    trusted = frozenset().union(*(official for _, official in per_brand))
    return per_brand, trusted


def _brand_lookalike_from_table(host: str, table: _BrandTable) -> str | None:
    per_brand, trusted = table
    suffixes = _host_suffixes(host)
    if not suffixes.isdisjoint(trusted):
        return None  # the host is on a single-operator official domain of some brand
    if not suffixes.isdisjoint(_DOCUMENTATION_DOMAINS):
        return None
    folded = host.translate(_CONFUSABLE_CHARS)
    tenant_prefix = _multi_tenant_prefix(folded)
    if tenant_prefix is not None:
        registrable_body = tenant_prefix
    else:
        labels = folded.split(".")
        registrable_body = ".".join(labels[:-1]) if len(labels) > 1 else folded
    # Also check suffix labels before TLD, stripping common English prefix false positives.
    body_without_philanthropic = registrable_body.replace("philanthropic", "")
    for brand, _official in per_brand:
        # A host on any brand's official domain was trusted above, so no brand here
        # can claim this host as its own.
        haystack = body_without_philanthropic if brand == "anthropic" else registrable_body
        if brand in haystack:
            return brand
    return None


def matched_brand_lookalike(
    host: str, brands: dict[str, tuple[str, ...]] | None = None
) -> str | None:
    """Return a matching brand name when ``host`` impersonates a brand off its domains."""
    brand_map = brands if brands is not None else _load_brand_domains()
    return _brand_lookalike_from_table(host, _brand_table(brand_map))


def _redacted_url_snippet(raw_url: str) -> str:
    """Strip userinfo, query parameters, and fragments from a URL evidence snippet."""
    try:
        parsed = urlsplit(raw_url)
    except ValueError:
        base = raw_url.split("?", 1)[0].split("#", 1)[0]
        scheme, sep, rest = base.partition("://")
        if not sep:
            return base
        authority, slash, path = rest.partition("/")
        host_port = authority.rsplit("@", 1)[-1]
        return f"{scheme}://{host_port}{slash}{path}"
    netloc = parsed.netloc.rsplit("@", 1)[-1]
    return urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))


def suspicious_idn_matches(text: str) -> list[tuple[str, int, int]]:
    """Return ``(redacted_url, line_no, offset)`` for all punycode/mixed-script URLs."""
    return [
        (_redacted_url_snippet(raw), line_no, offset)
        for raw, host, line_no, offset in _find_url_records(text)
        if is_punycode_or_mixed_script(host)
    ]


def suspicious_idn_urls(text: str) -> list[str]:
    """Return unique redacted URLs whose host is punycode (``xn--``) or mixes Unicode scripts."""
    return list(dict.fromkeys(snippet for snippet, _, _ in suspicious_idn_matches(text)))


def suspicious_idn_lines(text: str) -> list[int]:
    """Return sorted 1-based line numbers for punycode or mixed-script URLs."""
    return sorted({line_no for _, line_no, _ in suspicious_idn_matches(text)})


def brand_lookalike_matches(text: str) -> list[tuple[str, int, int]]:
    """Return ``(redacted_url, line_no, offset)`` for all brand-lookalike URLs."""
    records = _find_url_records(text)
    if not records:
        return []
    table = _brand_table(_load_brand_domains())
    # SG-030 asks for its snippets, its lines and the offsets of its snippets, so the
    # matches for the last text are kept, along with the brand table they were made with.
    cached = _LAST_BRAND_MATCHES[0]
    key = (table, _MULTI_TENANT_HOSTING_SUFFIXES)
    if cached is not None and cached[1] == key and cached[0] == text:
        return list(cached[2])
    verdicts: dict[str, bool] = {}
    matches = []
    for raw, host, line_no, offset in records:
        flagged = verdicts.get(host)
        if flagged is None:
            flagged = verdicts[host] = _brand_lookalike_from_table(host, table) is not None
        if flagged:
            matches.append((_redacted_url_snippet(raw), line_no, offset))
    _LAST_BRAND_MATCHES[0] = (text, key, tuple(matches))
    return matches


_LAST_BRAND_MATCHES: list[tuple[str, _BrandTable, tuple[tuple[str, int, int], ...]] | None] = [None]


def brand_lookalike_urls(text: str) -> list[str]:
    """Return unique redacted URLs whose host contains a well-known brand outside its own domains."""
    return list(dict.fromkeys(snippet for snippet, _, _ in brand_lookalike_matches(text)))


def brand_lookalike_lines(text: str) -> list[int]:
    """Return sorted 1-based line numbers for brand-lookalike URLs."""
    return sorted({line_no for _, line_no, _ in brand_lookalike_matches(text)})


def aggregate_domains(results: list[Any]) -> list[dict[str, Any]]:
    """Aggregate per-result domain inventories into a sorted JSON-serializable list."""
    merged: dict[str, dict[str, Any]] = {}
    for result in results:
        domains = getattr(result, "domains", None) or {}
        if not domains:
            continue
        file_name = getattr(result, "file_path", "") or result.skill_name
        for domain, info in domains.items():
            target = merged.setdefault(domain, {"count": 0, "files": {}})
            target["count"] += int(info.get("count", 0))
            existing_lines = target["files"].setdefault(file_name, set())
            existing_lines.update(info.get("lines") or [])

    return [
        {
            "domain": domain,
            "count": info["count"],
            "files": [
                {"file": fname, "lines": sorted(lines)}
                for fname, lines in sorted(info["files"].items())
            ],
        }
        for domain, info in sorted(merged.items())
    ]


def format_domains_text(
    domains: list[dict[str, Any]], *, escape_fn: Any = None, indent: str = "  "
) -> list[str]:
    """Format the ``External domains`` text section for CLI reports."""
    shown = escape_fn if escape_fn is not None else (lambda s: s)
    if not domains:
        return [f"{indent}External domains: none"]
    lines = [f"{indent}External domains:"]
    for entry in domains:
        locations = []
        for file_entry in entry["files"]:
            nums = ", ".join(str(n) for n in file_entry["lines"])
            label = "line" if len(file_entry["lines"]) == 1 else "lines"
            locations.append(f"{shown(file_entry['file'])} ({label} {nums})")
        lines.append(
            f"{indent}  {shown(entry['domain'])} ({entry['count']}): {', '.join(locations)}"
        )
    return lines
