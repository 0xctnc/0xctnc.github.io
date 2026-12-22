#!/usr/bin/env python3
"""Check published site files for secrets, emails, private addresses, and unexpected hosts."""

from __future__ import annotations

import ipaddress
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[2]

# Hosts already used by the published pages. Each entry has one comment.
ALLOWED_HOSTS = {
    "attack.mitre.org",  # ATT&CK technique pages
    "github.com",  # GitHub profile link
    "tryhackme.com",  # TryHackMe public profile
    "profile.hackthebox.com",  # Hack The Box public profile
    "app.hackviser.com",  # Hackviser public profile
    "0xctnc.github.io",  # this site's public GitHub Pages hostname
    "www.w3.org",  # SVG namespace URI on the favicon
    "csrc.nist.gov",  # NIST CSRC publications and control catalogs
    "owasp.org",  # OWASP project pages, including the LLM Top 10
    "atlas.mitre.org",  # MITRE ATLAS technique pages
    "cloudsecurityalliance.org",  # Cloud Security Alliance guidance
    "sigmahq.io",  # SigmaHQ rule documentation
}

FILE_SUFFIXES = {
    "css",
    "gif",
    "html",
    "ico",
    "jpeg",
    "jpg",
    "js",
    "json",
    "map",
    "md",
    "mjs",
    "otf",
    "png",
    "py",
    "sh",
    "svg",
    "ttf",
    "txt",
    "webp",
    "woff",
    "woff2",
    "xml",
    "yaml",
    "yml",
}

PUBLISHED_SUFFIXES = {".css", ".html", ".svg", ".txt"}

PRIVATE_SUFFIXES = (
    ".corp",
    ".home",
    ".home.arpa",
    ".internal",
    ".intranet",
    ".lan",
    ".local",
    ".localdomain",
    ".localhost",
)

SECRET_PATTERNS = (
    ("private key", re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")),
    ("AWS access key id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bghp_[A-Za-z0-9]{36}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("secret assignment", re.compile(
        r"(?i)\b(?:api[_-]?key|secret|password|passwd|token)\b\s*[:=]\s*['\"][^'\"]{8,}"
    )),
)

# Vendor or query-language names that must stay off the public site.
FORBIDDEN_TERMS = (
    ("forbidden term XQL", re.compile(r"\bXQL\b", re.IGNORECASE)),
    ("forbidden term Cortex", re.compile(r"\bCortex\b", re.IGNORECASE)),
    ("forbidden term XSIAM", re.compile(r"\bXSIAM\b", re.IGNORECASE)),
)

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
URL_RE = re.compile(r"https?://[^\s\"'<>)]+", re.IGNORECASE)
IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)
IPV6_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![A-Za-z0-9])"
)
BARE_HOST_RE = re.compile(
    r"(?<![A-Za-z0-9@/_.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}(?![A-Za-z0-9-])",
    re.IGNORECASE,
)
HASH_RE = re.compile(r"\b(?:[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})\b")
GITHUB_OBJECT_SHA_RE = re.compile(
    r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/"
    r"(?:commit|commits|blob|tree|blame|raw)/$",
    re.IGNORECASE,
)
CGNAT = ipaddress.ip_network("100.64.0.0/10")


def _collect_tree(directory: Path) -> list[Path]:
    files: list[Path] = []
    if not directory.is_dir():
        return files
    for path in sorted(directory.rglob("*")):
        if path.is_file() and path.suffix.lower() in PUBLISHED_SUFFIXES:
            files.append(path)
    return files


def published_files(root: Path | None = None) -> list[Path]:
    base = ROOT if root is None else root
    files = [base / "index.html", base / "404.html", base / "favicon.svg"]
    files.extend(_collect_tree(base / "assets"))
    files.extend(_collect_tree(base / "projects"))
    return [path for path in files if path.is_file()]


def line_number(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def is_private_ip(token: str) -> bool:
    try:
        address = ipaddress.ip_address(token)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv4Address) and address in CGNAT:
        return True
    return (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_unspecified
        or address.is_reserved
    )


def is_public_ip(token: str) -> bool:
    try:
        ipaddress.ip_address(token)
    except ValueError:
        return False
    return not is_private_ip(token)


def is_private_host(host: str) -> bool:
    name = host.lower().rstrip(".")
    if name in {"localhost", "localhost.localdomain"}:
        return True
    return any(name.endswith(suffix) for suffix in PRIVATE_SUFFIXES)


def normalize_host(host: str) -> str:
    return host.lower().rstrip(".")


def is_github_object_sha(text: str, start: int, token: str) -> bool:
    if len(token) != 40:
        return False
    return GITHUB_OBJECT_SHA_RE.search(text[:start]) is not None


def hosts_in_text(text: str) -> list[tuple[int, str]]:
    found: list[tuple[int, str]] = []
    for match in URL_RE.finditer(text):
        host = urlparse(match.group(0)).hostname
        if host:
            found.append((match.start(), normalize_host(host)))
    for match in BARE_HOST_RE.finditer(text):
        host = normalize_host(match.group(0))
        suffix = host.rsplit(".", 1)[-1]
        if suffix in FILE_SUFFIXES:
            continue
        found.append((match.start(), host))
    return found


def scan(text: str) -> list[tuple[int, str]]:
    findings: list[tuple[int, str]] = []
    for label, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(text):
            findings.append((line_number(text, match.start()), label))
    for label, pattern in FORBIDDEN_TERMS:
        for match in pattern.finditer(text):
            findings.append((line_number(text, match.start()), label))
    for match in EMAIL_RE.finditer(text):
        findings.append((line_number(text, match.start()), "email address"))
    for pattern in (IPV4_RE, IPV6_RE):
        for match in pattern.finditer(text):
            token = match.group(0)
            if is_private_ip(token):
                findings.append((line_number(text, match.start()), "private IP address"))
            elif is_public_ip(token):
                findings.append((line_number(text, match.start()), "undefanged IP address"))
    for match in HASH_RE.finditer(text):
        if is_github_object_sha(text, match.start(), match.group(0)):
            continue
        findings.append((line_number(text, match.start()), "undefanged hash"))
    seen: set[tuple[int, str]] = set()
    for index, host in hosts_in_text(text):
        line = line_number(text, index)
        if is_private_host(host):
            item = (line, f"private hostname {host}")
        elif host not in ALLOWED_HOSTS:
            item = (line, f"unexpected host {host}")
        else:
            continue
        if item not in seen:
            seen.add(item)
            findings.append(item)
    return findings


def check_root(root: Path | None = None) -> list[str]:
    base = ROOT if root is None else root
    problems: list[str] = []
    for path in published_files(base):
        text = path.read_text(encoding="utf-8")
        relative = path.relative_to(base)
        for line, message in scan(text):
            problems.append(f"{relative}:{line}: {message}")
    return problems


def main() -> int:
    problems = check_root(ROOT)
    if problems:
        print("public-content: found problems")
        for problem in problems:
            print(problem)
        return 1
    print("public-content: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
