"""Lightweight topic/kind/cve tagging for advisory feeds (evidence aids, not verdicts)."""
from __future__ import annotations

import re

TOPICS: dict[str, re.Pattern] = {
    "ransomware": re.compile(r"\bransomware\b|zsaroloviru|zsarol[oó]v[ií]rus|ransomware", re.I),
    "phishing": re.compile(r"\bphish|phishing|podvodn\w*\s+hovor|scam|social engineering", re.I),
    "vulnerability": re.compile(r"\bCVE-\d{4}-\d+\b|\bvulnerab|zranitel|serulekeny|vulnerabilit|s[ée]curit[eé]\s+.*vuln", re.I),
    "supply-chain": re.compile(r"supply[- ]chain|lancuch dostaw|retezec\s+dodavat|lan[cč]uh", re.I),
    "critical-infra": re.compile(r"critical (infrastructure|sector)|ICS|SCADA|energia|energy sector|klinic|clinic", re.I),
    "data-breach": re.compile(r"\bbreach\b|\bdata leak|incid\w+\s+dat|compromit|adatsziv|kibert[aá]mad", re.I),
    "incident": re.compile(r"\bincident\b|incid\w+|t[aá]mad[aá]s|attack|cyberattack|kibert[aá]mad[aá]s|zavarta meg", re.I),
}

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


def topics(*texts: str) -> list[str]:
    blob = " ".join(t for t in texts if t)
    out = [name for name, pat in TOPICS.items() if pat.search(blob)]
    # de-dup while stable
    seen = set()
    res = []
    for x in out:
        if x not in seen:
            seen.add(x)
            res.append(x)
    return res


def extract_cves(*texts: str) -> list[str]:
    blob = " ".join(t for t in texts if t)
    found = CVE_RE.findall(blob.upper())
    seen = set()
    res = []
    for c in found:
        if c not in seen:
            seen.add(c)
            res.append(c)
    return res


def kind(title: str, summary: str = "") -> str:
    b = f"{title} {summary}"
    if re.search(r"\b(aktualizacja|update|patch|opravy|aktualizace)\b", b, re.I):
        return "update"
    if CVE_RE.search(b):
        return "vuln-advisory"
    if re.search(r"\b(alert|ostrzezenie|ostrze≈ºenie|varov[aá]n[ií]|warning|alarma|aviso|alert[aă])\b", b, re.I):
        return "alert"
    return "notice"
