"""Multilingual dark/deep-web signal classification + privacy scrubbing.

All output is SECONDARY evidence: a claim reported by a public source, not
proof of a breach and not attribution. Grades follow Admiralty-style confidence
for the report itself (A2 official, B2 forum-level reporting, B3 vendor research,
C2 press). Nothing here verifies a claim against primary disclosures.
"""

from __future__ import annotations

import re

# Signal families with multilingual vocabulary derived from the 12-language profile
# (PL, EN, RU, DE, ES, FR, IT, PT, SV, NO, DA, ZH) + NL/RO source analysis + CS/LV.
FAMILIES: dict[str, dict] = {
    "forum_chatter": {
        "weight": 25,
        "primary": True,
        # Deliberately strict: bare "dark web" / "darknet" is context, not forum chatter.
        "pattern": re.compile(
            r"\bunderground\s+forum|\bhacker\s+forum|\bdark\s*-?\s*web\s+(?:forum|market|post|posts|user|seller)\b"
            r"|\bdarknet\s+(?:forum|market)\b|\bforum\s+user\b|\bbreachforums\b|\bdarkforums\b|\bexploit\.in\b|\bpwnforums\b"
            r"|даркнет-?форум|подпольн(?:ый|ые|ого)\s+форум|хакерск(?:ий|ие)\s+форум"
            r"|地下论坛|黑客论坛|暗网论坛|暗网市场"
            r"|forum\s+hakerskie|czarna\s+si[eę][ćc]\s+forum"
            r"|forum\s+clandestin|forum\s+pirate"
            r"|foro\s+clandestino|foro\s+de\s+hackers"
            r"|hackerforum|untergrundforum|darknet-?forum|forum\s+hacker"
            r"|f[oó]rum\s+de\s+hackers|f[oó]rum\s+clandestino",
            re.I,
        ),
    },
    "dark_web_context": {
        "weight": 6,
        "primary": False,
        # Context only: never sufficient alone to mark an item relevant.
        "pattern": re.compile(
            r"\bdark\s*-?\s*web\b|\bdarknet\b|\bdeep\s*-?\s*web\b"
            r"|даркнет|дарквеб|暗网|czarna\s+si[eę][ćc]|web\s+sombre|web\s+oscura|darknet\b",
            re.I,
        ),
    },
    "leak_claim": {
        "weight": 30,
        "primary": True,
        "pattern": re.compile(
            r"\b(?:data\s+)?leak\b|\bbreach\s+claim|\bdatabase\s+(?:sale|dump|offered|advertised)|\bdata\s+sale"
            r"|\breposted\s+leaks?\b|\balleged(?:ly)?\s+(?:leak|breach|data|records)"
            r"|утечк(?:а|и|а|ой)|слив\s+(?:баз|данных)|база\s+данных|выложил\s+данные|в\s+продаже"
            r"|数据泄露|泄露|数据库出售|记录泄露"
            r"|wyciek\s+danych|przeciek\s+danych"
            r"|fuite\s+de\s+donn[eé]es|donn[eé]es\s+vol[eé]es"
            r"|filtraci[oó]n\s+de\s+datos|fuga\s+de\s+datos|venta\s+de\s+datos"
            r"|datenleck|datenabfluss|datenverkauf"
            r"|fuga\s+di\s+dati|vendita\s+di\s+dati"
            r"|vazamento\s+de\s+dados|venda\s+de\s+dados"
            r"|lek\s+van\s+gegevens|datalek"
            r"|scurgere\s+de\s+date",
            re.I,
        ),
    },
    "access_broker": {
        "weight": 30,
        "primary": True,
        "pattern": re.compile(
            r"\binitial\s+access\b|\baccess\s+broker|\bcredential\s+(?:sale|offered|stuffing)"
            r"|\bsso\s+credential|\bvpn\s+credential|\brdp\s+access|\bcorporate\s+access"
            r"|доступ\s+к\s+(?:сети|компании|системе)|продаж(?:а|а)\s+доступ|уч[её]тные\s+данные"
            r"|初始访问|访问权限出售|凭据泄露"
            r"|acc[eè]s\s+initial|vente\s+d['’]acc[eè]s"
            r"|acceso\s+inicial|venta\s+de\s+acceso"
            r"|zugangsdaten|zugriff\s+kauf"
            r"|accesso\s+iniziale"
            r"|acesso\s+inicial|venda\s+de\s+acesso"
            r"|inloggegevens\s+te\s+koop",
            re.I,
        ),
    },
    "stealer_log": {
        "weight": 30,
        "primary": True,
        "pattern": re.compile(
            r"\binfostealer\b|\bstealer\s+logs?\b|\bstealer\b|\blogger\s+malware"
            r"|инфостилер|стилер|стиллер|логгер"
            r"|信息窃取器|窃密日志"
            r"|volador\s+de\s+credenciales",
            re.I,
        ),
    },
    "exploit_trade": {
        "weight": 25,
        "primary": True,
        "pattern": re.compile(
            r"\bzero[-\s]?day\s+(?:offered|for\s+sale|sold|price)|\b0day\s+(?:for\s+sale|offered|sold)"
            r"|\bexploit\s+(?:for\s+sale|offered|sold|price)|\bnation[-\s]?state\s+exploit"
            r"|0-?day\s+(?:в\s+продаже|прода[её]тся)|эксплойт\s+(?:прода[её]тся|за)"
            r"|零日漏洞出售|漏洞交易|0day出售"
            r"|exploit\s+[àa]\s+vendre|vente\s+d['’]exploit"
            r"|venta\s+de\s+exploit|exploit\s+en\s+venta"
            r"|exploit\s+zu\s+verkaufen|verkauf\s+von\s+exploits",
            re.I,
        ),
    },
    "ransomware": {
        "weight": 12,
        "primary": False,
        "pattern": re.compile(
            r"\bransomware\b|\bransom\s+negotiation|\bdouble\s+extortion"
            r"|вымогател|шифровальщик|программа[-\s]?вымогатель"
            r"|勒索软件|勒索"
            r"|ran[çc]ongiciel|wyciek\s+po\s+okupie|okup\b",
            re.I,
        ),
    },
    "victim_naming": {
        "weight": 8,
        "primary": False,
        "pattern": re.compile(
            r"\bposting\s+as\b|\bforum\s+user\b|\badvertised\b|\bclaimed\b|\balleged\b|\bseller\b"
            r"|утверждает|заявил|продавец|объявлен"
            r"|声称|宣称|出售者"
            r"|affirme|pr[ée]tendu|vendeur"
            r"|afirma|presunto|vendedor"
            r"|behauptet|verk[äa]ufer",
            re.I,
        ),
    },
}

PRIMARY = [k for k, v in FAMILIES.items() if v["primary"]]
THRESHOLD = 25

# Privacy safety: never store raw emails, credentials or long identifiers in evidence quotes.
_PII_PATTERNS = [
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "[email redacted]"),
    (re.compile(r"\b[A-Za-z0-9._-]{2,40}\s*[:=]\s*[^\s,;]{4,60}\b"), "[credentials redacted]"),
    (re.compile(r"\b\d{8,}\b"), "[number redacted]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}"), "[token redacted]"),
]


def scrub_pii(text: str) -> tuple[str, bool]:
    """Return (scrubbed_text, changed). Conservative redaction before storage."""
    out = text or ""
    changed = False
    for pattern, repl in _PII_PATTERNS:
        new, n = pattern.subn(repl, out)
        if n:
            changed = True
            out = new
    return out.strip(), changed


def _strip_boilerplate(text: str, source_name: str) -> str:
    """Remove feed branding / 'Read the full story at <name>' tails before keyword matching."""
    out = text or ""
    out = re.sub(r"Read the full story at\s+.*$", "", out, flags=re.I)
    out = re.sub(r"\[\.\.\.\]\s*$", "", out)
    if source_name:
        out = re.sub(re.escape(source_name), " ", out, flags=re.I)
    return out.strip()


def classify(item: dict) -> dict:
    """Attach signal families, relevance score, Admiralty-style grade and claim flag."""
    name = item.get("source_name", "")
    title = _strip_boilerplate(item.get("title", ""), name)
    body = _strip_boilerplate(item.get("summary", ""), name)
    hits: list[str] = []
    score = 0
    for family, spec in FAMILIES.items():
        in_title = bool(spec["pattern"].search(title))
        in_body = bool(spec["pattern"].search(body))
        if in_title or in_body:
            hits.append(family)
            score += spec["weight"]
            if in_title:
                score += 8
    primary_hits = [h for h in hits if h in PRIMARY]
    relevant = bool(primary_hits) and score >= THRESHOLD
    role = item.get("role", "")
    if role == "national CERT":
        grade = "A2"
    elif role == "dark-web reporting" and relevant:
        grade = "B2"
    elif role == "vendor research":
        grade = "B3"
    elif role == "press":
        grade = "C2"
    else:
        grade = "B3"

    quote, pii_scrubbed = scrub_pii(body or title)
    if len(quote) > 500:
        quote = quote[:497].rstrip() + "..."

    out = dict(item)
    out.update({
        "families": ",".join(hits),
        "primary_families": ",".join(primary_hits),
        "relevance": score,
        "relevant": relevant,
        "grade": grade,
        "claim_only": relevant,  # secondary report; never proof of breach
        "quote": quote,
        "pii_scrubbed": pii_scrubbed,
    })
    return out
