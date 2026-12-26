# A. Reviewed CTI intelligence sample (manual, analyst-reviewed)

**Purpose:** A concise, evidence-based intelligence product derived from public-source collection (not a raw feed dump).  
**Status:** Draft for review; **treat all items as leads until independently verified** on original sources.  
**Generated collection snapshot (examples used):** CEE-focused run `2026-12-10T10:49:29Z` (config `config/sources.cee-ru8.example.json`) and broader multilingual run `2026-12-10T10:58:10Z` (config `config/sources.example.json`). Artifacts: `cti-signal-radar/out/brief.md`, `out/evidence.csv`, `out/analyst_notes.md` (local).

> **Positioning (important):** This demonstrates multilingual OSINT/CTI **collection, normalization, provenance, and analyst review workflow**. It does **not** demonstrate advanced malware reverse engineering, formal incident response execution, or attribution proof.

---

## 1) Executive summary (3–5 developments)

1. **Czechia (CSIRT.CZ, CS): Social-engineering (Signal account takeovers) warnings (lead).**  
   CSIRT.CZ published guidance/warnings about fraudulent calls aiming to gain access to Signal (e.g., “podvodnými hovory s pokusem získání přístupu k aplikaci Signal”). **Relevance:** messaging-account compromise can enable fraud, impersonation, and downstream phishing against contacts/organizations. **Confidence:** Low–Medium as a *reported trend signal* from a national CSIRT post; **not** independently corroborated here beyond the primary post. **Action:** verify on original URL, consider user-awareness notes (do not share codes, verify callbacks), and monitor for repeat mentions across other CERTs.

2. **Hungary (NKI/NCSC-HU, HU): Multiple high-salience public reports surfaced in one sweep (leads).**  
   The collected HU feed snapshot included items such as reporting on a **Munich Re** systems incident, **GTA VI scam** waves, disruption after a **ransomware** incident affecting a **Paris clinic**, a **TeamViewer** critical-severity note, reporting referencing **Pegasus** context, **WhatsApp ML anti-scam** rollout note, fake Windows installers on GitHub, a Microsoft API management vulnerability note, **LG Energy Solution** incident reporting, and a note about an incident involving **Poland’s NIZP-PZH** (cross-border relevance). **Relevance:** mix of corporate/industrial, consumer scam, and vulnerability/awareness topics; useful for triage and cross-border watch. **Confidence:** Low (collection of headlines/summaries from a single national source stream in this run) until each is verified against primary advisories or trusted secondary confirmation. **Action:** treat as a watchlist; for each item open the original NKI URL and corroborate (vendor CERT, national CERT of affected country, or reputable technical writeups).

3. **Romania (DNSC/CERT-RO, RO): Vulnerability and scam-awareness alerts in the same period window (leads).**  
   Examples from the CEE run snapshot: **Microsoft critical vulnerability alert**, **holiday scam guidance**, **remediation planning guide** note, weekly cyber news, and alerts mentioning **Linux**, **Node.js**, **VMware** critical vulnerabilities (as presented in feed titles/summaries). **Relevance:** patch prioritization and user-awareness for RO-facing orgs; also indicates active publication cadence. **Confidence:** Low–Medium that items were published as stated (primary RO authority), but **impact/severity should be confirmed** via vendor/NVD/CERT advisories linked from originals. **Action:** extract CVEs/affected products from originals and map to asset inventory (analyst task).

4. **Slovenia (SI-CERT, EN feed): Specific CVE-tagged items visible (leads).**  
   Snapshot included references such as **CVE-2026-25600** (Trac PDBM), **CVE-2026-25599** (Orca heat pumps), **CVE-2025-42611** (RouterOS certificate validation context) plus project/news items. **Relevance:** concrete vulnerability tracking starting points (OT/ICS-adjacent in the heat-pump case depending on deployment — verify). **Confidence:** Medium that CVEs are mentioned by SI-CERT in that feed item; **technical details and affected versions must be verified** in primary advisories (vendor/NVD). **Action:** follow original links, validate versions/mitigations, note whether this is SI-specific guidance or reposted context.

5. **Cross-cutting collection reality (methodological finding).**  
   In the reviewed runs, some national sources showed **HTTP OK but 0 parsed items** (e.g., SK-CERT, CERT.bg in the CEE snapshot context) and others showed **access failures** (e.g., LT NKSC returned **403** in probes/runs recorded). This means **absence of new parsed signals is not evidence of absence of activity**. **Relevance:** any briefing must separate **collection health** from **threat reality**.

---

## 2) Regional coverage (Central and Eastern Europe — CEE focus)

**Covered in CEE config snapshot (`sources.cee-ru8.example.json`, run 2026-12-10):** PL, CZ, SK, HU, RO, SI, BG, LT (8). **RU:** not auto-collected (no verified lawful feed added) — **explicit blind spot**. **DE:** not included in that set (available in broader config if used).

**Observed in that run (high level):** PL/CZ/HU/RO/SI produced parsed items; **SK** and **BG** returned content/HTTP success in checks but **0 parsed items** in the run output (needs original-site verification / parser review); **LT** returned **403** (blocked or access policy) — recorded as FAIL/health gap.

---

## 3) Threat categories observed (from collected leads)

| Category | Examples (from snapshots, leads only) | Notes |
|----------|----------------------------------------|------|
| Vulnerabilities | CERT-Bund WID updates (DE, broader run), CSIRT Italia monthly Microsoft note (IT), SI-CERT CVE items, RO alerts mentioning Linux/Node.js/VMware/Microsoft critical vulns (titles) | Often “update/alert” style; verify CVEs, affected products, severity in originals. |
| Phishing / social engineering | CZ CSIRT warnings about fraudulent Signal calls | Treat as awareness signal; confirm current campaign details on CZ source. |
| Ransomware / incidents | HU NKI items referencing Paris clinic ransomware disruption, Poland NIZP-PZH incident note (cross-border watch) | Leads only; no independent confirmation in this dataset. |
| Supply chain / corporate incidents (reported) | HU NKI: Munich Re, LG Energy Solution (as listed) | Media/national-agency summaries in feed — verify primaries. |
| Other | Scam guidance (RO), awareness items, non-security news mixed in some feeds | Classification is lightweight (keyword/CVE heuristics) and may mislabel; analyst review required. |

**Classification gaps:** Many items remain generic “notice/update/alert” without strong topic tags in automated output; this is expected and must remain visible (do not invent topics).

---

## 4) Original-language source + English summary (examples)

### Example A — Czechia (CSIRT.CZ, Czech)
- **Original (source):** CSIRT.CZ — “Aktuálně z bezpečnosti” (CS). Example URL (from run): `https://csirt.cz/cs/kyberbezpecnost/aktualne-z-bezpecnosti/csirt-cz-varuje-pred-podvodnymi-hovory-s-pokusem-ziskani-pristupu-k-aplikaci-signal`  
- **English summary (analyst draft, verify):** CSIRT.CZ warns about fraudulent phone calls attempting to obtain access to the Signal app (social engineering/account takeover risk). Users should be cautious of unsolicited calls asking for codes or actions that enable account takeover.  
- **Why it matters:** Messaging compromise can lead to fraud against contacts and organizational impersonation; relevant to NGOs, SMEs, and public sector staff using Signal.  
- **Corroboration:** Single source in this dataset (no independent CZ/other CERT repeat found here). **Confidence:** Low–Medium.

### Example B — Hungary (NKI/NCSC-HU, Hungarian)
- **Original (source):** NKI hírek feed item (HU). Example URL (from run): `https://nki.gov.hu/it-biztonsag/hirek/kibertamadas-erte-a-munich-re-rendszereit` (title/context as collected).  
- **English summary (analyst draft, verify):** Reported cyberattack affecting Munich Re systems (as presented by NKI). Details (scope, impact, attribution) require verification against primary statements from the organization or other CERT/security sources.  
- **Why it matters:** Large insurer/industrial-adjacent risk signals; supply-chain and service-impact considerations for clients/partners — but **this is a lead, not a confirmed assessment**.  
- **Corroboration:** None in this collected set beyond the HU feed item. **Confidence:** Low.

### Example C — Romania (DNSC/CERT-RO, Romanian)
- **Original (source):** DNSC/CERT-RO feed (RO), e.g. Microsoft critical vulnerability alert post (see `out/brief.md` / `out/evidence.csv` for exact URL in the run).  
- **English summary (analyst draft, verify):** DNSC published an alert about critical Microsoft vulnerabilities (title-level signal). Analysts should map to Microsoft advisory/CVE list, assess exposure, and prioritize patching per internal asset criticality.  
- **Why it matters:** Broad enterprise impact potential if exploitation is in the wild; Romanian organizations often track DNSC guidance for local context.  
- **Corroboration:** Primary RO authority source (strength: authoritative publisher) but **technical details must be confirmed** in Microsoft advisories. **Confidence:** Medium that alert was issued; **High uncertainty** on operational impact without further verification.

### Example D — Slovenia (SI-CERT, English feed)
- **Original (source):** SI-CERT “news” (EN category), e.g. items referencing CVE-2026-25600, CVE-2026-25599, CVE-2025-42611 (URLs in run artifacts).  
- **English summary (analyst draft, verify):** SI-CERT posts reference specific CVEs (Trac PDBM, Orca heat pumps, RouterOS certificate validation context in the collected titles). These are **starting points** for vulnerability management: confirm affected versions, exploitability, and mitigations from vendor/NVD and any linked advisories.  
- **Why it matters:** Helps regional watchers spot named CVEs early; heat-pump/OT-adjacent mention requires care (environment-dependent).  
- **Corroboration:** Single SI-CERT feed items here; cross-check with vendor advisories/NVD. **Confidence:** Medium on publication of the notice; variable on technical severity until verified.

---

## 5) Relevance to organisations / security teams

- **Prioritise verification workflow, not alarm:** use this brief to build a short daily/weekly triage list (original links + “verified/unverified” column).  
- **Patch & vuln management:** CERT-Bund/CSIRT Italia/DNSC/SI-CERT items often point to patching or awareness; always confirm CVEs/KBs/vendor pages before change windows.  
- **Social engineering readiness:** CZ Signal-warning style content is a candidate for internal awareness (brief, non-technical) once verified.  
- **Supply-chain / third-party risk:** HU-listed corporate incidents are **signals to monitor**, not confirmation of impact on your organisation; use them to ask vendors targeted questions only if relevant.

---

## 6) Source reliability and corroboration status (summary)

- **Highest relative reliability in this set (publisher type):** national CERT/CSIRT/agency feeds (CERT.pl, CSIRT.CZ, NKI, DNSC, SI-CERT, CERT-Bund, CSIRT Italia, etc.) — **still require** reading the original page for accuracy and context.  
- **Secondary media feeds (if included in broader runs):** e.g. BleepingComputer/The Hacker News appear as **leads only**; must be corroborated with primary vendor/CERT sources.  
- **Corroboration status across this snapshot:** largely **single-source** items; **no systematic multi-source confirmation** performed here. That is a known gap (see below).

---

## 7) Collection gaps and unresolved questions

- **Parsing/health gaps (from recorded runs):** SK-CERT and CERT.bg showed **0 parsed items despite successful fetches** in the CEE snapshot — possible feed format/parse mismatch or empty feed state at crawl time; requires manual check of original RSS/pages. **LT NKSC returned 403** — access blocked or policy change; alternative official channels not verified here.  
- **Language/operator gaps:** RU not collected; some feeds are non-English requiring analyst translation/validation (HU/RO/CZ/SK/BG/LT). **ZH** and other declared languages in broader configs may have no verified active feeds in current setup — treat as blind spots unless verified.  
- **Temporal ambiguity:** some feeds may include older items depending on feed behavior; **publication-date normalization** and “new vs backfill” checks are not fully automated here.  
- **No corroboration engine:** repeated headlines across sources are **not** proven independent; this sample does **not** claim independent confirmation.  
- **Unresolved questions to carry forward:** For each top lead, (a) primary URL read, (b) CVEs/products extracted, (c) any second independent source?, (d) relevance to a named audience (MSP/SaaS/NGO/public sector)?

---

## Appendix: Suggested “top 5 to verify today” (edit after reading artifacts)

1. CZ CSIRT Signal-fraud warning (original CS page).  
2. HU NKI item(s) you care about (Munich Re / LG Energy Solution / NIZP-PZH note) — verify primaries.  
3. RO DNSC Microsoft critical vuln alert — map to Microsoft advisory.  
4. SI-CERT CVE-2026-25600 / -25599 / -42611 — check vendor/NVD.  
5. Any item that matches your sector (health, energy, public admin) — document confidence and “not claimed”.

**Reminder:** Do not publish this sample as a final intelligence assessment without filling analyst notes and adding verification citations.