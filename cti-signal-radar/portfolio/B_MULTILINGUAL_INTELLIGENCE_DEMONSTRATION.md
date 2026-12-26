# B. Multilingual intelligence demonstration (portfolio differentiator)

**Goal:** Show analyst capability beyond automation: identify original-language sources, translate/extract carefully, compare across sources, and state confidence limits.  
**Rule:** No fabricated facts. If something is not in the collected item or not verified, say so.

This demo uses **three national sources** referenced in the project’s CEE work: **CSIRT.CZ (Czechia, cs)**, **NKI/NCSC-HU (Hungary, hu)**, **DNSC/CERT-RO (Romania, ro)**. Examples are drawn from run artifacts (`cti-signal-radar/out/brief.md`, `out/evidence.csv`, CEE config run `2026-12-10T10:49:29Z`) and should be re-verified on original URLs before any external use.

---

## Source 1 — CSIRT.CZ (Czechia, cs)

### 1) Original-language source identification
- **Publisher:** CSIRT.CZ (CZ.NIC), national CSIRT context (as labeled in config).  
- **Language:** Czech (`cs`).  
- **Example item (from CEE run):** “CSIRT.CZ varuje před podvodnými hovory s pokusem získání přístupu k aplikaci Signal” (alert/warning style).  
- **Original URL (verify):** `https://csirt.cz/cs/kyberbezpecnost/aktualne-z-bezpecnosti/csirt-cz-varuje-pred-podvodnymi-hovory-s-pokusem-ziskani-pristupu-k-aplikaci-signal` (listed in run outputs).  
- **Feed(s):** `csirt.cz/.../aktualne-z-bezpecnosti/feed/` (and related news feed) — recorded as fetched OK in that run.

### 2) Accurate translation of relevant technical information (analyst note)
**Working translation (careful, not machine-literal claim beyond source):** CSIRT.CZ warns about **fraudulent phone calls** in which attackers attempt to **gain access to the Signal messaging app** (social engineering). Typical risk pattern in such campaigns (general knowledge) includes trying to trick users into revealing verification codes or approving device linking — **confirm exact steps described on the original page** before quoting operational details.

**Nuance to preserve (CS → EN):** Czech public warnings often use direct language (“varuje před…”, “podvodnými hovory”) meaning “warns against/fraudulent calls”; the threat is **account takeover via social engineering**, not a stated vulnerability in Signal’s protocol in this headline alone.

### 3) Extraction of entities, technologies, threat categories
- **Entities:** CSIRT.CZ (publisher), end users of **Signal** (app).  
- **Technologies/products:** **Signal** (mobile messaging).  
- **Threat categories:** **Phishing/social engineering**, **account takeover** (implied).  
- **IOC/CVE:** None stated in the headline captured; check article body.

### 4) Comparison with other available reporting (in this dataset)
- In the collected CEE snapshot, this appeared as a **single CSIRT.CZ item**. No matching HU/RO/SI/BG/LT item on the same Signal-campaign wording was present in that run’s new items list.  
- **Conclusion:** No independent corroboration from other national CERT feeds in this dataset; could be CZ-focused awareness or not yet mirrored. **Do not** treat as a cross-country confirmed campaign without further OSINT.

### 5) Short English-language intelligence assessment
- **Assessment:** A Czech national CSIRT published user-targeted warning content about fraudulent calls seeking Signal account access. This is a **relevant social-engineering signal** for organizations with staff using Signal for work coordination, especially in CEE contexts.  
- **Confidence:** **Low–Medium** (credible publisher; campaign specifics unverified here).  
- **Recommended analyst actions:** (a) open original CS page and extract exact tactics; (b) check if CERT-PL/NCSC-HU/DNSC issued similar guidance same week; (c) if used internally, produce a short awareness note citing the original CSIRT.CZ URL.

---

## Source 2 — NKI / NCSC-HU (Hungary, hu)

### 1) Original-language source identification
- **Publisher:** Nemzeti Kibervédelmi Intézet / related NCSC-HU communications surface as “NKI hírek” in feeds (as labeled).  
- **Language:** Hungarian (`hu`).  
- **Example items (from CEE run, leads):** reports including “kibertámadás érte a Munich Re rendszereit”, GTA VI scam waves, Paris clinic ransomware disruption, TeamViewer critical-severity note, Pegasus-related reporting, WhatsApp ML anti-scam note, fake Windows on GitHub, Microsoft API management vulnerability note, LG Energy Solution incident report, Poland NIZP-PZH incident note (titles as collected).  
- **Original URLs:** listed in `cti-signal-radar/out/brief.md` (CEE run section).  
- **Feed:** `https://nki.gov.hu/feed/hirek/` (recorded OK in the successful CEE run; earlier probe had timeouts — health must be checked per run).

### 2) Accurate translation of relevant technical information (analyst note)
**Example focus (pick one to verify deeply):** “kibertámadás érte a Munich Re rendszereit” — **working translation:** “a cyberattack hit the systems of Munich Re.”  
**Nuance:** Hungarian news posts may summarize media reports; the post title/summary is **not** the same as Munich Re’s own incident statement. Always distinguish **source of claim** (NKI summarizing) from **primary victim/vendor disclosure**.

**Another example:** items mentioning “zsarolóvírus” / ransomware context (e.g., Paris clinic) — translate carefully: “zsarolóvírus-támadás” = ransomware attack; confirm scope and dates on original.

### 3) Extraction of entities, technologies, threat categories
- **Entities (examples):** Munich Re, LG Energy Solution, NIZP-PZH (Poland, mentioned in HU context), Paris clinic (named in summary context), TeamViewer, WhatsApp/Meta (in anti-scam note), Microsoft (API management vuln note), GitHub-hosted fake installers (attack vector context).  
- **Technologies/products:** TeamViewer, Microsoft API Management (mentioned), WhatsApp, Windows installers (social delivery), various (case-by-case).  
- **Threat categories (mixed):** **data-breach/incident reporting**, **ransomware** (clinic case), **scams/social engineering**, **vulnerability awareness**, **supply-chain/third-party risk** (indirect).  
- **CVEs:** not consistently enumerated in titles; check article bodies.

### 4) Comparison with other available reporting (in this dataset)
- These items appeared primarily in the **HU feed** in the CEE run. No automatic cross-posted duplicates from RO/SI/BG/LT/CZ feeds were shown for the same stories in that snapshot.  
- **Conclusion:** Potential cross-border relevance (e.g., Poland NIZP-PZH mentioned in HU news) but **corroboration requires** checking Polish sources (CERT.pl, media) and original statements. This dataset alone does **not** establish independent confirmation.

### 5) Short English-language intelligence assessment
- **Assessment:** NKI’s news feed provides a Hungarian-language window into regional and international cyber incidents/scams that may affect CEE organizations or supply chains. The value is **early awareness and triage**, not verified impact assessment.  
- **Confidence:** **Low** per item until verified against primaries (company statements, vendor advisories, other national CERTs).  
- **Recommended analyst actions:** Build a per-item checklist: original HU URL → extract claims → identify primary source → record corroboration status → assign confidence. Flag any item touching **critical infrastructure, health, or energy** for faster verification.

---

## Source 3 — DNSC/CERT-RO (Romania, ro)

### 1) Original-language source identification
- **Publisher:** DNSC / CERT-RO (Romanian national authority), WordPress/feed as labeled.  
- **Language:** Romanian (`ro`).  
- **Example items (from CEE run):** Microsoft critical vulnerability alert, holiday scam guidance, remediation planning guide note, weekly cyber news, alerts mentioning Linux/Node.js/VMware critical vulnerabilities (titles/summaries as collected).  
- **Original URLs:** in `cti-signal-radar/out/brief.md` (CEE run).  
- **Feed:** `https://dnsc.ro/feed` (fetched OK in runs recorded).

### 2) Accurate translation of relevant technical information (analyst note)
**Example:** “alertă privind vulnerabilitățile critice Microsoft” (pattern) — **working translation:** “alert regarding critical Microsoft vulnerabilities.”  
**Nuance:** Romanian alerts often point to Microsoft’s own update cycle; the DNSC post may summarize and urge patching. **Always verify** the exact CVE list and severity in Microsoft security update guides linked from the original post.

**Example:** scam guidance around holidays — treat as **awareness** content; translation should preserve actionable advice (e.g., verify links, avoid urgent payment requests) without adding unverified tactics.

### 3) Extraction of entities, technologies, threat categories
- **Entities:** DNSC/CERT-RO (publisher), Microsoft and other vendors named in alerts, Romanian public/private sector audience (implied).  
- **Technologies/products:** Microsoft products (from alert titles), Linux, Node.js, VMware (mentioned in critical vuln alert titles in that snapshot).  
- **Threat categories:** **vulnerability management**, **phishing/scam awareness**, **general cyber hygiene** (weekly news).  
- **CVEs:** sometimes implied via “critical vulnerabilities” language; extract explicitly from original pages.

### 4) Comparison with other available reporting (in this dataset)
- DNSC items are RO-primary in this set. A Microsoft monthly/update topic may also appear via **CSIRT Italia** or **CERT-Bund** or global feeds in broader runs — **comparison opportunity:** same Microsoft cycle reported by different national sources; check whether each adds local guidance or only mirrors.  
- In the CEE-only run, direct duplicates of the same DNSC post titles were not listed under other sources; **no proven independent corroboration** beyond publisher authority.

### 5) Short English-language intelligence assessment
- **Assessment:** DNSC/CERT-RO provides actionable, Romanian-language alerts that are useful for regional defenders and for analysts tracking CEE publication cadence. The strongest near-term value in vulnerability alerts is driving **verification against vendor advisories and asset inventory mapping**.  
- **Confidence:** **Medium** that alerts were published as stated (authoritative national source); **Low–Medium** on operational severity/exploit status until confirmed via NVD/vendor/KEV or secondary technical analysis.  
- **Recommended analyst actions:** For each vuln alert, capture: original RO URL, linked vendor page, CVEs, affected versions, exploitation status (if stated), and whether EN mirrors exist (CSIRT Italia/CERT-EU etc.) to support bilingual reporting.

---

## Cross-source comparison (what this demo shows)

| Dimension | CSIRT.CZ (cs) | NKI (hu) | DNSC (ro) |
|----------|---------------|----------|-----------|
| Primary strength | Direct national warnings (e.g., social engineering) | Broad mix of incident/scam/vuln awareness (summaries) | Structured alerts + guidance, vuln + awareness |
| Common gap | Single-source in dataset; needs regional mirror check | High need to trace to primaries | Must link through to vendor CVE/advisories |
| Analyst effort | Translate nuance of warning text | Heavy verification (claims may be summarized) | Extract CVEs/products and localize guidance |

**Key takeaway:** Multilingual value is not “reading three languages” alone — it is **preserving meaning, separating publisher claims from primaries, and documenting what remains unverified**.

---

## Limitations (be explicit)
- This demo is based on **collected feed snapshots**, not a full manual archive review.  
- **Machine/analyst translation notes** here are illustrative; production use requires careful translation and, where possible, native review.  
- No private sources, no direct outreach, no scraping beyond public feeds as configured.  
- **Corroboration is limited** in the current dataset; adding second independent sources is a required next step for higher-confidence reporting.