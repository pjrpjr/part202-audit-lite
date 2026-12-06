# `part202-audit-lite` — 28 CFR Part 202 Passive `/ads.txt` & SSP `sellers.json` Auditor + 2026 U.S. 359-Domain Empirical Audit

[![CI](https://github.com/pjrpjr/part202-audit-lite/actions/workflows/ci.yml/badge.svg)](https://github.com/pjrpjr/part202-audit-lite/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/Release-v0.3.0-7c3aed.svg)](https://github.com/pjrpjr/part202-audit-lite/releases/tag/v0.3.0)
[![License: MIT](https://img.shields.io/badge/License-MIT-2ea4f.svg)](./LICENSE)
[![2026 Empirical Audit](https://img.shields.io/badge/2026%20U.S.%20Empirical%20Audit-359%20Domains%20%7C%20152%20Publishers-0ea5e9.svg)](https://pjrpjr.github.io/part202-audit-lite/)

> **Explore the Live Interactive Index & In-Browser Auditor (zero install, 100% client-side):**
> **[The 2026 U.S. 359-Domain Health, Finance, Auto & Publishing 28 CFR Part 202 Programmatic Audit Index -> `https://pjrpjr.github.io/part202-audit-lite/`](https://pjrpjr.github.io/part202-audit-lite/)**
> **[2026 Empirical Whitepaper (359 Live Domains, Pure-SVG Charts & Offline OpenSSL Ed25519 Proofs) -> `https://pjrpjr.github.io/part202-audit-lite/report-2026.html`](https://pjrpjr.github.io/part202-audit-lite/report-2026.html)**
> Search, filter, and export **152 active programmatic U.S. publishers** (filtered from 359 offline-verifiable Ed25519 certificates), inspect Corporate Parent Holding Company `/ads.txt` template rollups, paste any `/ads.txt` for instant client-side auditing, or calculate `28 CFR §202.206` rolling 12-month bulk thresholds.

> **Instant, passive, zero-dependency supply-chain audit for DOJ 28 CFR Part 202 (EO 14117).**
> Single-file Python 3 stdlib CLI · Zero pip dependencies · MIT licensed · Strictly factual & anti-defamation safe.

---

## 2026 U.S. 359-Domain Empirical Benchmark Findings (`v0.3.0`)

Captured passively on `2026-12-06 UTC` via direct U.S. read-only HTTP 200 `/ads.txt` and public SSP `/sellers.json` endpoints, backed by **359/359 offline-verifiable Ed25519 certificates** (`0` signature verification failures):

| Benchmark Metric | Observed 2026 Value |
|---|---|
| Unique U.S. Domains Scanned & Ed25519 Attested | **359** (`100% VERIFIED_ED25519`) |
| Active Programmatic Publishers (`/ads.txt` HTTP 200 & `>0` records) | **152** (`38,587` `/ads.txt` lines parsed: `15,432` `DIRECT` / `23,155` `RESELLER`) |
| Excluded Non-Programmatic / Blocked / Social-Link-Only Domains | **207** (strict anti-false-positive filter; excludes `45` homepage social-profile links across `16` non-programmatic domains such as `lendingtree.com`, `moneygeek.com`, `policygenius.com`, `seekingalpha.com`, `thepointsguy.com`, `pbs.org`) |
| Publishers with Explicit `/ads.txt` `§202.209` Reference Lines | **20 / 152** (`13.2%`) — **23 total lines** (`1` `DIRECT`, `22` `RESELLER`) |
| Publishers Referencing Upstream SSPs with `§202.209` Partner Seats | **138 / 152** (`90.8%`) |
| Brands Sharing Exact Corporate Parent `/ads.txt` Templates | **49 brands** across **9 templates** (**20 multi-brand holding companies**) |

### Key Structural Finding: Shared Corporate `/ads.txt` Templates Multiply Diligence Scope

Programmatic ad-ops teams at major U.S. publishing conglomerates routinely deploy **byte- or line-identical `/ads.txt` templates** across dozens of sibling properties. As a result, a single `§202.209` reference authorization or upstream SSP `sellers.json` configuration repeats across entire corporate portfolios — meaning one holding-company remediation pass covers every sibling brand simultaneously:

| Corporate Parent Holding Company | Verified Brands | `/ads.txt` `§202.209` Hits | Max Upstream SSP Seats | Observed Shared Template / Hit Signature | Sample Verified Brands |
|---|---:|---|---:|---|---|
| **Red Ventures / RVO Health** | 7 | **4/7** (4 lines) | Up to **30** | 372-line shared template (4 sites) · L265 mintegral.com | `greatist.com`, `healthline.com`, `medicalnewstoday.com`, `psychcentral.com`, `bankrate.com` (+2 more) |
| **Internet Brands / WebMD (KKR)** | 4 | **4/4** (4 lines) | Up to **27** | 623-line shared template (4 sites) · L289 mintegral.com | `emedicinehealth.com`, `medicinenet.com`, `rxlist.com`, `webmd.com` |
| **Yahoo (Apollo)** | 3 | **1/3** (2 lines) | Up to **27** | L1240 mintegral.com (10043 RESELLER [CN]); L1364 bigo.sg (tf1ora1ldf RESELLER [CN]) | `aol.com`, `engadget.com`, `yahoo.com` |
| **Warner Bros. Discovery** | 2 | **1/2** (1 line) | Up to **33** | L383 mintegral.com (10043 RESELLER [CN]) | `cnn.com`, `bleacherreport.com` |
| **BuzzFeed, Inc.** | 2 | **1/2** (1 line) | Up to **27** | L948 mintegral.com (16124 RESELLER [CN]) | `huffpost.com`, `buzzfeed.com` |
| **Dotdash Meredith / People Inc. (IAC)** | 17 | **0/17** (0 lines) | Up to **15** | 386-line shared template (17 sites) | `allrecipes.com`, `bhg.com`, `eatingwell.com`, `foodandwine.com`, `health.com` (+12 more) |
| **Hearst Communications** | 13 | **0/13** (0 lines) | Up to **15** | 70-line shared template (11 sites); 223-line shared template (2 sites) | `bicycling.com`, `chron.com`, `cosmopolitan.com`, `delish.com`, `elle.com` (+8 more) |
| **Ziff Davis** | 9 | **0/9** (0 lines) | Up to **38** | 283-line shared template (2 sites) | `everydayhealth.com`, `babycenter.com`, `cnet.com`, `ign.com`, `lifehacker.com` (+4 more) |
| **Condé Nast (Advance Publications)** | 7 | **0/7** (0 lines) | Up to **33** | 49-line shared template (5 sites); 51-line shared template (2 sites) | `arstechnica.com`, `gq.com`, `newyorker.com`, `self.com`, `vanityfair.com` (+2 more) |
| **News Corp / Dow Jones** | 7 | **0/7** (0 lines) | Up to **38** | Distinct brand templates | `mansionglobal.com`, `barrons.com`, `realtor.com`, `wsj.com`, `marketwatch.com` (+2 more) |
| **Penske Media (PMC)** | 3 | **0/3** (0 lines) | Up to **15** | Distinct brand templates | `hollywoodreporter.com`, `rollingstone.com`, `variety.com` |
| **The Arena Group (Paradium.AI)** | 3 | **0/3** (0 lines) | Up to **15** | Distinct brand templates | `mensjournal.com`, `parade.com`, `thestreet.com` |
| **Cox Automotive** | 2 | **0/2** (0 lines) | Up to **38** | 27-line shared template (2 sites) | `autotrader.com`, `kbb.com` |
| **Zillow Group** | 2 | **0/2** (0 lines) | Up to **38** | Distinct brand templates | `trulia.com`, `zillow.com` |
| **Fox Corporation** | 2 | **0/2** (0 lines) | Up to **23** | Distinct brand templates | `foxbusiness.com`, `foxnews.com` |
| **NBCUniversal (Comcast)** | 2 | **0/2** (0 lines) | Up to **23** | Distinct brand templates | `cnbc.com`, `nbcnews.com` |
| **Axel Springer** | 2 | **0/2** (0 lines) | Up to **21** | Distinct brand templates | `businessinsider.com`, `politico.com` |
| **Francisco Partners** | 2 | **0/2** (0 lines) | Up to **15** | Distinct brand templates | `weather.com`, `myfitnesspal.com` |
| **Mansueto Ventures** | 2 | **0/2** (0 lines) | Up to **15** | Distinct brand templates | `fastcompany.com`, `inc.com` |
| **Vox Media** | 2 | **0/2** (0 lines) | Up to **15** | Distinct brand templates | `theverge.com`, `vox.com` |

### All 20 Verified Publishers with Observed `/ads.txt` `28 CFR §202.209` Reference Lines

| Publisher Domain | Corporate Parent | Vertical | `/ads.txt` Lines | Observed `/ads.txt` Reference Line(s) | Upstream SSP Seats | Verified Ed25519 Cert ID |
|---|---|---|---:|---|---:|---|
| `singlecare.com` | RxSense / SingleCare | Health | 762 | L224 `mintegral.com` (`10043` `RESELLER` [`CN`]); L444 `mintegral.com` (`10026` `RESELLER` [`CN`]); L605 `yandex.com` (`a90af27cf576c45e86984e256f43ed23` `DIRECT` [`RU`]) | **27** | `PART202_RADAR-C81C4F76E790` |
| `aol.com` | Yahoo (Apollo) | News & Publishing | 1,157 | L1240 `mintegral.com` (`10043` `RESELLER` [`CN`]); L1364 `bigo.sg` (`tf1ora1ldf` `RESELLER` [`CN`]) | **27** | `PART202_RADAR-17CFAFB13209` |
| `cnn.com` | Warner Bros. Discovery | News & Publishing | 860 | L383 `mintegral.com` (`10043` `RESELLER` [`CN`]) | **33** | `PART202_RADAR-696FF21FDB68` |
| `huffpost.com` | BuzzFeed, Inc. | News & Publishing | 2,513 | L948 `mintegral.com` (`16124` `RESELLER` [`CN`]) | **27** | `PART202_RADAR-9365E273D956` |
| `nationalreview.com` | National Review, Inc. | News & Publishing | 1,425 | L335 `mintegral.com` (`10043` `RESELLER` [`CN`]) | **27** | `PART202_RADAR-B83267874830` |
| `espn.com` | The Walt Disney Company | News & Publishing | 828 | L565 `mintegral.com` (`10003` `RESELLER` [`CN`]) | **27** | `PART202_RADAR-7277138268FD` |
| `fortune.com` | Fortune Media | Finance | 753 | L268 `mintegral.com` (`10043` `RESELLER` [`CN`]) | **27** | `PART202_RADAR-6297F15BDB3E` |
| `propublica.org` | ProPublica | News & Publishing | 703 | L34 `mintegral.com` (`10043` `RESELLER` [`CN`]) | **27** | `PART202_RADAR-8BDACBA6FB73` |
| `emedicinehealth.com` | Internet Brands / WebMD (KKR) | Health | 623 | L289 `mintegral.com` (`10026` `RESELLER` [`CN`]) | **27** | `PART202_RADAR-005EC8005DC4` |
| `medicinenet.com` | Internet Brands / WebMD (KKR) | Health | 623 | L289 `mintegral.com` (`10026` `RESELLER` [`CN`]) | **27** | `PART202_RADAR-4D970666451C` |
| `rxlist.com` | Internet Brands / WebMD (KKR) | Health | 623 | L289 `mintegral.com` (`10026` `RESELLER` [`CN`]) | **27** | `PART202_RADAR-8022E977E03E` |
| `webmd.com` | Internet Brands / WebMD (KKR) | Health | 623 | L289 `mintegral.com` (`10026` `RESELLER` [`CN`]) | **27** | `PART202_RADAR-ADC9BB5DAB8B` |
| `drugs.com` | Drugsite Trust | Health | 480 | L237 `mintegral.com` (`10003` `RESELLER` [`CN`]) | **27** | `PART202_RADAR-A5DC943803E4` |
| `reason.com` | Reason Foundation | News & Publishing | 438 | L308 `mintegral.com` (`10043` `RESELLER` [`CN`]) | **27** | `PART202_RADAR-4DC183B6EBF5` |
| `greatist.com` | Red Ventures / RVO Health | Health | 372 | L265 `mintegral.com` (`10003` `RESELLER` [`CN`]) | **27** | `PART202_RADAR-220FED74B094` |
| `healthline.com` | Red Ventures / RVO Health | Health | 372 | L265 `mintegral.com` (`10003` `RESELLER` [`CN`]) | **27** | `PART202_RADAR-0764A2658CBA` |
| `medicalnewstoday.com` | Red Ventures / RVO Health | Health | 372 | L265 `mintegral.com` (`10003` `RESELLER` [`CN`]) | **27** | `PART202_RADAR-1B958900C621` |
| `psychcentral.com` | Red Ventures / RVO Health | Health | 372 | L265 `mintegral.com` (`10003` `RESELLER` [`CN`]) | **27** | `PART202_RADAR-C0163A38B96E` |
| `barchart.com` | Barchart | Finance | 262 | L70 `mintegral.com` (`10043` `RESELLER` [`CN`]) | **27** | `PART202_RADAR-7A0E06342E45` |
| `patient.info` | Navigate Health | Health | 524 | L274 `bigo.sg` (`tef1q2vbni` `RESELLER` [`CN`]) | **15** | `PART202_RADAR-3FA2E66C4A50` |

> **Notable High-Exposure Upstream SSP `sellers.json` Observations (`0` direct `/ads.txt` hits, `>=30` upstream SSP partner seats):**
> `bloomberg.com` (40 seats), `everydayhealth.com` (38 seats), `mansionglobal.com` (38 seats), `nytimes.com` (38 seats), `autotrader.com` (38 seats), `kbb.com` (38 seats), `accuweather.com` (38 seats), `upmc.com` (38 seats), `zillow.com` (38 seats), `trulia.com` (38 seats). Browse and export all **152** verified publishers interactively at **[pjrpjr.github.io/part202-audit-lite](https://pjrpjr.github.io/part202-audit-lite/)**.

---

## Why Programmatic Ad Stacks Are Now a General Counsel Risk

Under the DOJ's Bulk Sensitive Personal Data Final Rule (**28 CFR Part 202**, implementing Executive Order 14117), routine programmatic advertising authorizations and third-party ad-exchange paths can trigger strict **§202.1001** due-diligence, contractual non-onward-transfer, and **§202.1101** 10-year recordkeeping obligations.

Four regulatory mechanics turned ad-ops files (`/ads.txt` and upstream SSP `sellers.json`) into board-level risk:

| Covered Sensitive Personal Data Category | Rolling 12-Month Bulk Threshold (`28 CFR §202.206`) | Hashing / Anonymization Exempt? | End-User CMP / Cookie Consent Exempt? |
|---|---|---|---|
| **Personal Identifiers** (cookie IDs, MAIDs, IP/device pairs, emails) | **100,000** U.S. persons (`§202.206(e)`) | **NO** (`§202.205`, `§202.249`) | **NO** |
| **Personal Health Data** | **10,000** U.S. persons (`§202.206(f)`) | **NO** | **NO** |
| **Personal Financial Data** | **10,000** U.S. persons (`§202.206(g)`) | **NO** | **NO** |
| **Precise Geolocation** (`<= 1,000m` radius) | **1,000** U.S. devices (`§202.206(d)`) | **NO** | **NO** |
| **Biometric Identifiers / Human Genomic Data** | **1,000** / **100** U.S. persons (`§202.206(a)-(b)`) | **NO** | **NO** |

- **Hashing does NOT exempt**: SHA-256 hashed emails, pseudonymized identity tokens, and encrypted identifiers remain subject to rolling 12-month bulk thresholds (`28 CFR §202.205`, `§202.249`).
- **Consent banners do NOT exempt**: Standard CCPA/GDPR cookie banners and CMP opt-in clicks do not exempt a covered data transaction under 28 CFR Part 202.
- **50% Ownership & Indirect Intermediaries**: Entities 50%+ owned directly or indirectly by covered persons (`§202.211`) — including legacy `RESELLER` seats in `/ads.txt` or intermediary partners inside upstream SSP `sellers.json` tables — require structured `§202.1001` verification.

`part202-audit-lite` gives privacy engineers, ad-ops teams, and legal counsel a **10-second passive baseline** over public `/ads.txt` and SSP `sellers.json` declarations before escalating to privileged forensic review.

---

## 10-Second Quickstart

No `pip install`. No API keys. Runs on any Python 3.10+ machine.

### Option A: Zero-Network CI / Demo Test (`--offline-fixture`)

```bash
python3 part202_audit.py \
  --offline-fixture examples/sample_ads.txt \
  --sellers-fixture applovin.com=examples/sample_sellers_applovin.json
```

Exact output:

```markdown
# 28 CFR Part 202 Passive Supply-Chain Audit — `example-health-media.test`

- **Audited (UTC)**: `2026-12-06T12:50:52Z` · **Mode**: `offline_fixture`
- **Suggested Review Tier**: `PRIORITY_COUNSEL_REVIEW`
- **`/ads.txt` Source**: `offline://sample_ads.txt` (HTTP `200`)

## 1. Executive Summary
| Metric | Observed Value |
|---|---|
| `/ads.txt` Total Records | **12** (9 DIRECT / 3 RESELLER / 12 exchanges) |
| `/ads.txt` Reference-Registry Hits (DIRECT) | **2** |
| `/ads.txt` Reference-Registry Hits (RESELLER) | **2** |
| SSP `sellers.json` Tables Checked | **1** (2 reference-entity seller seats) |
| 12-Month Bulk Thresholds (§202.206) | **100k IDs / 10k Health / 10k Financial / 1k Precise Geo** |
| Hashing / Anonymization / CMP Consent Exempt | **NO (Non-Exempt under §202.205 / §202.249)** |

### Objective Basis
- Observed 2 DIRECT /ads.txt authorization(s) pointing to exchange domains linked in public filings to 28 CFR §202.209 jurisdictions.
- Observed 2 RESELLER /ads.txt authorization(s) pointing to exchange domains linked in public filings to 28 CFR §202.209 jurisdictions.
- Observed 2 reference-entity seller/intermediary entry/entries inside referenced SSP sellers.json registries (onward-transfer diligence scope).

## 2. `/ads.txt` Reference-Registry Observations (28 CFR §202.209 Jurisdictions)
| Line | Exchange Domain | Relationship | Publisher Seat ID | Reference Entity | Jurisdiction | Public Filing / Disclosure Basis |
|---|---|---|---|---|---|---|
| 19 | `mintegral.com` | `DIRECT` | `pub-demo-4421` | Mintegral / Mobvista | `CN` | HKEX 1860.HK annual filings (Mobvista Inc.) and public SSP sellers.json registries (including AppLovin/PubMatic/OpenX/Magnite partner tables) |
| 20 | `pangle-global.com` | `RESELLER` | `seat-demo-9902` | TikTok / ByteDance / Pangle | `CN` | Public corporate disclosures, TikTok Legal/Privacy documentation, and IAB Tech Lab sellers.json public registries |
| 21 | `tiktok.com` | `DIRECT` | `tt-demo-3184` | TikTok / ByteDance / Pangle | `CN` | Public corporate disclosures, TikTok Legal/Privacy documentation, and IAB Tech Lab sellers.json public registries |
| 22 | `yandex.ru` | `RESELLER` | `yx-demo-5501` | Yandex / Yandex Metrica | `RU` | Public corporate filings and IAB ads.txt / sellers.json registries (RU under 28 CFR §202.209) |

## 3. SSP `sellers.json` Cross-Reference
| SSP Domain | HTTP | Total Sellers | Confidential | Intermediaries | Publisher Seats Matched | Reference-Entity Ecosystem Seats |
|---|---|---|---|---|---|---|
| `applovin.com` | 200 | 4 | 1 | 3 | 1 | **2** |

**Sample reference-entity listings in `applovin.com/sellers.json`:**
- `seller_id=partner-demo-201` · Mintegral International Limited (`mintegral.com`) [INTERMEDIARY] -> Mintegral / Mobvista [`CN`]
- `seller_id=partner-demo-202` · Bigo Technology Pte. Ltd. (`bigo.sg`) [BOTH] -> Bigo Ads / JOYY [`CN`]
```

### Option B: Live Passive Audit of Any Domain

```bash
# Audit /ads.txt and top 3 prioritized SSP sellers.json tables, writing JSON + Markdown reports
python3 part202_audit.py example.com --out-dir ./audit_out

# Ultra-fast /ads.txt-only pass with structured JSON output
python3 part202_audit.py example.com --no-sellers-json --json

# Plug in external Kharon / Sayari / internal 50%-rule entity JSON tables
python3 part202_audit.py example.com --external-registry ./kharon_entities.json --out-dir ./audit_out
```

---

## CLI Reference

| Flag | Description |
|---|---|
| `domain` | Target publisher domain for live passive `/ads.txt` + SSP `sellers.json` inspection |
| `--offline-fixture <path>` | Audit a local `/ads.txt` file or JSON bundle with zero network access (CI/CD ready) |
| `--sellers-fixture <ssp>=<path>` | Attach offline SSP `sellers.json` fixture(s) for zero-network cross-referencing (repeatable) |
| `--external-registry <path>` | Load pluggable Kharon, Sayari, or custom JSON reference entity tables |
| `--format md\|json\|both` | Stdout format (`md` default; `--json` shorthand also supported) |
| `--out-dir <dir>` | Persist both `audit_report.json` and `audit_report.md` |
| `--max-ssp-lookups <N>` | Maximum prioritized SSP `sellers.json` endpoints to fetch live (default: `3`) |
| `--no-sellers-json` | Inspect `/ads.txt` only (skip SSP `sellers.json` fetches) |

---

## Strictly Objective Legal Disclaimer

> **Objective Technical Observation Only — Not Legal Advice.**
> `part202-audit-lite` performs strictly passive, read-only parsing of publicly accessible IAB Tech Lab `/ads.txt` and SSP `/sellers.json` files cross-referenced against publicly verifiable corporate filings (such as SEC Form 20-F and HKEX annual reports) associated with `28 CFR §202.209` jurisdictions.
>
> A match in this report **does not** establish legal covered-person status, 50%+ beneficial ownership, actual transmission of U.S. sensitive personal data, threshold exceedance, or regulatory non-compliance. Every generated Markdown, HTML, and JSON output passes an automated wording guardrail to remain strictly factual and non-accusatory. All legal interpretations and `28 CFR §202.1001` determinations must be performed by qualified legal counsel.

---

## Run Standalone Tests

```bash
python3 -W error::ResourceWarning -m unittest test_standalone.py -v
```

---

## Enterprise Privileged Kovel Full Edition (For General Counsel & Privacy Teams)

`part202-audit-lite` inspects **public supply-chain declarations** (`/ads.txt` & `sellers.json`). It does **not** trace live client-side `301/302/307` cookie-sync redirect chains, inspect hashed-email/MAID/lat-lon query parameters, generate cryptographically signed 10-year audit records, or remediate active tags without breaking ad revenue.

For U.S. publishers, health/fintech platforms, and enterprise legal teams requiring defensible **28 CFR Part 202** governance under **Kovel attorney-client privilege**, our **Enterprise Privileged Kovel Full Edition** delivers:

1. **Live Multi-Hop `301/302/307` Cookie-Sync & Payload Forensics**: Captures live external scripts, redirect chains, `Set-Cookie` sync headers, MAIDs, SHA-256/MD5 hashed emails, and precise geolocation (`lat`/`lon`) parameters across your web/app properties.
2. **Ed25519 Cryptographically Signed 10-Year `§202.1101` Chain-of-Custody**: Tamper-evident forensic dossiers signed with offline-verifiable OpenSSL Ed25519 keys for your mandatory 10-year compliance ledger (`28 CFR §202.1101`).
3. **Lossless Server-Side GTM (`sGTM`) Sanitizer Container**: Importable `sGTM` JSON container that strips MAIDs, precise geolocation coordinates, and plaintext/hashed emails prior to third-party egress **while preserving revenue & attribution parameters** (`gclid`, `fbclid`, `utm_*`, `transaction_id`, `value`, `currency`).
4. **Automated `28 CFR §202.1001` Written Vendor Compliance Affidavit Generator**: Ready-to-send written due-diligence & non-onward-transfer certification packets mapped to every observed SSP and counterparty across your entire holding-company portfolio.

**Request a privileged outside-counsel briefing or Kovel technical scoping call:**
- Submit a structured 30-second inquiry via our [Privileged Kovel Briefing Form](https://github.com/pjrpjr/part202-audit-lite/issues/new?template=kovel-privileged-briefing.yml) (or [github.com/pjrpjr/part202-audit-lite/issues](https://github.com/pjrpjr/part202-audit-lite/issues), tag: `kovel-enterprise-inquiry`), or reach out via [@pjrpjr](https://github.com/pjrpjr).
- Privacy law firms & outside counsel: white-label Kovel forensic engineering engagements available under direct counsel retention.

---

## License

MIT License — see [LICENSE](./LICENSE).
