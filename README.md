# `part202-audit-lite` — Passive 28 CFR Part 202 `/ads.txt` & SSP `sellers.json` Supply-Chain Exposure Auditor

[![CI](https://github.com/pjrpjr/part202-audit-lite/actions/workflows/ci.yml/badge.svg)](https://github.com/pjrpjr/part202-audit-lite/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-2ea44f.svg)](./LICENSE)
[![Live Auditor](https://img.shields.io/badge/Live%20Auditor%20%26%202026%20Index-pjrpjr.github.io%2Fpart202--audit--lite-0ea5e9.svg)](https://pjrpjr.github.io/part202-audit-lite/)

> **Try it now in your browser (zero install, 100% client-side):**
> **[Live Interactive Auditor & 2026 Benchmark Explorer -> `https://pjrpjr.github.io/part202-audit-lite/`](https://pjrpjr.github.io/part202-audit-lite/)** — Paste any `/ads.txt` for instant passive auditing, calculate `28 CFR §202.206` rolling 12-month bulk thresholds, and explore our verified 2026 U.S. Publisher Supply-Chain Observation Index.

> **Instant, passive, zero-dependency supply-chain audit for DOJ 28 CFR Part 202 (EO 14117).**
> Single-file Python 3 stdlib CLI · Zero pip dependencies · MIT licensed · Strictly factual & anti-defamation safe.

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
> A match in this report **does not** establish legal covered-person status, 50%+ beneficial ownership, actual transmission of U.S. sensitive personal data, threshold exceedance, or regulatory non-compliance. Every generated Markdown and JSON output passes an automated wording guardrail to remain strictly factual and non-accusatory. All legal interpretations and `28 CFR §202.1001` determinations must be performed by qualified legal counsel.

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
4. **Automated `28 CFR §202.1001` Written Vendor Compliance Affidavit Generator**: Ready-to-send written due-diligence & non-onward-transfer certification packets mapped to every observed SSP and counterparty.

**Request a privileged outside-counsel briefing or Kovel technical scoping call:**
- Open an inquiry at [github.com/pjrpjr/part202-audit-lite/issues](https://github.com/pjrpjr/part202-audit-lite/issues) (tag: `kovel-enterprise-inquiry`), or reach out via the GitHub profile contact at [@pjrpjr](https://github.com/pjrpjr).
- Privacy law firms & outside counsel: white-label Kovel forensic engineering engagements available under direct counsel retention.

---

## License

MIT License — see [LICENSE](./LICENSE).
