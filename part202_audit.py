#!/usr/bin/env python3
"""part202-audit-lite — Passive 28 CFR Part 202 /ads.txt & SSP sellers.json Exposure Auditor.

Zero external dependencies (Python 3.10+ standard library only). Copy this single file
anywhere and run passive read-only public supply-chain audits or zero-network CI checks.

Design principles:
  1. 100% passive, read-only public HTTP GETs (`/ads.txt` and public SSP `/sellers.json`).
  2. Strict factual objectivity (anti-defamation safe): every registry entry cites publicly
     verifiable corporate filings (SEC Form 20-F, HKEX annual reports), DNS records, or IAB
     Tech Lab disclosures, and expressly disclaims any legal determination of non-compliance.
  3. Accurate 28 CFR §202.205 / §202.206 rolling 12-month bulk threshold reference
     (100,000 U.S. personal identifiers / 10,000 personal health / 10,000 personal financial /
     1,000 precise geolocation devices), explicitly documenting that hashing, anonymization,
     encryption, and end-user CMP consent do NOT exempt covered transactions.
  4. Built-in `--offline-fixture` support for instant zero-network CI/CD testing and
     `--external-registry` support for pluggable Kharon, Sayari, or custom JSON feeds.

License: MIT (see LICENSE)
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import datetime as dt
import gzip
import json
from pathlib import Path
import re
import ssl
import sys
from typing import Any, Iterable, Mapping, Sequence
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlparse
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener

__version__ = "1.0.0"

USER_AGENT = f"part202-audit-lite/{__version__} (+https://github.com/part202-audit-lite; passive-iab-audit)"

_SAFE_DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)

# 28 CFR §202.209 Countries of Concern
COUNTRIES_OF_CONCERN: dict[str, str] = {
    "CN": "People's Republic of China (including Hong Kong SAR and Macau SAR)",
    "HK": "Hong Kong SAR (covered with PRC under 28 CFR §202.209(a))",
    "MO": "Macau SAR (covered with PRC under 28 CFR §202.209(a))",
    "CU": "Republic of Cuba",
    "IR": "Islamic Republic of Iran",
    "KP": "Democratic People's Republic of Korea",
    "RU": "Russian Federation",
    "VE": "Bolivarian Republic of Venezuela",
}

# 28 CFR §202.205 / §202.206 Rolling 12-Month Bulk Thresholds
PART202_BULK_THRESHOLDS: dict[str, int] = {
    "personal_identifiers_12m": 100_000,       # §202.206(e) / §202.241 (U.S. persons)
    "personal_health_data_12m": 10_000,        # §202.206(f) (U.S. persons)
    "personal_financial_data_12m": 10_000,     # §202.206(g) (U.S. persons)
    "precise_geolocation_devices_12m": 1_000,  # §202.206(d) / §202.242 (U.S. devices, <=1,000m)
    "biometric_identifiers_12m": 1_000,        # §202.206(b) (U.S. persons)
    "human_genomic_data_12m": 100,             # §202.206(a) (U.S. persons)
}

PART202_NON_EXEMPTIONS: dict[str, Any] = {
    "rolling_window_months": 12,
    "hashing_exempt": False,
    "anonymization_exempt": False,
    "encryption_exempt": False,
    "consent_exempt": False,
    "fifty_percent_ownership_rule": True,
    "hashing_note": (
        "Under 28 CFR §202.205 and §202.249, hashing, pseudonymization, anonymization, or "
        "encryption does not exempt covered personal identifiers, health/financial data, or "
        "precise geolocation data from Part 202 bulk thresholds."
    ),
    "consent_note": (
        "Under 28 CFR Part 202, end-user privacy notices, cookie banners, or CMP "
        "opt-in consent do not exempt a covered data transaction from Subpart C/D/J obligations."
    ),
}

# Strictly enforced anti-defamation lexicon: generated reports MUST NOT assert
# subjective legal guilt, criminality, or legal conclusions of non-compliance.
FORBIDDEN_ACCUSATORY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\billegal(?:ly)?\b", re.IGNORECASE),
    re.compile(r"\bunlawful(?:ly)?\b", re.IGNORECASE),
    re.compile(r"\bguilty\b", re.IGNORECASE),
    re.compile(r"\bcriminal(?:ly)?\b", re.IGNORECASE),
    re.compile(r"\bviolates?\s+the\s+law\b", re.IGNORECASE),
    re.compile(r"\bin\s+violation\s+of\b", re.IGNORECASE),
    re.compile(r"\bbreaks?\s+the\s+law\b", re.IGNORECASE),
    re.compile(r"\bspyware\b", re.IGNORECASE),
    re.compile(r"\bespionage\b", re.IGNORECASE),
    re.compile(r"\bmalicious(?:ly)?\b", re.IGNORECASE),
    re.compile(r"\bfraudulent(?:ly)?\b", re.IGNORECASE),
    re.compile(r"\bculpable\b", re.IGNORECASE),
)

OBJECTIVE_DISCLAIMER = (
    "Objective technical observation only. This output documents publicly accessible "
    "IAB Tech Lab /ads.txt and SSP sellers.json records cross-referenced against publicly "
    "verifiable corporate filings under 28 CFR §202.209 jurisdictions. It does not constitute "
    "legal advice and makes no determination regarding covered-person status, ownership "
    "percentages, data-transfer volumes, or regulatory compliance. Consult qualified legal "
    "counsel for 28 CFR §202.1001 due diligence."
)


def _utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def validate_objective_wording(text: str) -> tuple[bool, list[str]]:
    """Verify report text contains zero subjective/accusatory defamation triggers."""
    hits: list[str] = []
    for pat in FORBIDDEN_ACCUSATORY_PATTERNS:
        for m in pat.finditer(text):
            hits.append(m.group(0))
    return len(hits) == 0, hits


def normalize_host(raw: str) -> str:
    """Normalize a hostname while preserving all subdomains."""
    val = (raw or "").strip().lower()
    if not val:
        return ""
    if "://" in val:
        val = urlparse(val).hostname or ""
    else:
        val = val.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if "@" in val:
            val = val.rsplit("@", 1)[-1]
        if ":" in val:
            val = val.split(":", 1)[0]
    return val.strip(".")


def normalize_domain(raw: str) -> str:
    """Normalize a hostname or URL into a clean lowercase DNS domain (strips leading www.)."""
    val = normalize_host(raw)
    if val.startswith("www.") and val.count(".") >= 2:
        return val[4:]
    return val


def validate_domain(domain: str) -> str:
    cleaned = normalize_domain(domain)
    if not cleaned or not _SAFE_DOMAIN_RE.match(cleaned):
        raise ValueError(f"Invalid domain hostname: {domain!r}")
    return cleaned


@dataclass(frozen=True)
class EntityRecord:
    """Objective reference record grounded in publicly verifiable corporate disclosures."""

    entity_id: str
    entity_name: str
    parent_group: str
    jurisdiction: str
    country_of_concern: bool
    domains: tuple[str, ...]
    aliases: tuple[str, ...]
    public_source: str
    category: str = "adtech_analytics"
    registry_provider: str = "builtin_public_filings"
    seller_ids: tuple[str, ...] = ()
    due_diligence_note: str = (
        "Public filings associate this domain or corporate group with a 28 CFR §202.209 "
        "jurisdiction; counsel-directed 28 CFR §202.1001 ownership and onward-transfer "
        "attestation is recommended."
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "entity_id": self.entity_id,
            "entity_name": self.entity_name,
            "parent_group": self.parent_group,
            "jurisdiction": self.jurisdiction,
            "jurisdiction_label": COUNTRIES_OF_CONCERN.get(self.jurisdiction, self.jurisdiction),
            "country_of_concern": self.country_of_concern,
            "domains": list(self.domains),
            "aliases": list(self.aliases),
            "public_source": self.public_source,
            "category": self.category,
            "registry_provider": self.registry_provider,
            "seller_ids": list(self.seller_ids),
            "due_diligence_note": self.due_diligence_note,
        }


BUILTIN_ENTITY_RECORDS: tuple[EntityRecord, ...] = (
    EntityRecord(
        entity_id="bytedance_tiktok",
        entity_name="TikTok / ByteDance / Pangle",
        parent_group="ByteDance Ltd.",
        jurisdiction="CN",
        country_of_concern=True,
        domains=(
            "analytics.tiktok.com",
            "tiktokv.com",
            "tiktok.com",
            "tiktokcdn.com",
            "tiktokw.us",
            "byteoversea.com",
            "ibytedtos.com",
            "bytedance.com",
            "pangle-global.com",
            "pangleglobal.com",
            "snssdk.com",
            "musical.ly",
        ),
        aliases=("bytedance", "tiktok", "pangle", "byteoversea"),
        public_source=(
            "Public corporate disclosures, TikTok Legal/Privacy documentation, and "
            "IAB Tech Lab sellers.json public registries"
        ),
        category="pixel_sdk_ad_network",
        due_diligence_note=(
            "Observed domain is publicly associated with TikTok/ByteDance/Pangle. "
            "Verify entity structure, U.S. data-segregation governance, and written "
            "28 CFR §202.1001 non-onward-transfer attestations."
        ),
    ),
    EntityRecord(
        entity_id="tencent_wechat",
        entity_name="Tencent / WeChat",
        parent_group="Tencent Holdings Limited",
        jurisdiction="CN",
        country_of_concern=True,
        domains=(
            "qq.com",
            "wechat.com",
            "weixin.qq.com",
            "tencent.com",
            "gdt.qq.com",
            "gtimg.cn",
            "myqcloud.com",
            "tencentyun.com",
            "tenpay.com",
        ),
        aliases=("tencent", "wechat", "weixin", "tenpay"),
        public_source="HKEX 0700.HK annual filings (Tencent Holdings Limited) and public DNS records",
        category="pixel_sdk_cloud_social",
    ),
    EntityRecord(
        entity_id="alibaba_aliexpress",
        entity_name="Alibaba / AliExpress / Alimama / Umeng",
        parent_group="Alibaba Group Holding Limited",
        jurisdiction="CN",
        country_of_concern=True,
        domains=(
            "alibaba.com",
            "aliexpress.com",
            "alicdn.com",
            "mmstat.com",
            "tanx.com",
            "umeng.com",
            "aliyun.com",
            "alibabacloud.com",
            "taobao.com",
            "tmall.com",
            "alimama.com",
            "ucweb.com",
        ),
        aliases=("alibaba", "aliexpress", "alimama", "umeng", "taobao", "tmall", "ucweb"),
        public_source="SEC Form 20-F (Alibaba Group Holding Limited, NYSE: BABA) and IAB sellers.json listings",
        category="ad_exchange_ecommerce_analytics",
    ),
    EntityRecord(
        entity_id="pdd_temu",
        entity_name="Temu / PDD Holdings",
        parent_group="PDD Holdings Inc.",
        jurisdiction="CN",
        country_of_concern=True,
        domains=(
            "temu.com",
            "pinduoduo.com",
            "pddpic.com",
            "kwcdn.com",
            "yangkeduo.com",
        ),
        aliases=("pdd holdings", "pinduoduo", "temu", "whaleco"),
        public_source="SEC Form 20-F (PDD Holdings Inc., NASDAQ: PDD) public disclosures",
        category="ecommerce_ad_pixel",
    ),
    EntityRecord(
        entity_id="baidu",
        entity_name="Baidu / Baidu Tongji",
        parent_group="Baidu, Inc.",
        jurisdiction="CN",
        country_of_concern=True,
        domains=(
            "baidu.com",
            "hm.baidu.com",
            "bdstatic.com",
            "baidustatic.com",
            "cpro.baidu.com",
            "pos.baidu.com",
            "baidubce.com",
        ),
        aliases=("baidu",),
        public_source="SEC Form 20-F (Baidu, Inc., NASDAQ: BIDU) and public DNS records",
        category="analytics_ad_network",
    ),
    EntityRecord(
        entity_id="mintegral_mobvista",
        entity_name="Mintegral / Mobvista",
        parent_group="Mobvista Inc.",
        jurisdiction="CN",
        country_of_concern=True,
        domains=(
            "mintegral.com",
            "mintegral.net",
            "rayjump.com",
            "mobvista.com",
            "mindworks-creative.com",
        ),
        aliases=("mintegral", "mobvista", "rayjump"),
        public_source=(
            "HKEX 1860.HK annual filings (Mobvista Inc.) and public SSP sellers.json "
            "registries (including AppLovin/PubMatic/OpenX/Magnite partner tables)"
        ),
        category="ssp_mediation_partner",
    ),
    EntityRecord(
        entity_id="cheetah_mobile",
        entity_name="Cheetah Mobile",
        parent_group="Cheetah Mobile Inc.",
        jurisdiction="CN",
        country_of_concern=True,
        domains=(
            "cmcm.com",
            "cmcmcdn.com",
            "cheetahmobile.com",
            "ksmobile.com",
        ),
        aliases=("cheetah mobile", "cheetahmedia", "cmcm", "ksmobile"),
        public_source=(
            "SEC Form 20-F (Cheetah Mobile Inc., NYSE: CMCM) and public SSP "
            "sellers.json registries"
        ),
        category="ssp_mediation_partner",
    ),
    EntityRecord(
        entity_id="bigo_joyy",
        entity_name="Bigo Ads / JOYY",
        parent_group="JOYY Inc.",
        jurisdiction="CN",
        country_of_concern=True,
        domains=(
            "bigo.sg",
            "bigo.tv",
            "bigossp.com",
            "likee.video",
        ),
        aliases=("bigo technology", "bigo ads", "bigossp", "joyy"),
        public_source="SEC Form 20-F (JOYY Inc., NASDAQ: YY) and public SSP sellers.json partner registries",
        category="ssp_mediation_partner",
    ),
    EntityRecord(
        entity_id="kuaishou_kwai",
        entity_name="Kuaishou / Kwai",
        parent_group="Kuaishou Technology",
        jurisdiction="CN",
        country_of_concern=True,
        domains=(
            "kuaishou.com",
            "kwai.com",
            "kwaicdn.com",
            "kwai-pro.com",
        ),
        aliases=("kuaishou", "kwai"),
        public_source="HKEX 1024.HK annual filings (Kuaishou Technology) and public sellers.json listings",
        category="pixel_sdk_ad_network",
    ),
    EntityRecord(
        entity_id="shareit_group",
        entity_name="SHAREit / SmartAd",
        parent_group="SHAREit Group",
        jurisdiction="CN",
        country_of_concern=True,
        domains=(
            "ushareit.com",
            "shareit.com",
            "wshareit.com",
        ),
        aliases=("shareit", "ushareit"),
        public_source="Public corporate disclosures and IAB Tech Lab sellers.json partner listings",
        category="ssp_mediation_partner",
    ),
    EntityRecord(
        entity_id="huawei_petal",
        entity_name="Huawei / Petal Ads",
        parent_group="Huawei Investment & Holding Co., Ltd.",
        jurisdiction="CN",
        country_of_concern=True,
        domains=(
            "huawei.com",
            "hicloud.com",
            "petalads.com",
            "huaweicloud.com",
        ),
        aliases=("huawei", "petal ads", "aspiegel"),
        public_source="Huawei public annual reports and IAB Tech Lab sellers.json registries",
        category="ad_network_cloud",
    ),
    EntityRecord(
        entity_id="yandex_ru",
        entity_name="Yandex / Yandex Metrica",
        parent_group="Yandex LLC / MKPAO Yandex",
        jurisdiction="RU",
        country_of_concern=True,
        domains=(
            "yandex.ru",
            "yandex.com",
            "mc.yandex.ru",
            "yastatic.net",
            "an.yandex.ru",
            "yandex.net",
        ),
        aliases=("yandex",),
        public_source="Public corporate filings and IAB ads.txt / sellers.json registries (RU under 28 CFR §202.209)",
        category="analytics_ad_network",
    ),
    EntityRecord(
        entity_id="vk_mytarget",
        entity_name="VK / myTarget",
        parent_group="VK Company",
        jurisdiction="RU",
        country_of_concern=True,
        domains=(
            "vk.com",
            "mail.ru",
            "top-fwz1.mail.ru",
            "mytarget.com",
        ),
        aliases=("vk company", "mytarget", "mail.ru"),
        public_source="Public corporate filings (VK Company) and IAB sellers.json registries (RU under 28 CFR §202.209)",
        category="pixel_sdk_ad_network",
    ),
)

KNOWN_SSP_SELLERS_JSON: dict[str, dict[str, Any]] = {
    "applovin.com": {"url": "https://www.applovin.com/sellers.json", "priority": 100},
    "mintegral.com": {"url": "https://www.mintegral.com/sellers.json", "priority": 98},
    "pangle-global.com": {"url": "https://www.pangleglobal.com/sellers.json", "priority": 98},
    "teads.tv": {"url": "https://cdn.teads.tv/sellers.json", "priority": 95},
    "indexexchange.com": {"url": "https://www.indexexchange.com/sellers.json", "priority": 92},
    "triplelift.com": {"url": "https://triplelift.com/sellers.json", "priority": 90},
    "sharethrough.com": {"url": "https://www.sharethrough.com/sellers.json", "priority": 88},
    "sovrn.com": {"url": "https://www.sovrn.com/sellers.json", "priority": 86},
    "lijit.com": {"url": "https://www.sovrn.com/sellers.json", "priority": 85},
    "gumgum.com": {"url": "https://gumgum.com/sellers.json", "priority": 84},
    "33across.com": {"url": "https://www.33across.com/sellers.json", "priority": 82},
    "yieldmo.com": {"url": "https://www.yieldmo.com/sellers.json", "priority": 80},
    "criteo.com": {"url": "https://www.criteo.com/sellers.json", "priority": 78},
    "inmobi.com": {"url": "https://www.inmobi.com/sellers.json", "priority": 76},
    "unity3d.com": {"url": "https://unityads.unity3d.com/sellers.json", "priority": 76},
    "vungle.com": {"url": "https://vungle.com/sellers.json", "priority": 76},
    "pubmatic.com": {"url": "https://pubmatic.com/sellers.json", "priority": 75},
    "openx.com": {"url": "https://openx.com/sellers.json", "priority": 74},
    "rubiconproject.com": {"url": "https://rubiconproject.com/sellers.json", "priority": 72},
    "contextweb.com": {"url": "https://www.pulsepoint.com/sellers.json", "priority": 70},
    "smartadserver.com": {"url": "https://www.equativ.com/sellers.json", "priority": 68},
    "taboola.com": {"url": "https://www.taboola.com/sellers.json", "priority": 65},
    "outbrain.com": {"url": "https://www.outbrain.com/sellers.json", "priority": 64},
    "media.net": {"url": "https://www.media.net/sellers.json", "priority": 62},
    "appnexus.com": {"url": "https://adnxs.com/sellers.json", "priority": 60},
    "google.com": {"url": "https://storage.googleapis.com/adx-rtb-dictionaries/sellers.json", "priority": 20},
}


class EntityRegistry:
    """Lookup index for publicly documented 28 CFR §202.209 reference entities & external feeds."""

    def __init__(self, records: Iterable[EntityRecord] = BUILTIN_ENTITY_RECORDS) -> None:
        self._records: dict[str, EntityRecord] = {}
        self._domain_index: dict[str, str] = {}
        self._alias_patterns: list[tuple[re.Pattern[str], str]] = []
        self._seller_id_index: dict[str, str] = {}
        for rec in records:
            self.add_record(rec)

    def add_record(self, record: EntityRecord) -> None:
        existing = self._records.get(record.entity_id)
        if existing is not None:
            record = EntityRecord(
                entity_id=record.entity_id,
                entity_name=record.entity_name or existing.entity_name,
                parent_group=record.parent_group or existing.parent_group,
                jurisdiction=record.jurisdiction or existing.jurisdiction,
                country_of_concern=record.country_of_concern or existing.country_of_concern,
                domains=tuple(dict.fromkeys((*existing.domains, *record.domains))),
                aliases=tuple(dict.fromkeys((*existing.aliases, *record.aliases))),
                public_source=record.public_source or existing.public_source,
                category=record.category or existing.category,
                registry_provider=record.registry_provider or existing.registry_provider,
                seller_ids=tuple(dict.fromkeys((*existing.seller_ids, *record.seller_ids))),
                due_diligence_note=record.due_diligence_note or existing.due_diligence_note,
            )
        self._records[record.entity_id] = record
        for d in record.domains:
            norm = normalize_host(d)
            if norm:
                self._domain_index[norm] = record.entity_id
        for sid in record.seller_ids:
            key = str(sid).strip().lower()
            if key:
                self._seller_id_index[key] = record.entity_id
        self._rebuild_alias_patterns()

    def _rebuild_alias_patterns(self) -> None:
        patterns: list[tuple[re.Pattern[str], str]] = []
        for eid, rec in self._records.items():
            for alias in rec.aliases:
                cleaned = alias.strip()
                if len(cleaned) >= 3:
                    pat = re.compile(rf"(?<![a-z0-9]){re.escape(cleaned)}(?![a-z0-9])", re.IGNORECASE)
                    patterns.append((pat, eid))
        self._alias_patterns = patterns

    @property
    def records(self) -> list[EntityRecord]:
        return list(self._records.values())

    def match_domain(self, host_or_url: str) -> dict[str, Any] | None:
        host = normalize_host(host_or_url)
        if not host:
            return None
        parts = host.split(".")
        for i in range(len(parts) - 1):
            candidate = ".".join(parts[i:])
            eid = self._domain_index.get(candidate)
            if eid is not None:
                rec = self._records[eid]
                return {
                    "matched_on": "domain",
                    "matched_domain": candidate,
                    "observed_host": host,
                    **rec.to_dict(),
                }
        return None

    def match_entity_name(self, name: str) -> dict[str, Any] | None:
        val = (name or "").strip()
        if not val:
            return None
        for pat, eid in self._alias_patterns:
            m = pat.search(val)
            if m is not None:
                rec = self._records[eid]
                return {
                    "matched_on": "entity_name",
                    "matched_alias": m.group(0),
                    "observed_name": val,
                    **rec.to_dict(),
                }
        return None

    def match_seller_id(self, seller_id: str) -> dict[str, Any] | None:
        key = str(seller_id or "").strip().lower()
        if not key:
            return None
        eid = self._seller_id_index.get(key)
        if eid is None:
            return None
        rec = self._records[eid]
        return {
            "matched_on": "seller_id",
            "matched_seller_id": seller_id,
            **rec.to_dict(),
        }

    def load_external_json(
        self,
        source: str | Path | Mapping[str, Any] | list[Any],
        *,
        provider: str = "external_registry",
    ) -> int:
        """Import pluggable Kharon, Sayari, or generic Part 202 JSON entity tables."""
        raw: Any = json.loads(Path(source).read_text(encoding="utf-8")) if isinstance(source, (str, Path)) else source
        detected_provider = provider
        rows: list[dict[str, Any]] = []
        if isinstance(raw, list):
            rows = [dict(r) for r in raw if isinstance(r, Mapping)]
        elif isinstance(raw, Mapping):
            detected_provider = str(raw.get("provider") or raw.get("source") or provider)
            for key in ("entities", "records", "data", "items"):
                val = raw.get(key)
                if isinstance(val, list):
                    rows = [dict(r) for r in val if isinstance(r, Mapping)]
                    break
        else:
            raise ValueError("Unsupported external registry JSON payload type")

        imported = 0
        for idx, row in enumerate(rows):
            attrs = row.get("attributes") if isinstance(row.get("attributes"), Mapping) else {}
            entity_name = str(row.get("entity_name") or row.get("name") or row.get("label") or "").strip()
            if not entity_name:
                continue

            raw_id = str(row.get("entity_id") or row.get("id") or "").strip()
            if not raw_id:
                slug = re.sub(r"[^a-z0-9]+", "_", entity_name.lower()).strip("_")
                raw_id = f"{detected_provider.lower()}_{slug or idx}"

            jurisdiction = str(row.get("jurisdiction") or row.get("country_code") or row.get("country") or "").strip().upper()
            if not jurisdiction:
                countries = row.get("countries") or attrs.get("country") or []
                if isinstance(countries, list) and countries:
                    upper_codes = [str(c).strip().upper() for c in countries if str(c).strip()]
                    coc_codes = [c for c in upper_codes if c in COUNTRIES_OF_CONCERN]
                    jurisdiction = coc_codes[0] if coc_codes else upper_codes[0]

            coc_flag = row.get("country_of_concern")
            if coc_flag is None:
                coc_flag = bool(
                    jurisdiction in COUNTRIES_OF_CONCERN
                    or row.get("fifty_percent_rule")
                    or row.get("covered_person")
                )

            domains_raw: list[str] = []
            for candidate in (row.get("domains"), row.get("domain"), attrs.get("domain"), attrs.get("domains")):
                if isinstance(candidate, str) and candidate.strip():
                    domains_raw.append(candidate.strip())
                elif isinstance(candidate, list):
                    for item in candidate:
                        if isinstance(item, str) and item.strip():
                            domains_raw.append(item.strip())
                        elif isinstance(item, Mapping) and item.get("value"):
                            domains_raw.append(str(item["value"]).strip())
            domains = tuple(dict.fromkeys(normalize_host(d) for d in domains_raw if normalize_host(d)))

            aliases_raw: list[str] = [entity_name]
            for candidate in (row.get("aliases"), attrs.get("name"), attrs.get("alias")):
                if isinstance(candidate, list):
                    for item in candidate:
                        if isinstance(item, str) and item.strip():
                            aliases_raw.append(item.strip())
                        elif isinstance(item, Mapping) and item.get("value"):
                            aliases_raw.append(str(item["value"]).strip())
            aliases = tuple(dict.fromkeys(a.lower() for a in aliases_raw if len(a.strip()) >= 3))

            sids_raw = row.get("seller_ids") or attrs.get("seller_id") or []
            seller_ids = (
                tuple(dict.fromkeys(str(s).strip() for s in sids_raw if str(s).strip()))
                if isinstance(sids_raw, list)
                else ()
            )

            public_source = str(
                row.get("public_source")
                or row.get("source_citation")
                or row.get("source_url")
                or row.get("source")
                or f"External compliance feed ({detected_provider})"
            )
            parent_group = str(row.get("parent_group") or row.get("parent") or entity_name)

            self.add_record(
                EntityRecord(
                    entity_id=raw_id,
                    entity_name=entity_name,
                    parent_group=parent_group,
                    jurisdiction=jurisdiction or "UNSPECIFIED",
                    country_of_concern=bool(coc_flag),
                    domains=domains,
                    aliases=aliases,
                    public_source=public_source,
                    category=str(row.get("category") or "external_registry_entity"),
                    registry_provider=detected_provider,
                    seller_ids=seller_ids,
                    due_diligence_note=str(
                        row.get("due_diligence_note")
                        or (
                            f"External feed ({detected_provider}) links this entity to jurisdiction "
                            f"{jurisdiction or 'UNSPECIFIED'}; initiate counsel-directed 28 CFR §202.1001 review."
                        )
                    ),
                )
            )
            imported += 1
        return imported


def build_default_registry() -> EntityRegistry:
    return EntityRegistry(BUILTIN_ENTITY_RECORDS)


# ---------------------------------------------------------------------------
# IAB Tech Lab /ads.txt & /sellers.json Parsers
# ---------------------------------------------------------------------------


def parse_ads_txt(
    text: str,
    *,
    registry: EntityRegistry | None = None,
) -> dict[str, Any]:
    """Parse an IAB Tech Lab ads.txt v1.1 file and cross-reference registry domains."""
    reg = registry or build_default_registry()
    records: list[dict[str, Any]] = []
    variables: dict[str, list[str]] = {}
    malformed_lines: list[dict[str, Any]] = []
    registry_hits: list[dict[str, Any]] = []
    ssp_accounts: dict[str, list[dict[str, Any]]] = {}
    direct_count = 0
    reseller_count = 0

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if "=" in line and "," not in line.split("=", 1)[0]:
            k, v = line.split("=", 1)
            key = k.strip().upper()
            val = v.strip()
            if key and val:
                variables.setdefault(key, []).append(val)
            continue

        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 3:
            malformed_lines.append({"line": lineno, "raw": raw_line.strip()})
            continue

        exchange_domain = normalize_domain(parts[0])
        publisher_id = parts[1].strip()
        relationship = parts[2].strip().upper()
        cert_authority_id = parts[3].strip() if len(parts) >= 4 else ""

        if not exchange_domain or not publisher_id or relationship not in {"DIRECT", "RESELLER"}:
            malformed_lines.append({"line": lineno, "raw": raw_line.strip()})
            continue

        if relationship == "DIRECT":
            direct_count += 1
        else:
            reseller_count += 1

        rec = {
            "line": lineno,
            "exchange_domain": exchange_domain,
            "publisher_account_id": publisher_id,
            "relationship": relationship,
            "cert_authority_id": cert_authority_id,
        }
        records.append(rec)
        ssp_accounts.setdefault(exchange_domain, []).append(rec)

        hit = reg.match_domain(exchange_domain)
        if hit is not None and hit.get("country_of_concern"):
            registry_hits.append(
                {
                    "line": lineno,
                    "exchange_domain": exchange_domain,
                    "publisher_account_id": publisher_id,
                    "relationship": relationship,
                    "cert_authority_id": cert_authority_id,
                    "entity_id": hit["entity_id"],
                    "entity_name": hit["entity_name"],
                    "parent_group": hit["parent_group"],
                    "jurisdiction": hit["jurisdiction"],
                    "country_of_concern": hit["country_of_concern"],
                    "public_source": hit["public_source"],
                    "matched_domain": hit["matched_domain"],
                }
            )

    recommended_ssp_lookups: list[dict[str, Any]] = []
    for ssp_dom, accts in ssp_accounts.items():
        known = KNOWN_SSP_SELLERS_JSON.get(ssp_dom)
        if known is not None:
            recommended_ssp_lookups.append(
                {
                    "ssp_domain": ssp_dom,
                    "sellers_json_url": known["url"],
                    "priority": known["priority"],
                    "account_ids": sorted({a["publisher_account_id"] for a in accts}),
                }
            )
    recommended_ssp_lookups.sort(key=lambda x: (-x["priority"], x["ssp_domain"]))

    return {
        "total_records": len(records),
        "direct_count": direct_count,
        "reseller_count": reseller_count,
        "unique_exchanges": sorted(ssp_accounts.keys()),
        "variables": variables,
        "malformed_count": len(malformed_lines),
        "malformed_lines": malformed_lines[:20],
        "records": records,
        "registry_hits": registry_hits,
        "direct_registry_hits": [h for h in registry_hits if h["relationship"] == "DIRECT"],
        "reseller_registry_hits": [h for h in registry_hits if h["relationship"] == "RESELLER"],
        "recommended_ssp_lookups": recommended_ssp_lookups,
    }


def parse_sellers_json(
    raw: str | Mapping[str, Any],
    *,
    ssp_domain: str = "",
    publisher_seller_ids: Iterable[str] = (),
    registry: EntityRegistry | None = None,
) -> dict[str, Any]:
    """Parse an IAB Tech Lab sellers.json document and resolve reference-entity linkages."""
    reg = registry or build_default_registry()
    data: Mapping[str, Any]
    if isinstance(raw, str):
        data = json.loads(raw)
    elif isinstance(raw, Mapping):
        data = raw
    else:
        raise ValueError("sellers.json input must be a JSON string or mapping")

    sellers_raw = data.get("sellers")
    if not isinstance(sellers_raw, list):
        sellers_raw = []

    target_ids = {str(s).strip() for s in publisher_seller_ids if str(s).strip()}
    ssp_norm = normalize_domain(ssp_domain)

    publisher_seat_matches: list[dict[str, Any]] = []
    covered_ecosystem_sellers: list[dict[str, Any]] = []
    confidential_count = 0
    intermediary_count = 0
    seen_covered_keys: set[tuple[str, str]] = set()

    for entry in sellers_raw:
        if not isinstance(entry, Mapping):
            continue
        seller_id = str(entry.get("seller_id", "")).strip()
        name = str(entry.get("name", "") or "").strip()
        domain = normalize_host(str(entry.get("domain", "") or ""))
        seller_type = str(entry.get("seller_type", "UNKNOWN") or "UNKNOWN").strip().upper()
        is_confidential = bool(entry.get("is_confidential") in (1, True, "1", "true", "True"))
        is_passthrough = bool(entry.get("is_passthrough") in (1, True, "1", "true", "True"))

        if is_confidential:
            confidential_count += 1
        if seller_type in {"INTERMEDIARY", "BOTH"}:
            intermediary_count += 1

        match = (
            (reg.match_domain(domain) if domain else None)
            or (reg.match_entity_name(name) if name else None)
            or (reg.match_seller_id(seller_id) if seller_id else None)
        )

        if seller_id and seller_id in target_ids:
            publisher_seat_matches.append(
                {
                    "ssp_domain": ssp_norm,
                    "seller_id": seller_id,
                    "name": name,
                    "domain": domain,
                    "seller_type": seller_type,
                    "is_confidential": is_confidential,
                    "is_passthrough": is_passthrough,
                    "registry_match": match,
                }
            )

        if match is not None and match.get("country_of_concern"):
            dedup_key = (match["entity_id"], seller_id or domain or name.lower())
            if dedup_key not in seen_covered_keys:
                seen_covered_keys.add(dedup_key)
                covered_ecosystem_sellers.append(
                    {
                        "ssp_domain": ssp_norm,
                        "seller_id": seller_id,
                        "name": name,
                        "domain": domain,
                        "seller_type": seller_type,
                        "is_confidential": is_confidential,
                        "matched_on": match["matched_on"],
                        "entity_id": match["entity_id"],
                        "entity_name": match["entity_name"],
                        "jurisdiction": match["jurisdiction"],
                        "public_source": match["public_source"],
                    }
                )

    return {
        "ssp_domain": ssp_norm,
        "version": str(data.get("version") or ""),
        "contact_email": str(data.get("contact_email") or ""),
        "total_sellers": len(sellers_raw),
        "confidential_count": confidential_count,
        "intermediary_count": intermediary_count,
        "publisher_seat_matches": publisher_seat_matches,
        "covered_ecosystem_sellers": covered_ecosystem_sellers,
        "covered_ecosystem_count": len(covered_ecosystem_sellers),
    }


# ---------------------------------------------------------------------------
# Passive Stdlib HTTP Fetcher (Zero External Dependencies, Strict Socket Cleanup)
# ---------------------------------------------------------------------------


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _decode_http_body(raw_bytes: bytes, content_encoding: str | None) -> bytes:
    if content_encoding and "gzip" in content_encoding.lower():
        try:
            return gzip.decompress(raw_bytes)
        except Exception:
            return raw_bytes
    return raw_bytes


def _http_fetch(
    start_url: str,
    *,
    timeout: int = 15,
    max_hops: int = 5,
    max_bytes: int = 12_000_000,
) -> dict[str, Any]:
    """Perform a passive read-only HTTP GET following safe 3xx redirects with guaranteed socket cleanup."""
    ctx = ssl.create_default_context()
    opener = build_opener(_NoRedirectHandler(), HTTPSHandler(context=ctx))
    current = start_url
    visited: set[str] = set()

    for _ in range(max_hops):
        if current in visited:
            return {"url": current, "status": 0, "content_type": "", "body": b"", "truncated": False, "error": "redirect_loop"}
        visited.add(current)
        req = Request(
            current,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "text/plain,application/json,*/*;q=0.8",
                "Accept-Encoding": "gzip",
                "Connection": "close",
            },
            method="GET",
        )
        try:
            with opener.open(req, timeout=timeout) as resp:
                status = int(resp.getcode() or 200)
                hdrs = resp.headers
                loc = hdrs.get("Location") or ""
                ct = hdrs.get("Content-Type") or ""
                enc = hdrs.get("Content-Encoding") or ""
                if status in {301, 302, 303, 307, 308} and loc:
                    nxt = urljoin(current, loc)
                    if urlparse(nxt).scheme not in {"http", "https"}:
                        return {"url": current, "status": status, "content_type": ct, "body": b"", "truncated": False, "error": "non_http_redirect"}
                    current = nxt
                    continue
                raw = resp.read(max_bytes + 1)
                truncated = len(raw) > max_bytes
                body = _decode_http_body(raw[:max_bytes], enc)
                return {"url": current, "status": status, "content_type": ct, "body": body, "truncated": truncated, "error": ""}
        except HTTPError as err:
            try:
                status = int(err.code)
                hdrs = err.headers
                loc = (hdrs.get("Location") or "") if hdrs else ""
                ct = (hdrs.get("Content-Type") or "") if hdrs else ""
                if status in {301, 302, 303, 307, 308} and loc:
                    nxt = urljoin(current, loc)
                    if urlparse(nxt).scheme in {"http", "https"}:
                        current = nxt
                        continue
                return {"url": current, "status": status, "content_type": ct, "body": b"", "truncated": False, "error": f"HTTP {status}"}
            finally:
                err.close()
        except (URLError, TimeoutError, OSError, ValueError) as exc:
            return {"url": current, "status": 0, "content_type": "", "body": b"", "truncated": False, "error": f"{type(exc).__name__}: {exc}"}

    return {"url": current, "status": 0, "content_type": "", "body": b"", "truncated": False, "error": "max_redirects_exceeded"}


# ---------------------------------------------------------------------------
# Audit Engine & Objective Markdown / JSON Renderer
# ---------------------------------------------------------------------------


def _classify_review_tier(
    *,
    direct_ads_hits: int,
    reseller_ads_hits: int,
    sellers_json_hits: int,
) -> tuple[str, list[str]]:
    basis: list[str] = []
    if direct_ads_hits > 0:
        basis.append(
            f"Observed {direct_ads_hits} DIRECT /ads.txt authorization(s) pointing to exchange domains "
            "linked in public filings to 28 CFR §202.209 jurisdictions."
        )
    if reseller_ads_hits > 0:
        basis.append(
            f"Observed {reseller_ads_hits} RESELLER /ads.txt authorization(s) pointing to exchange domains "
            "linked in public filings to 28 CFR §202.209 jurisdictions."
        )
    if sellers_json_hits > 0:
        basis.append(
            f"Observed {sellers_json_hits} reference-entity seller/intermediary entry/entries inside "
            "referenced SSP sellers.json registries (onward-transfer diligence scope)."
        )
    if not basis:
        basis.append(
            "No built-in reference-registry matches were observed in the inspected /ads.txt or "
            "sampled SSP sellers.json files; periodic re-verification and live client-side "
            "302 cookie-sync inspection remain advisable."
        )

    if direct_ads_hits > 0:
        tier = "PRIORITY_COUNSEL_REVIEW"
    elif reseller_ads_hits > 0 or sellers_json_hits > 0:
        tier = "STANDARD_202_1001_ATTESTATION"
    else:
        tier = "BASELINE_MONITORING"
    return tier, basis


def audit_supply_chain(
    *,
    domain: str,
    ads_txt_text: str,
    ads_txt_url: str = "",
    ads_txt_status: int = 200,
    sellers_json_map: Mapping[str, Mapping[str, Any] | str] | None = None,
    sellers_fetch_errors: Sequence[Mapping[str, Any]] = (),
    registry: EntityRegistry | None = None,
    mode: str = "offline_fixture",
) -> dict[str, Any]:
    """Run deterministic, objective 28 CFR Part 202 supply-chain audit over ads.txt & sellers.json."""
    reg = registry or build_default_registry()
    parsed_ads = parse_ads_txt(ads_txt_text, registry=reg) if ads_txt_text else {
        "total_records": 0,
        "direct_count": 0,
        "reseller_count": 0,
        "unique_exchanges": [],
        "variables": {},
        "malformed_count": 0,
        "malformed_lines": [],
        "records": [],
        "registry_hits": [],
        "direct_registry_hits": [],
        "reseller_registry_hits": [],
        "recommended_ssp_lookups": [],
    }

    ssp_pub_ids: dict[str, set[str]] = {}
    for rec in parsed_ads["records"]:
        ssp_pub_ids.setdefault(rec["exchange_domain"], set()).add(rec["publisher_account_id"])

    sellers_summaries: list[dict[str, Any]] = []
    total_sellers_ref_hits = 0
    for ssp_dom, payload in (sellers_json_map or {}).items():
        ssp_norm = normalize_domain(ssp_dom)
        parsed_s = parse_sellers_json(
            payload,
            ssp_domain=ssp_norm,
            publisher_seller_ids=ssp_pub_ids.get(ssp_norm, ()),
            registry=reg,
        )
        total_sellers_ref_hits += parsed_s["covered_ecosystem_count"]
        sellers_summaries.append({"status": 200, "error": "", **parsed_s})

    for err_row in sellers_fetch_errors:
        sellers_summaries.append(
            {
                "ssp_domain": str(err_row.get("ssp_domain", "")),
                "url": str(err_row.get("url", "")),
                "status": int(err_row.get("status", 0)),
                "error": str(err_row.get("error", "fetch_failed")),
                "total_sellers": 0,
                "confidential_count": 0,
                "intermediary_count": 0,
                "publisher_seat_matches": [],
                "covered_ecosystem_sellers": [],
                "covered_ecosystem_count": 0,
            }
        )

    direct_hits = len(parsed_ads["direct_registry_hits"])
    reseller_hits = len(parsed_ads["reseller_registry_hits"])
    review_tier, basis = _classify_review_tier(
        direct_ads_hits=direct_hits,
        reseller_ads_hits=reseller_hits,
        sellers_json_hits=total_sellers_ref_hits,
    )

    report: dict[str, Any] = {
        "schema": "part202.audit_lite.v1",
        "tool_version": __version__,
        "audited_at_utc": _utc_now_iso(),
        "mode": mode,
        "domain": domain,
        "review_tier": review_tier,
        "objective_basis": basis,
        "ads_txt": {
            "url": ads_txt_url or f"https://{domain}/ads.txt",
            "status": ads_txt_status,
            "total_records": parsed_ads["total_records"],
            "direct_count": parsed_ads["direct_count"],
            "reseller_count": parsed_ads["reseller_count"],
            "unique_exchange_count": len(parsed_ads["unique_exchanges"]),
            "ownerdomain": parsed_ads["variables"].get("OWNERDOMAIN", []),
            "malformed_count": parsed_ads["malformed_count"],
            "direct_reference_hits_count": direct_hits,
            "reseller_reference_hits_count": reseller_hits,
            "registry_hits": parsed_ads["registry_hits"],
            "recommended_ssp_lookups": parsed_ads["recommended_ssp_lookups"][:10],
        },
        "sellers_json": {
            "ssps_checked": len(sellers_summaries),
            "total_reference_entity_seats": total_sellers_ref_hits,
            "results": [
                {
                    "ssp_domain": s["ssp_domain"],
                    "status": s.get("status", 0),
                    "error": s.get("error", ""),
                    "total_sellers": s.get("total_sellers", 0),
                    "confidential_count": s.get("confidential_count", 0),
                    "intermediary_count": s.get("intermediary_count", 0),
                    "publisher_seat_matches": s.get("publisher_seat_matches", []),
                    "covered_ecosystem_count": s.get("covered_ecosystem_count", 0),
                    "covered_ecosystem_sample": s.get("covered_ecosystem_sellers", [])[:15],
                }
                for s in sellers_summaries
            ],
        },
        "regulatory_reference": {
            "citation": "28 CFR Part 202 (EO 14117 Final Rule)",
            "rolling_window_months": 12,
            "bulk_thresholds": dict(PART202_BULK_THRESHOLDS),
            "non_exemptions": dict(PART202_NON_EXEMPTIONS),
            "countries_of_concern_202_209": dict(COUNTRIES_OF_CONCERN),
        },
        "disclaimer": OBJECTIVE_DISCLAIMER,
    }

    markdown = render_markdown_summary(report)
    ok_md, bad_md = validate_objective_wording(markdown)
    if not ok_md:
        raise ValueError(f"Objective wording guardrail failed on Markdown report: {bad_md}")
    ok_json, bad_json = validate_objective_wording(json.dumps(report, ensure_ascii=False))
    if not ok_json:
        raise ValueError(f"Objective wording guardrail failed on JSON report: {bad_json}")

    report["objective_wording_verified"] = True
    return {"report": report, "markdown": markdown}


def render_markdown_summary(report: Mapping[str, Any]) -> str:
    """Render an objective, strictly non-accusatory Markdown summary for GC & engineering teams."""
    ads = report["ads_txt"]
    sellers = report["sellers_json"]
    reg = report["regulatory_reference"]
    thr = reg["bulk_thresholds"]

    lines: list[str] = [
        f"# 28 CFR Part 202 Passive Supply-Chain Audit — `{report['domain']}`",
        "",
        f"- **Audited (UTC)**: `{report['audited_at_utc']}` · **Mode**: `{report['mode']}`",
        f"- **Suggested Review Tier**: `{report['review_tier']}`",
        f"- **`/ads.txt` Source**: `{ads['url']}` (HTTP `{ads['status']}`)",
        "",
        "## 1. Executive Summary",
        "| Metric | Observed Value |",
        "|---|---|",
        f"| `/ads.txt` Total Records | **{ads['total_records']}** ({ads['direct_count']} DIRECT / {ads['reseller_count']} RESELLER / {ads['unique_exchange_count']} exchanges) |",
        f"| `/ads.txt` Reference-Registry Hits (DIRECT) | **{ads['direct_reference_hits_count']}** |",
        f"| `/ads.txt` Reference-Registry Hits (RESELLER) | **{ads['reseller_reference_hits_count']}** |",
        f"| SSP `sellers.json` Tables Checked | **{sellers['ssps_checked']}** ({sellers['total_reference_entity_seats']} reference-entity seller seats) |",
        "| 12-Month Bulk Thresholds (§202.206) | **100k IDs / 10k Health / 10k Financial / 1k Precise Geo** |",
        "| Hashing / Anonymization / CMP Consent Exempt | **NO (Non-Exempt under §202.205 / §202.249)** |",
        "",
        "### Objective Basis",
    ]
    for b in report.get("objective_basis", []):
        lines.append(f"- {b}")

    lines.extend(["", "## 2. `/ads.txt` Reference-Registry Observations (28 CFR §202.209 Jurisdictions)"])
    hits = ads.get("registry_hits") or []
    if hits:
        lines.extend(
            [
                "| Line | Exchange Domain | Relationship | Publisher Seat ID | Reference Entity | Jurisdiction | Public Filing / Disclosure Basis |",
                "|---|---|---|---|---|---|---|",
            ]
        )
        for h in hits:
            lines.append(
                f"| {h['line']} | `{h['exchange_domain']}` | `{h['relationship']}` | "
                f"`{h['publisher_account_id']}` | {h['entity_name']} | `{h['jurisdiction']}` | {h['public_source']} |"
            )
    else:
        lines.append("- None observed against the active public reference registry.")

    lines.extend(["", "## 3. SSP `sellers.json` Cross-Reference"])
    s_rows = sellers.get("results") or []
    if s_rows:
        lines.extend(
            [
                "| SSP Domain | HTTP | Total Sellers | Confidential | Intermediaries | Publisher Seats Matched | Reference-Entity Ecosystem Seats |",
                "|---|---|---|---|---|---|---|",
            ]
        )
        for sr in s_rows:
            status_str = str(sr["status"]) if not sr.get("error") else f"{sr['status']} ({sr['error']})"
            lines.append(
                f"| `{sr['ssp_domain']}` | {status_str} | {sr['total_sellers']} | {sr['confidential_count']} | "
                f"{sr['intermediary_count']} | {len(sr.get('publisher_seat_matches', []))} | **{sr['covered_ecosystem_count']}** |"
            )
        for sr in s_rows:
            sample = sr.get("covered_ecosystem_sample") or []
            if sample:
                lines.append("")
                lines.append(f"**Sample reference-entity listings in `{sr['ssp_domain']}/sellers.json`:**")
                for item in sample[:8]:
                    lines.append(
                        f"- `seller_id={item['seller_id']}` · {item['name'] or 'unnamed'} "
                        f"(`{item['domain'] or 'no-domain'}`) [{item['seller_type']}] -> "
                        f"{item['entity_name']} [`{item['jurisdiction']}`]"
                    )
    else:
        lookups = ads.get("recommended_ssp_lookups") or []
        if lookups:
            ssp_list = ", ".join(f"`{x['ssp_domain']}`" for x in lookups[:6])
            lines.append(
                f"- No `sellers.json` files were inspected in this run. Prioritized SSPs referenced by `/ads.txt`: {ssp_list}."
            )
        else:
            lines.append("- No SSP `sellers.json` tables inspected.")

    lines.extend(
        [
            "",
            "## 4. 28 CFR Part 202 Bulk Thresholds & Non-Exemptions Reference",
            f"- **Personal Identifiers (§202.206(e))**: `{thr['personal_identifiers_12m']:,}` U.S. persons / rolling 12 months",
            f"- **Personal Health Data (§202.206(f))**: `{thr['personal_health_data_12m']:,}` U.S. persons / rolling 12 months",
            f"- **Personal Financial Data (§202.206(g))**: `{thr['personal_financial_data_12m']:,}` U.S. persons / rolling 12 months",
            f"- **Precise Geolocation <=1,000m (§202.206(d))**: `{thr['precise_geolocation_devices_12m']:,}` U.S. devices / rolling 12 months",
            f"- **Non-Exemption (Hashing/Anonymization)**: {PART202_NON_EXEMPTIONS['hashing_note']}",
            f"- **Non-Exemption (Consent/Banners)**: {PART202_NON_EXEMPTIONS['consent_note']}",
            "",
            "## 5. Strictly Objective Scope Disclaimer",
            f"> {report['disclaimer']}",
            "",
        ]
    )
    return "\n".join(lines)


def run_live_audit(
    domain: str,
    *,
    registry: EntityRegistry,
    timeout: int = 15,
    max_ssp_lookups: int = 3,
    skip_sellers_json: bool = False,
) -> dict[str, Any]:
    """Passively fetch a domain's /ads.txt and top prioritized SSP /sellers.json files."""
    clean_domain = validate_domain(domain)
    ads_text = ""
    ads_url = f"https://{clean_domain}/ads.txt"
    ads_status = 0

    for candidate in (f"https://{clean_domain}/ads.txt", f"https://www.{clean_domain}/ads.txt"):
        resp = _http_fetch(candidate, timeout=timeout, max_hops=5, max_bytes=1_500_000)
        ads_status = resp["status"]
        ct = (resp.get("content_type") or "").lower()
        decoded = resp["body"].decode("utf-8", errors="replace")
        if ads_status == 200 and "text/html" not in ct and "," in decoded:
            ads_text = decoded
            ads_url = resp["url"]
            break

    parsed_preview = parse_ads_txt(ads_text, registry=registry) if ads_text else {"recommended_ssp_lookups": []}
    sellers_map: dict[str, Any] = {}
    sellers_errors: list[dict[str, Any]] = []

    if not skip_sellers_json and max_ssp_lookups > 0:
        for lookup in parsed_preview.get("recommended_ssp_lookups", [])[:max_ssp_lookups]:
            ssp_dom = lookup["ssp_domain"]
            s_url = lookup["sellers_json_url"]
            s_resp = _http_fetch(s_url, timeout=min(timeout, 12), max_hops=5, max_bytes=15_000_000)
            if s_resp["status"] == 200 and s_resp["body"] and not s_resp["truncated"]:
                try:
                    sellers_map[ssp_dom] = json.loads(s_resp["body"].decode("utf-8", errors="replace"))
                    continue
                except Exception as exc:
                    sellers_errors.append({"ssp_domain": ssp_dom, "url": s_url, "status": 200, "error": f"json_error: {exc}"})
                    continue
            sellers_errors.append(
                {
                    "ssp_domain": ssp_dom,
                    "url": s_url,
                    "status": s_resp["status"],
                    "error": "truncated_oversize" if s_resp["truncated"] else (s_resp["error"] or "fetch_failed"),
                }
            )

    return audit_supply_chain(
        domain=clean_domain,
        ads_txt_text=ads_text,
        ads_txt_url=ads_url,
        ads_txt_status=ads_status,
        sellers_json_map=sellers_map,
        sellers_fetch_errors=sellers_errors,
        registry=registry,
        mode="live_passive_http",
    )


def run_offline_fixture_audit(
    fixture_path: Path,
    *,
    sellers_fixtures: Sequence[str] = (),
    domain_override: str = "",
    registry: EntityRegistry,
) -> dict[str, Any]:
    """Run zero-network audit against a local ads.txt file or JSON fixture bundle."""
    raw_text = fixture_path.read_text(encoding="utf-8")
    sellers_map: dict[str, Any] = {}
    domain = domain_override.strip()

    if fixture_path.suffix.lower() == ".json":
        obj = json.loads(raw_text)
        domain = domain or str(obj.get("domain") or "offline-fixture.example")
        ads_text = str(obj.get("ads_txt") or "")
        if isinstance(obj.get("sellers_json"), Mapping):
            for ssp_dom, payload in obj["sellers_json"].items():
                sellers_map[str(ssp_dom)] = payload
        ads_url = f"offline://{fixture_path.name}"
    else:
        ads_text = raw_text
        if not domain:
            parsed_tmp = parse_ads_txt(ads_text, registry=registry)
            owners = parsed_tmp["variables"].get("OWNERDOMAIN") or []
            domain = normalize_domain(owners[0]) if owners else "offline-fixture.example"
        ads_url = f"offline://{fixture_path.name}"

    for spec in sellers_fixtures:
        if "=" not in spec:
            raise ValueError(f"--sellers-fixture must be formatted as <ssp_domain>=<path>, got {spec!r}")
        ssp_dom, spath = spec.split("=", 1)
        sellers_map[normalize_domain(ssp_dom)] = json.loads(Path(spath).read_text(encoding="utf-8"))

    return audit_supply_chain(
        domain=domain,
        ads_txt_text=ads_text,
        ads_txt_url=ads_url,
        ads_txt_status=200,
        sellers_json_map=sellers_map,
        registry=registry,
        mode="offline_fixture",
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="part202-audit-lite",
        description="Passive 28 CFR Part 202 /ads.txt & SSP sellers.json Supply-Chain Exposure Auditor (Zero External Deps)",
    )
    parser.add_argument("domain", nargs="?", default="", help="Target publisher domain for live passive audit (e.g. example.com)")
    parser.add_argument(
        "--offline-fixture",
        type=Path,
        default=None,
        help="Path to a local ads.txt or JSON fixture bundle for instant zero-network CI auditing",
    )
    parser.add_argument(
        "--sellers-fixture",
        action="append",
        default=[],
        help="Optional offline SSP sellers.json fixture formatted as <ssp_domain>=<path> (repeatable)",
    )
    parser.add_argument(
        "--external-registry",
        type=Path,
        default=None,
        help="Optional pluggable Kharon, Sayari, or custom JSON reference entity registry",
    )
    parser.add_argument("--format", choices=("md", "json", "both"), default="md", help="Stdout output format (default: md)")
    parser.add_argument("--json", action="store_true", help="Shorthand for --format json")
    parser.add_argument("--out-dir", type=Path, default=None, help="Write audit_report.json and audit_report.md to directory")
    parser.add_argument("--timeout", type=int, default=15, help="Per-request HTTP timeout in seconds (default: 15)")
    parser.add_argument("--max-ssp-lookups", type=int, default=3, help="Max prioritized SSP sellers.json tables to fetch (default: 3)")
    parser.add_argument("--no-sellers-json", action="store_true", help="Skip live SSP sellers.json fetches (/ads.txt only)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    args = parser.parse_args(argv)
    if not args.offline_fixture and not args.domain:
        parser.error("Provide a target domain or --offline-fixture <path>")

    registry = build_default_registry()
    if args.external_registry is not None:
        registry.load_external_json(args.external_registry)

    if args.offline_fixture is not None:
        result = run_offline_fixture_audit(
            args.offline_fixture,
            sellers_fixtures=args.sellers_fixture,
            domain_override=args.domain,
            registry=registry,
        )
    else:
        result = run_live_audit(
            args.domain,
            registry=registry,
            timeout=args.timeout,
            max_ssp_lookups=args.max_ssp_lookups,
            skip_sellers_json=args.no_sellers_json,
        )

    if args.out_dir is not None:
        args.out_dir.mkdir(parents=True, exist_ok=True)
        (args.out_dir / "audit_report.json").write_text(
            json.dumps(result["report"], ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        (args.out_dir / "audit_report.md").write_text(result["markdown"], encoding="utf-8")

    out_fmt = "json" if args.json else args.format
    if out_fmt == "json":
        print(json.dumps(result["report"], ensure_ascii=False, indent=2))
    elif out_fmt == "md":
        print(result["markdown"], end="")
    else:
        print(result["markdown"])
        print("--- JSON SUMMARY ---")
        print(json.dumps(result["report"], ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
