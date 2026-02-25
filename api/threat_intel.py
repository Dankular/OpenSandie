"""
Threat Intelligence Feed Integration

Aggregates threat intelligence from multiple open-source feeds:
- Abuse.ch (MalwareBazaar, URLhaus, ThreatFox)
- AlienVault OTX
- VirusTotal (with API key)

Provides hash/IOC lookups to enrich analysis results.
"""

import asyncio
import hashlib
import json
import logging
import os
import time
from typing import Optional

import httpx

logger = logging.getLogger("threat-intel")

# Configuration
VT_API_KEY = os.environ.get("VIRUSTOTAL_API_KEY", "")
OTX_API_KEY = os.environ.get("OTX_API_KEY", "")
TI_CACHE_TTL = int(os.environ.get("TI_CACHE_TTL", "3600"))

# Simple in-memory cache
_cache: dict[str, dict] = {}
_cache_timestamps: dict[str, float] = {}


def _get_cached(key: str) -> Optional[dict]:
    if key in _cache:
        if time.time() - _cache_timestamps.get(key, 0) < TI_CACHE_TTL:
            return _cache[key]
        del _cache[key]
        del _cache_timestamps[key]
    return None


def _set_cached(key: str, value: dict):
    _cache[key] = value
    _cache_timestamps[key] = time.time()


async def lookup_hash_malwarebazaar(sha256: str) -> Optional[dict]:
    """Query MalwareBazaar (abuse.ch) for hash information."""
    cache_key = f"mb:{sha256}"
    cached = _get_cached(cache_key)
    if cached is not None:
        return cached

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(
                "https://mb-api.abuse.ch/api/v1/",
                data={"query": "get_info", "hash": sha256},
            )
            if resp.status_code == 200:
                data = resp.json()
                if data.get("query_status") == "hash_not_found":
                    result = {"source": "MalwareBazaar", "found": False}
                else:
                    info = data.get("data", [{}])[0] if data.get("data") else {}
                    result = {
                        "source": "MalwareBazaar",
                        "found": True,
                        "signature": info.get("signature"),
                        "file_type": info.get("file_type"),
                        "reporter": info.get("reporter"),
                        "tags": info.get("tags", []),
                        "first_seen": info.get("first_seen"),
                        "delivery_method": info.get("delivery_method"),
                        "intelligence": info.get("intelligence", {}),
                    }
                _set_cached(cache_key, result)
                return result
    except Exception as e:
        logger.error(f"MalwareBazaar lookup error: {e}")
    return None


async def lookup_hash_threatfox(sha256: str) -> Optional[dict]:
    """Query ThreatFox (abuse.ch) for IOC information."""
    cache_key = f"tf:{sha256}"
    cached = _get_cached(cache_key)
    if cached is not None:
        return cached

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(
                "https://threatfox-api.abuse.ch/api/v1/",
                json={"query": "search_hash", "hash": sha256},
            )
            if resp.status_code == 200:
                data = resp.json()
                if data.get("query_status") == "no_result":
                    result = {"source": "ThreatFox", "found": False}
                else:
                    iocs = data.get("data", [])
                    result = {
                        "source": "ThreatFox",
                        "found": True,
                        "ioc_count": len(iocs),
                        "iocs": [
                            {
                                "ioc": ioc.get("ioc"),
                                "ioc_type": ioc.get("ioc_type"),
                                "threat_type": ioc.get("threat_type"),
                                "malware": ioc.get("malware"),
                                "confidence": ioc.get("confidence_level"),
                                "first_seen": ioc.get("first_seen_utc"),
                                "tags": ioc.get("tags", []),
                            }
                            for ioc in iocs[:20]
                        ],
                    }
                _set_cached(cache_key, result)
                return result
    except Exception as e:
        logger.error(f"ThreatFox lookup error: {e}")
    return None


async def lookup_hash_virustotal(sha256: str) -> Optional[dict]:
    """Query VirusTotal for hash information (requires API key)."""
    if not VT_API_KEY:
        return {"source": "VirusTotal", "found": False, "error": "No API key configured"}

    cache_key = f"vt:{sha256}"
    cached = _get_cached(cache_key)
    if cached is not None:
        return cached

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.get(
                f"https://www.virustotal.com/api/v3/files/{sha256}",
                headers={"x-apikey": VT_API_KEY},
            )
            if resp.status_code == 404:
                result = {"source": "VirusTotal", "found": False}
            elif resp.status_code == 200:
                data = resp.json().get("data", {}).get("attributes", {})
                stats = data.get("last_analysis_stats", {})
                result = {
                    "source": "VirusTotal",
                    "found": True,
                    "detection_ratio": f"{stats.get('malicious', 0)}/{sum(stats.values())}",
                    "malicious": stats.get("malicious", 0),
                    "undetected": stats.get("undetected", 0),
                    "popular_threat_label": data.get("popular_threat_classification", {}).get(
                        "suggested_threat_label"
                    ),
                    "type_description": data.get("type_description"),
                    "reputation": data.get("reputation"),
                    "tags": data.get("tags", []),
                    "names": data.get("names", [])[:10],
                    "first_submission": data.get("first_submission_date"),
                    "last_analysis": data.get("last_analysis_date"),
                }
            else:
                result = {"source": "VirusTotal", "found": False, "error": f"HTTP {resp.status_code}"}
            _set_cached(cache_key, result)
            return result
    except Exception as e:
        logger.error(f"VirusTotal lookup error: {e}")
    return None


async def lookup_url_urlhaus(url: str) -> Optional[dict]:
    """Query URLhaus (abuse.ch) for URL reputation."""
    cache_key = f"uh:{hashlib.sha256(url.encode()).hexdigest()}"
    cached = _get_cached(cache_key)
    if cached is not None:
        return cached

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(
                "https://urlhaus-api.abuse.ch/v1/url/",
                data={"url": url},
            )
            if resp.status_code == 200:
                data = resp.json()
                if data.get("query_status") == "no_results":
                    result = {"source": "URLhaus", "found": False}
                else:
                    result = {
                        "source": "URLhaus",
                        "found": True,
                        "threat": data.get("threat"),
                        "url_status": data.get("url_status"),
                        "tags": data.get("tags", []),
                        "date_added": data.get("date_added"),
                        "payloads": [
                            {
                                "filename": p.get("filename"),
                                "file_type": p.get("file_type"),
                                "signature": p.get("signature"),
                                "sha256": p.get("sha256_hash"),
                            }
                            for p in (data.get("payloads") or [])[:10]
                        ],
                    }
                _set_cached(cache_key, result)
                return result
    except Exception as e:
        logger.error(f"URLhaus lookup error: {e}")
    return None


async def enrich_hash(sha256: str) -> dict:
    """Run all threat intelligence lookups for a hash concurrently."""
    results = await asyncio.gather(
        lookup_hash_malwarebazaar(sha256),
        lookup_hash_threatfox(sha256),
        lookup_hash_virustotal(sha256),
        return_exceptions=True,
    )

    enrichment = {
        "sha256": sha256,
        "sources": [],
        "is_known_malware": False,
        "threat_labels": [],
        "tags": [],
    }

    for r in results:
        if isinstance(r, Exception):
            continue
        if r is None:
            continue
        enrichment["sources"].append(r)
        if r.get("found"):
            enrichment["is_known_malware"] = True
            if r.get("signature"):
                enrichment["threat_labels"].append(r["signature"])
            if r.get("popular_threat_label"):
                enrichment["threat_labels"].append(r["popular_threat_label"])
            enrichment["tags"].extend(r.get("tags", []))

    # Deduplicate tags
    enrichment["tags"] = list(set(enrichment["tags"]))
    enrichment["threat_labels"] = list(set(enrichment["threat_labels"]))

    return enrichment
