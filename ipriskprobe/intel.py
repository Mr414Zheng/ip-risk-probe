"""Parsing and summarization helpers for public IP intelligence payloads."""

from __future__ import annotations

import ipaddress
import json
from collections import Counter
from typing import Any, Iterable


def parse_json(body: str | None) -> dict[str, Any]:
    if not body:
        return {}
    try:
        value = json.loads(body)
    except json.JSONDecodeError:
        return {}
    return value if isinstance(value, dict) else {}


def parse_cloudflare_trace(body: str | None) -> dict[str, str]:
    result: dict[str, str] = {}
    if not body:
        return result
    for line in body.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            result[key.strip()] = value.strip()
    return result


def normalize_ip(value: Any) -> str | None:
    if value is None:
        return None
    candidate = str(value).strip()
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def normalize_country(value: Any) -> str | None:
    if not value:
        return None
    text = str(value).strip()
    if len(text) == 2 and text.isalpha():
        return text.upper()
    return text


def choose_consensus(values: Iterable[str | None]) -> str | None:
    filtered = [value for value in values if value]
    if not filtered:
        return None
    return Counter(filtered).most_common(1)[0][0]


def get_nested(raw: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in raw and raw[key] not in (None, ""):
            return raw[key]
    return None


def get_deep(raw: dict[str, Any], *paths: tuple[str, ...]) -> Any:
    for path in paths:
        current: Any = raw
        for key in path:
            if not isinstance(current, dict) or key not in current:
                current = None
                break
            current = current[key]
        if current not in (None, ""):
            return current
    return None


def normalize_float(value: Any) -> float | None:
    if value in (None, ""):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def normalize_string_list(value: Any) -> list[str]:
    if value in (None, ""):
        return []
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    if isinstance(value, tuple):
        return [str(item).strip() for item in value if str(item).strip()]
    return [str(value).strip()]


def normalize_getgpt_intel(raw: dict[str, Any] | None) -> dict[str, Any]:
    payload = raw if isinstance(raw, dict) else {}
    data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
    success = payload.get("success") is True
    risk_score = normalize_float(
        get_deep(data, ("riskScore",), ("risk_score",), ("risk", "score"), ("risk", "riskScore"))
    )

    return {
        "available": success and bool(data),
        "raw_success": payload.get("success"),
        "ip": normalize_ip(get_deep(data, ("ip",), ("query",), ("address",))),
        "country": normalize_country(get_deep(data, ("country",), ("countryName",), ("location", "country"))),
        "country_code": normalize_country(
            get_deep(data, ("countryCode",), ("country_code",), ("location", "countryCode"))
        ),
        "city": get_deep(data, ("city",), ("location", "city")),
        "region": get_deep(data, ("region",), ("regionName",), ("location", "region")),
        "continent": get_deep(data, ("continent",), ("continentName",), ("location", "continent")),
        "latitude": normalize_float(get_deep(data, ("lat",), ("latitude",), ("location", "lat"))),
        "longitude": normalize_float(get_deep(data, ("lon",), ("lng",), ("longitude",), ("location", "lon"))),
        "timezone": get_deep(data, ("timezone",), ("timeZone",), ("location", "timezone")),
        "isp": get_deep(data, ("isp",), ("org",), ("organization",)),
        "asn": get_deep(data, ("asn",), ("as",), ("asNumber",), ("asnNumber",)),
        "asn_type": get_deep(data, ("asnType",), ("asn_type",), ("asType",)),
        "currency": get_deep(data, ("currency",), ("currencyCode",)),
        "flag": get_deep(data, ("flag",), ("flagEmoji",)),
        "risk_level": get_deep(data, ("riskLevel",), ("risk_level",), ("risk", "level")),
        "risk_score": risk_score,
        "risk_tags": normalize_string_list(
            get_deep(data, ("riskTags",), ("risk_tags",), ("tags",), ("risk", "tags"))
        ),
    }


def summarize_intel(intel: dict[str, dict[str, Any]]) -> dict[str, Any]:
    countries: list[str] = []
    cities: list[str] = []
    regions: list[str] = []
    timezones: list[str] = []
    orgs: list[str] = []
    asns: list[str] = []
    flags: dict[str, list[str]] = {"proxy": [], "hosting": []}

    for provider, item in intel.items():
        raw = item.get("raw") or {}
        if not isinstance(raw, dict):
            continue

        country = normalize_country(get_nested(raw, "country_code", "countryCode", "country"))
        city = get_nested(raw, "city")
        region = get_nested(raw, "region", "regionName")
        timezone_name = get_nested(raw, "timezone")
        org = get_nested(raw, "org", "isp")
        asn = get_nested(raw, "asn", "as", "asname")

        if country:
            countries.append(country)
        if city:
            cities.append(str(city))
        if region:
            regions.append(str(region))
        if timezone_name:
            timezones.append(str(timezone_name))
        if org:
            orgs.append(str(org))
        if asn:
            asns.append(str(asn))

        if raw.get("proxy") is True:
            flags["proxy"].append(provider)
        if raw.get("hosting") is True:
            flags["hosting"].append(provider)

    return {
        "country": choose_consensus(countries),
        "city": choose_consensus(cities),
        "region": choose_consensus(regions),
        "timezone": choose_consensus(timezones),
        "org": choose_consensus(orgs),
        "asn": choose_consensus(asns),
        "countries_seen": sorted(set(countries)),
        "timezones_seen": sorted(set(timezones)),
        "orgs_seen": sorted(set(orgs)),
        "asns_seen": sorted(set(asns)),
        "flags": flags,
    }
