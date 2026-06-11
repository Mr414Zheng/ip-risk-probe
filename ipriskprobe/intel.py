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
