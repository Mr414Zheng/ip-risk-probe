"""Parsing and summarization helpers for public IP intelligence payloads."""

from __future__ import annotations

import ipaddress
import json
import math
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
    if value in (None, "") or isinstance(value, bool):
        return None
    try:
        number = float(value)
        return number if math.isfinite(number) else None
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


def country_code(value: Any) -> str | None:
    normalized = normalize_country(value)
    return normalized if normalized and len(normalized) == 2 and normalized.isascii() and normalized.isalpha() else None


def intel_fields(raw: dict[str, Any]) -> dict[str, Any]:
    return {
        "country": next((code for key in ("country_code", "countryCode", "country") if (code := country_code(raw.get(key)))), None),
        "city": get_nested(raw, "city"),
        "region": get_nested(raw, "region", "regionName"),
        "timezone": get_nested(raw, "timezone"),
        "org": get_nested(raw, "org", "isp"),
        "asn": get_nested(raw, "asn", "as", "asname"),
    }


def has_risk_signal(getgpt: dict[str, Any]) -> bool:
    level = str(getgpt.get("risk_level") or "").strip().lower()
    return bool(
        getgpt.get("available")
        and (getgpt.get("risk_score") is not None or getgpt.get("risk_tags") or level not in {"", "unknown"})
    )


def summarize_intel(
    intel: dict[str, dict[str, Any]],
    public_ips: dict[str, dict[str, Any]] | None = None,
    public_ip: str | None = None,
    getgpt: dict[str, Any] | None = None,
) -> dict[str, Any]:
    countries: list[str] = []
    cities: list[str] = []
    regions: list[str] = []
    timezones: list[str] = []
    orgs: list[str] = []
    asns: list[str] = []
    flags: dict[str, list[str]] = {"proxy": [], "hosting": []}
    country_sources: dict[str, str] = {}
    usable_sources: list[str] = []
    risk_sources: list[str] = []

    for provider, item in intel.items():
        raw = item.get("raw") or {}
        if not isinstance(raw, dict) or item.get("error") or item.get("usable") is False:
            continue
        if item.get("status") is not None and not 200 <= item["status"] < 300:
            continue
        observed_ip = normalize_ip(raw.get("ip") or raw.get("query"))
        if public_ip and observed_ip and observed_ip != public_ip:
            continue

        fields = intel_fields(raw)
        country = fields["country"]
        city, region, timezone_name = fields["city"], fields["region"], fields["timezone"]
        org, asn = fields["org"], fields["asn"]
        explicit_flags = any(isinstance(raw.get(key), bool) for key in ("proxy", "hosting"))
        if any(fields.values()) or explicit_flags:
            usable_sources.append(provider)
        if explicit_flags:
            risk_sources.append(provider)

        if country:
            countries.append(country)
            country_sources[provider] = country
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

    if getgpt and getgpt.get("available") and (not getgpt.get("ip") or getgpt["ip"] == public_ip):
        geo = country_code(getgpt.get("country_code")) or country_code(getgpt.get("country"))
        if geo:
            countries.append(geo)
            country_sources["getgpt"] = geo
        for key, values in (("city", cities), ("region", regions), ("timezone", timezones), ("isp", orgs), ("asn", asns)):
            if getgpt.get(key):
                values.append(str(getgpt[key]))
        if has_risk_signal(getgpt):
            risk_sources.append("getgpt")
        if geo or getgpt.get("isp") or getgpt.get("asn") or has_risk_signal(getgpt):
            usable_sources.append("getgpt")

    selected_country = choose_consensus(countries)
    country_source_type = "ip_intel" if selected_country else None
    probe_countries: list[str] = []
    # 出口探针只能为同一个被分析 IP 提供地区线索，不能覆盖其他指定 IP 的资料。
    for provider, item in (public_ips or {}).items():
        geo = country_code(item.get("country"))
        if public_ip and item.get("ip") == public_ip and geo and not item.get("error"):
            probe_countries.append(geo)
            country_sources[provider] = geo
    if not selected_country and probe_countries:
        selected_country = choose_consensus(probe_countries)
        country_source_type = "public_ip_probe"
    all_countries = sorted(set(countries + probe_countries))
    confidence = "unknown"
    if selected_country:
        confidence = "conflicting" if len(all_countries) > 1 else "multiple_sources" if len(country_sources) > 1 else "single_source"

    return {
        "country": selected_country,
        "country_sources": country_sources,
        "country_source_type": country_source_type,
        "country_confidence": confidence,
        "city": choose_consensus(cities),
        "region": choose_consensus(regions),
        "timezone": choose_consensus(timezones),
        "org": choose_consensus(orgs),
        "asn": choose_consensus(asns),
        "countries_seen": all_countries,
        "timezones_seen": sorted(set(timezones)),
        "orgs_seen": sorted(set(orgs)),
        "asns_seen": sorted(set(asns)),
        "flags": flags,
        "usable_sources": sorted(set(usable_sources)),
        "risk_signal_sources": sorted(set(risk_sources)),
    }
