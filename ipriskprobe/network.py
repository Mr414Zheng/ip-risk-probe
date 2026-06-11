"""Network-facing helpers for public IP probes and intelligence collection."""

from __future__ import annotations

import socket
import urllib.error
import urllib.request
from typing import Any

from .config import GETGPT_ANALYZE_IP_ENDPOINT, INTEL_ENDPOINTS, PUBLIC_IP_ENDPOINTS, USER_AGENT
from .intel import normalize_country, normalize_ip, parse_cloudflare_trace, parse_json


def http_get(url: str, timeout: float) -> tuple[int | None, str | None, str | None]:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read(512_000).decode("utf-8", errors="replace")
            return response.status, body, None
    except urllib.error.HTTPError as exc:
        return exc.code, None, f"HTTP {exc.code}: {exc.reason}"
    except Exception as exc:  # noqa: BLE001 - 诊断工具需要保留失败原因。
        return None, None, str(exc)


def collect_public_ips(timeout: float) -> dict[str, dict[str, Any]]:
    results: dict[str, dict[str, Any]] = {}
    for name, (url, mode) in PUBLIC_IP_ENDPOINTS.items():
        status, body, error = http_get(url, timeout)
        parsed: dict[str, Any] = {}
        observed_ip: str | None = None
        country: str | None = None

        if mode == "json_ip":
            parsed = parse_json(body)
            observed_ip = normalize_ip(parsed.get("ip"))
            country = normalize_country(parsed.get("country") or parsed.get("country_code"))
        elif mode == "cloudflare_trace":
            parsed = parse_cloudflare_trace(body)
            observed_ip = normalize_ip(parsed.get("ip"))
            country = normalize_country(parsed.get("loc"))

        results[name] = {
            "status": status,
            "error": error,
            "ip": observed_ip,
            "country": country,
            "raw": parsed,
        }
    return results


def collect_ip_intel(ip: str, timeout: float) -> dict[str, dict[str, Any]]:
    results: dict[str, dict[str, Any]] = {}
    for name, template in INTEL_ENDPOINTS.items():
        status, body, error = http_get(template.format(ip=ip), timeout)
        payload = parse_json(body)
        if name == "ip-api" and payload.get("status") == "fail":
            error = payload.get("message") or error
        results[name] = {"status": status, "error": error, "raw": payload}
    return results


def collect_getgpt_intel(ip: str, timeout: float) -> dict[str, Any]:
    status, body, error = http_get(GETGPT_ANALYZE_IP_ENDPOINT.format(ip=ip), timeout)
    return {"status": status, "error": error, "raw": parse_json(body)}


def reverse_dns(ip: str | None) -> str | None:
    if not ip:
        return None
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:  # noqa: BLE001
        return None
