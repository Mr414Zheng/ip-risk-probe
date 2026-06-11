"""Report orchestration shared by CLI and Streamlit UI."""

from __future__ import annotations

import dataclasses
from typing import Any

from .config import DISCLAIMER
from .device import collect_device_context, collect_windows_network_hint
from .headers import extract_client_ip_from_headers, parse_headers
from .intel import choose_consensus, normalize_getgpt_intel, summarize_intel
from .models import ProbeOptions
from .network import collect_getgpt_intel, collect_ip_intel, collect_public_ips, reverse_dns
from .risk import score_risk


def parse_supported_countries(value: str | None) -> set[str] | None:
    if not value:
        return None
    return {part.strip().upper() for part in value.split(",") if part.strip()}


def build_report(options: ProbeOptions) -> dict[str, Any]:
    public_ips = {} if options.no_network or options.ip else collect_public_ips(options.timeout)
    public_ip = options.ip or choose_consensus(item.get("ip") for item in public_ips.values())
    intel = {} if options.no_network or not public_ip else collect_ip_intel(public_ip, options.timeout)
    getgpt_raw = (
        {"status": "disabled", "error": "network_disabled", "raw": {}}
        if options.no_network or not public_ip
        else collect_getgpt_intel(public_ip, options.timeout)
    )
    getgpt_normalized = normalize_getgpt_intel(getgpt_raw.get("raw"))
    intel_summary = summarize_intel(intel)
    device = collect_device_context()
    windows_network = collect_windows_network_hint()
    rdns = None if options.no_network else reverse_dns(public_ip)

    headers = parse_headers(options.header or [])
    header_resolution = extract_client_ip_from_headers(options.peer_ip, headers, options.trusted_proxy_cidr)
    supported_countries = parse_supported_countries(options.supported_countries)

    risk_score, verdict, findings = score_risk(
        public_ips=public_ips,
        public_ip=public_ip,
        intel_summary=intel_summary,
        device=device,
        rdns=rdns,
        header_resolution=header_resolution,
        supported_countries=supported_countries,
        getgpt_intel=getgpt_normalized,
    )

    return {
        "schema_version": "1.0",
        "public_ip": public_ip,
        "reverse_dns": rdns,
        "public_ip_probes": public_ips,
        "ip_intel_summary": intel_summary,
        "ip_intel_raw": intel,
        "getgpt_intel": {
            "status": getgpt_raw.get("status"),
            "error": getgpt_raw.get("error"),
            "raw": getgpt_raw.get("raw") or {},
            "normalized": getgpt_normalized,
        },
        "device_context": device,
        "windows_network_hint": windows_network,
        "trusted_header_resolution": header_resolution,
        "risk": {
            "score": risk_score,
            "verdict": verdict,
            "findings": [dataclasses.asdict(item) for item in findings],
        },
        "disclaimer": DISCLAIMER,
    }
