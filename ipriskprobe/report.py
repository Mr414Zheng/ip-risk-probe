"""Report orchestration shared by CLI and Streamlit UI."""

from __future__ import annotations

import dataclasses
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import time
from typing import Any

from .config import DISCLAIMER
from .device import collect_device_context, collect_windows_network_hint
from .headers import extract_client_ip_from_headers, parse_headers
from .intel import choose_consensus, normalize_getgpt_intel, normalize_ip, summarize_intel
from .models import ProbeOptions
from .network import NetworkClient, collect_getgpt_intel, collect_ip_intel, collect_public_ips, collect_reverse_dns
from .proxy import ProxySettings
from .quality import assess_data_quality
from .risk import score_risk


def parse_supported_countries(value: str | None) -> set[str] | None:
    if not value:
        return None
    return {part.strip().upper() for part in value.split(",") if part.strip()}


def build_report(options: ProbeOptions) -> dict[str, Any]:
    started = time.monotonic()
    generated_at = datetime.now(timezone.utc).isoformat()
    selected_ip = normalize_ip(options.ip) if options.ip else None
    if options.ip and not selected_ip:
        raise ValueError("请输入有效的 IPv4 或 IPv6 地址。")
    client = None if options.no_network else NetworkClient(options.timeout, options.retries, options.transport, options.proxy)
    proxy_context = client.proxy.describe() if client else ProxySettings().describe()
    public_ips = {} if options.no_network or selected_ip else collect_public_ips(options.timeout, client=client)
    public_ip = selected_ip or choose_consensus(item.get("ip") for item in public_ips.values())
    intel: dict[str, dict[str, Any]] = {}
    getgpt_raw = {"status": "disabled", "error": "network_disabled" if options.no_network else "public_ip_unavailable", "raw": {}, "usable": False}
    dns_result = {"hostname": None, "error_type": "network_disabled" if options.no_network else "not_requested"}
    if client and public_ip:
        # 情报源互相独立，慢接口不会阻止其他接口开始请求。
        with ThreadPoolExecutor(max_workers=3) as pool:
            intel_future = pool.submit(collect_ip_intel, public_ip, options.timeout, client=client)
            getgpt_future = pool.submit(collect_getgpt_intel, public_ip, options.timeout, client=client)
            dns_future = pool.submit(collect_reverse_dns, public_ip, min(5, options.timeout))
            intel, getgpt_raw, dns_result = intel_future.result(), getgpt_future.result(), dns_future.result()
    getgpt_normalized = normalize_getgpt_intel(getgpt_raw.get("raw") if getgpt_raw.get("usable") else {})
    intel_summary = summarize_intel(intel, public_ips, public_ip, getgpt_normalized)
    quality = assess_data_quality(public_ip, intel_summary, intel, getgpt_raw, options.no_network)
    device = collect_device_context(resolve_hostname=not options.no_network)
    device["proxy_context"] = proxy_context
    windows_network = collect_windows_network_hint()
    rdns = dns_result["hostname"]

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
        "schema_version": "1.1",
        "generated_at": generated_at,
        "analysis_elapsed_ms": round((time.monotonic() - started) * 1000),
        "request_context": {
            **(client.describe() if client else {"transport": "disabled", "timeout_seconds": options.timeout, "retries": options.retries, "proxy": proxy_context}),
            "requested_ip": selected_ip,
            "no_network": options.no_network,
            "dns_timeout_seconds": min(5, options.timeout),
        },
        "data_quality": quality,
        "public_ip": public_ip,
        "reverse_dns": rdns,
        "reverse_dns_result": dns_result,
        "public_ip_probes": public_ips,
        "ip_intel_summary": intel_summary,
        "ip_intel_raw": intel,
        "getgpt_intel": {
            **getgpt_raw,
            "normalized": getgpt_normalized,
        },
        "device_context": device,
        "windows_network_hint": windows_network,
        "trusted_header_resolution": header_resolution,
        "risk": {
            "score": risk_score if quality["assessment_possible"] else None,
            "signal_score": risk_score,
            "verdict": verdict if quality["assessment_possible"] else "insufficient_data",
            "findings": [dataclasses.asdict(item) for item in findings],
        },
        "disclaimer": DISCLAIMER,
    }
