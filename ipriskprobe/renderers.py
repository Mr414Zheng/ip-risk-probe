"""CLI renderers for IP Risk Probe reports."""

from __future__ import annotations

import json
from typing import Any


def render_json(report: dict[str, Any]) -> str:
    return json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True)


def print_table(report: dict[str, Any]) -> None:
    risk = report["risk"]
    intel = report["ip_intel_summary"]
    getgpt = (report.get("getgpt_intel") or {}).get("normalized") or {}
    print("IP Risk Probe")
    print("=" * 52)
    print(f"Public IP      : {report.get('public_ip') or 'unknown'}")
    print(f"Reverse DNS    : {report.get('reverse_dns') or 'unknown'}")
    print(f"Country        : {intel.get('country') or 'unknown'}")
    if intel.get("country_sources"):
        print(f"Country sources: {intel['country_sources']} ({intel.get('country_confidence')})")
    print(f"Region/City    : {intel.get('region') or 'unknown'} / {intel.get('city') or 'unknown'}")
    print(f"Timezone       : {intel.get('timezone') or 'unknown'}")
    print(f"Org / ASN      : {intel.get('org') or 'unknown'} / {intel.get('asn') or 'unknown'}")
    print(
        "GetGPT risk    : "
        f"{getgpt.get('risk_level') or 'unknown'} / "
        f"{getgpt.get('risk_score') if getgpt.get('risk_score') is not None else 'unknown'}"
    )
    if getgpt.get("risk_tags"):
        print(f"GetGPT tags    : {', '.join(getgpt['risk_tags'])}")
    score_label = f"{risk['score']}/100" if risk["score"] is not None else "unavailable — insufficient data"
    print(f"Risk score     : {score_label}")
    print(f"Known signals  : {risk.get('signal_score', risk['score'])} points (not a completeness measure)")
    print(f"Verdict        : {risk['verdict']}")
    quality = report.get("data_quality") or {}
    if quality:
        print(f"Data quality   : {quality['status']}; usable intel sources {len(quality['usable_sources'])}/{quality['requested_sources']} requested")
        print(f"Limitations    : {', '.join(quality['reason_codes']) or 'none'}")
    context = report.get("request_context") or {}
    if context:
        print(f"Requests       : {context['transport']}; timeout={context['timeout_seconds']}s; retries={context['retries']}")
    print()

    print("Findings")
    print("-" * 52)
    if not risk["findings"]:
        print("No findings in the available data; this does not establish that the IP is safe.")
    for item in risk["findings"]:
        print(f"[{item['severity']}] +{item['points']} {item['title']}")
        print(f"  {item['detail']}")
    print()

    print("Source requests")
    for name, item in {**report.get("public_ip_probes", {}), **report.get("ip_intel_raw", {}), "getgpt": report.get("getgpt_intel", {})}.items():
        print(f"{name}: HTTP={item.get('status')}; usable={item.get('usable')}; {item.get('duration_ms', 0)}ms; attempts={len(item.get('attempts', []))}; error={item.get('error_type') or item.get('error') or 'none'}")
        if item.get("error") and item.get("status") != "disabled":
            print(f"  {item['error']}")
    print()

    header = report["trusted_header_resolution"]
    if header.get("client_ip"):
        print("Trusted Header Resolution")
        print("-" * 52)
        print(f"Trusted        : {header.get('trusted')}")
        print(f"Client IP      : {header.get('client_ip')}")
        print(f"Reason         : {header.get('reason')}")
        print()

    print("Device Context")
    print("-" * 52)
    device = report["device_context"]
    print(f"Hostname       : {device.get('hostname')}")
    print(f"Platform       : {device.get('platform')}")
    print(f"Local timezone : {device.get('timezone')} / UTC offset {device.get('utc_offset_minutes')}m")
    print(f"Locale         : {device.get('locale')}")
    print(f"Local IPs      : {', '.join(device.get('local_ips') or []) or 'unknown'}")
    if device.get("env_proxy"):
        print(f"Proxy env      : {', '.join(sorted(device['env_proxy'].keys()))}")
    if device.get("proxy_context"):
        print(f"Proxy config   : {device['proxy_context']}")
    if device.get("tunnel_interfaces"):
        print(f"Tunnel devices : {', '.join(device['tunnel_interfaces'])} (interface presence alone does not confirm VPN use)")
    print()
    print(report["disclaimer"])
