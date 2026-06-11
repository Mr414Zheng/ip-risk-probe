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
    print(f"Risk score     : {risk['score']}/100")
    print(f"Verdict        : {risk['verdict']}")
    print()

    print("Findings")
    print("-" * 52)
    if not risk["findings"]:
        print("No obvious high-risk signal found.")
    for item in risk["findings"]:
        print(f"[{item['severity']}] +{item['points']} {item['title']}")
        print(f"  {item['detail']}")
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
    print()
    print(report["disclaimer"])
