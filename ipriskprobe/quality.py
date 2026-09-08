"""将情报覆盖程度与风险加分分开，避免把请求失败解释为安全。"""

from __future__ import annotations

from typing import Any

from .config import INTEL_ENDPOINTS


def assess_data_quality(
    public_ip: str | None,
    summary: dict[str, Any],
    intel: dict[str, dict[str, Any]],
    getgpt: dict[str, Any],
    no_network: bool,
) -> dict[str, Any]:
    usable = summary.get("usable_sources") or []
    requested = [*intel]
    if getgpt.get("status") != "disabled":
        requested.append("getgpt")
    failed = [name for name in requested if name not in usable]
    coverage = {
        "country": bool(summary.get("country")),
        "network_identity": bool(summary.get("org") or summary.get("asn")),
        "risk_signals": bool(summary.get("risk_signal_sources")),
    }
    # 单独知道出口和地区不足以判断 IP 风险，至少还需可用的网络身份或风险情报。
    can_assess = bool(
        not no_network and public_ip and usable and coverage["country"]
        and (coverage["network_identity"] or coverage["risk_signals"])
    )
    expected = [*INTEL_ENDPOINTS, "getgpt"]
    reasons: list[str] = []
    if no_network:
        reasons.append("network_disabled")
    if not public_ip:
        reasons.append("public_ip_unavailable")
    if not usable:
        reasons.append("no_usable_intel")
    if not coverage["country"]:
        reasons.append("country_unavailable")
    if not coverage["network_identity"]:
        reasons.append("network_identity_unavailable")
    if not coverage["risk_signals"]:
        reasons.append("risk_signals_unavailable")
    if summary.get("country_source_type") == "public_ip_probe":
        reasons.append("country_from_probe_only")
    if failed:
        reasons.append("source_failures")
    complete = can_assess and len(usable) == len(expected) and all(coverage.values())
    return {
        "status": "offline" if no_network else "insufficient" if not can_assess else "complete" if complete else "partial",
        "assessment_possible": can_assess,
        "requested_sources": len(requested),
        "usable_sources": usable,
        "failed_sources": failed,
        "skipped_sources": [name for name in expected if name not in requested],
        "coverage": coverage,
        "reason_codes": reasons,
    }
