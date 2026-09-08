"""Risk scoring for normalized IP and device signals."""

from __future__ import annotations

from typing import Any, Iterable

from .config import DATACENTER_KEYWORDS, PRIVACY_KEYWORDS, TRADE_RESTRICTED_COUNTRIES
from .intel import normalize_country
from .models import Finding


def text_contains_any(texts: Iterable[str | None], keywords: set[str]) -> list[str]:
    joined = " ".join(text or "" for text in texts).lower()
    return sorted(keyword for keyword in keywords if keyword in joined)


def local_timezone_country_hint(device: dict[str, Any]) -> str | None:
    timezone_names = " ".join(str(item) for item in device.get("timezone") or ()).lower()
    locale_name = str(device.get("locale") or "").lower()
    if (
        "china" in timezone_names
        or "中国" in timezone_names
        or "cst" in timezone_names
        or "china" in locale_name
        or locale_name.endswith("_cn")
    ):
        return "CN"
    if "japan" in timezone_names or locale_name.endswith("_jp"):
        return "JP"
    if "korea" in timezone_names or locale_name.endswith("_kr"):
        return "KR"
    if "india" in timezone_names or locale_name.endswith("_in"):
        return "IN"
    if locale_name.endswith("_us"):
        return "US"
    return None


def add_getgpt_findings(findings: list[Finding], getgpt_intel: dict[str, Any] | None) -> None:
    if not getgpt_intel or not getgpt_intel.get("available"):
        return

    risk_level = str(getgpt_intel.get("risk_level") or "").strip().lower()
    risk_score = getgpt_intel.get("risk_score")
    risk_tags = [str(item) for item in getgpt_intel.get("risk_tags") or [] if str(item).strip()]
    if risk_level and risk_level not in {"safe", "low", "none", "unknown"}:
        points = 30 if risk_level in {"high", "critical", "danger", "dangerous"} else 18
        severity = "high" if points >= 30 else "medium"
        findings.append(
            Finding(
                severity,
                points,
                "GetGPT 标记 IP 风险等级",
                f"getgpt.pro 返回 riskLevel={getgpt_intel.get('risk_level')}。",
            )
        )

    if isinstance(risk_score, (int, float)) and risk_score > 0:
        points = min(30, max(5, round(float(risk_score) / 4)))
        severity = "high" if points >= 25 else "medium" if points >= 12 else "low"
        findings.append(
            Finding(
                severity,
                points,
                "GetGPT IP 风险分",
                f"getgpt.pro 返回 riskScore={risk_score}。",
            )
        )

    if risk_tags:
        findings.append(
            Finding(
                "medium",
                15,
                "GetGPT 风险标签",
                f"getgpt.pro 返回风险标签: {', '.join(risk_tags[:8])}。",
            )
        )


def score_risk(
    public_ips: dict[str, dict[str, Any]],
    public_ip: str | None,
    intel_summary: dict[str, Any],
    device: dict[str, Any],
    rdns: str | None,
    header_resolution: dict[str, Any],
    supported_countries: set[str] | None,
    getgpt_intel: dict[str, Any] | None = None,
) -> tuple[int, str, list[Finding]]:
    findings: list[Finding] = []

    observed_ips = [item.get("ip") for item in public_ips.values() if item.get("ip")]
    if len(set(observed_ips)) > 1:
        findings.append(
            Finding(
                "high",
                30,
                "公网出口 IP 不一致",
                f"多个出口探针返回了不同 IP: {sorted(set(observed_ips))}",
            )
        )

    country = normalize_country(intel_summary.get("country"))
    countries_seen = set(intel_summary.get("countries_seen") or [])
    if len(countries_seen) > 1:
        findings.append(
            Finding(
                "medium",
                18,
                "IP 地理结果不一致",
                f"不同情报源返回了多个国家/地区: {sorted(countries_seen)}",
            )
        )

    if supported_countries is not None and country and country not in supported_countries:
        findings.append(
            Finding(
                "critical",
                55,
                "不在配置的支持地区内",
                f"IP 国家/地区 {country} 不在 --supported-countries 配置中。",
            )
        )

    if country in TRADE_RESTRICTED_COUNTRIES:
        findings.append(
            Finding(
                "critical",
                60,
                "贸易/制裁合规高风险地区",
                f"IP 国家/地区命中默认合规高风险提示: {country} ({TRADE_RESTRICTED_COUNTRIES[country]})。",
            )
        )

    local_country_hint = local_timezone_country_hint(device)
    if country and local_country_hint and country != local_country_hint:
        findings.append(
            Finding(
                "medium",
                16,
                "本机地区/语言信号与 IP 地区不一致",
                f"本机地区和语言信号像 {local_country_hint}，但可用 IP 地区线索是 {country}（来源: {', '.join((intel_summary.get('country_sources') or {}).keys()) or 'unknown'}）。",
            )
        )

    datacenter_hits = text_contains_any(
        [intel_summary.get("org"), intel_summary.get("asn"), rdns, *(intel_summary.get("orgs_seen") or [])],
        DATACENTER_KEYWORDS,
    )
    if datacenter_hits:
        findings.append(
            Finding(
                "medium",
                25,
                "疑似机房/云厂商网络",
                f"组织、ASN 或反向 DNS 命中关键词: {', '.join(datacenter_hits[:8])}",
            )
        )

    privacy_hits = text_contains_any(
        [intel_summary.get("org"), intel_summary.get("asn"), rdns, *(intel_summary.get("orgs_seen") or [])],
        PRIVACY_KEYWORDS,
    )
    if privacy_hits:
        findings.append(
            Finding(
                "high",
                35,
                "疑似隐私代理网络",
                f"组织、ASN 或反向 DNS 命中关键词: {', '.join(privacy_hits)}",
            )
        )

    flags = intel_summary.get("flags") or {}
    if flags.get("proxy"):
        findings.append(
            Finding("high", 35, "情报源标记为代理", f"标记来源: {', '.join(flags['proxy'])}")
        )
    if flags.get("hosting"):
        findings.append(
            Finding("medium", 25, "情报源标记为托管网络", f"标记来源: {', '.join(flags['hosting'])}")
        )

    add_getgpt_findings(findings, getgpt_intel)

    proxy_environment = {key: value for key, value in (device.get("env_proxy") or {}).items() if key.lower() in {"http_proxy", "https_proxy", "all_proxy"}}
    effective_proxies = (device.get("proxy_context") or {}).get("effective_proxies") or {}
    if proxy_environment or effective_proxies:
        findings.append(
            Finding(
                "low",
                8,
                "本机存在代理配置",
                f"配置来源: {(device.get('proxy_context') or {}).get('source') or 'environment'}；环境变量: {', '.join(sorted(proxy_environment)) or '无'}。这只表示存在代理配置，不等同于 IP 已被标记为代理。",
            )
        )

    if header_resolution and header_resolution.get("trusted") is False and header_resolution.get("reason") == "peer_not_trusted":
        findings.append(
            Finding(
                "medium",
                12,
                "未信任代理头",
                "提供了代理头分析参数，但连接对端 IP 不在可信代理网段内。",
            )
        )

    if not public_ip:
        findings.append(
            Finding("medium", 20, "无法确认公网 IP", "所有公网 IP 探针都失败或未返回有效 IP。")
        )

    total = min(100, sum(item.points for item in findings))
    if total >= 75:
        verdict = "block_like"
    elif total >= 50:
        verdict = "challenge_or_manual_review"
    elif total >= 25:
        verdict = "allow_with_monitoring"
    else:
        verdict = "allow_like"
    return total, verdict, findings
