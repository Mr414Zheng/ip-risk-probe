"""IP Risk Probe 的可选 Streamlit 可视化界面。"""

from __future__ import annotations

import json
from typing import Any

import streamlit as st

from ipriskprobe.config import DEFAULT_RETRIES, DEFAULT_TIMEOUT_SECONDS
from ipriskprobe.models import ProbeOptions
from ipriskprobe.proxy import redact_error
from ipriskprobe.report import build_report


LANGUAGES = {
    "中文": "zh",
    "English": "en",
}

TEXT = {
    "zh": {
        "page_title": "IP Risk Probe - IP 风险诊断",
        "language": "界面语言",
        "run_options": "运行选项",
        "analysis_target": "分析对象",
        "current_network": "当前网络",
        "specified_ip": "指定 IP",
        "ip_address": "IP 地址",
        "timeout": "请求超时（秒）",
        "no_network": "无网络模式",
        "run_analysis": "开始分析",
        "spinner": "正在分析 IP 风险...",
        "empty_state": "请在左侧选择参数，然后点击“开始分析”。",
        "risk_score": "风险分",
        "verdict": "判定",
        "public_ip": "公网 IP",
        "country": "国家/地区",
        "unknown": "未知",
        "no_findings": "未发现明显高风险信号。",
        "ip_intel": "IP 情报",
        "getgpt_intel": "GetGPT 风险信号",
        "device_context": "本机上下文",
        "download_json": "下载 JSON 报告",
        "tab_findings": "风险发现",
        "tab_details": "详情",
        "tab_raw": "原始 JSON",
        "reverse_dns": "反向 DNS",
        "region": "区域",
        "city": "城市",
        "timezone": "时区",
        "org": "组织",
        "asn": "ASN",
        "countries_seen": "情报源国家/地区",
        "flags": "情报源标记",
        "hostname": "主机名",
        "platform": "系统平台",
        "utc_offset_minutes": "UTC 偏移分钟",
        "locale": "语言区域",
        "local_ips": "本地 IP",
        "env_proxy": "代理环境变量",
        "status": "状态",
        "error": "错误",
        "risk_level": "风险等级",
        "risk_score_value": "风险分",
        "risk_tags": "风险标签",
        "country_code": "国家/地区代码",
        "continent": "大洲",
        "currency": "货币",
        "flag": "旗帜",
        "asn_type": "ASN 类型",
        "network_settings": "网络设置",
        "transport": "请求方式",
        "retries": "连接失败重试次数",
        "proxy": "代理地址（可选）",
        "proxy_help": "留空时沿用代理环境变量或 macOS 系统代理。填写后本次分析统一使用此代理，不修改系统设置；报告会隐藏认证信息。",
        "timeout_help": "默认 12 秒；慢连接可调整至 20～30 秒。curl 的超时包含整次请求；urllib 使用连接/读取超时。",
        "data_quality": "资料完整性",
        "quality_complete": "主要情报已获取；结果仍仅为公开信号估算。",
        "quality_partial": "部分资料可用，估算受信息覆盖限制。未返回代理标记不等于确认没有代理。",
        "quality_insufficient": "资料不足，无法判断 IP 总体风险。下方仅列出已发现的信号，不给出低风险结论。",
        "quality_offline": "无网络模式：仅展示本机信息与可用参数，不进行完整风险评估。",
        "source_count": "可用情报源：{usable}/{requested} 个已请求来源",
        "known_signals": "已发现信号累计 {score} 分；这不代表完整风险评分。",
        "country_sources": "地区来源",
        "country_single": "地区只有一个来源，尚未交叉确认。",
        "country_conflicting": "不同来源的地区线索存在冲突，请结合来源检查。",
        "country_probe_only": "地区来自出口探针，仅作为备用线索。",
        "requests": "接口请求情况",
        "source": "来源",
        "result": "结果",
        "request_ok": "可用",
        "request_failed": "失败或无可用数据",
        "request_skipped": "未请求",
        "duration": "耗时（秒）",
        "attempts": "尝试次数",
        "error_type": "错误类型",
        "request_context": "本次请求配置",
        "proxy_context": "实际代理配置（脱敏）",
        "tunnels": "隧道接口",
        "tunnels_help": "隧道接口存在不代表已确认使用 VPN，也不能据此确定请求经过哪条隧道。",
        "retry_hint": "超时可先增加等待时间，并检查代理客户端连接与端口；限流或拒绝访问需要等待或按服务要求处理。详细错误和每次请求的时间记录在 JSON 中。",
        "invalid_ip": "请输入有效的 IP 地址后再开始分析。",
        "report_time": "报告生成时间：{time}",
    },
    "en": {
        "page_title": "IP Risk Probe",
        "language": "Language",
        "run_options": "Run options",
        "analysis_target": "Analysis target",
        "current_network": "Current network",
        "specified_ip": "Specified IP",
        "ip_address": "IP address",
        "timeout": "Request timeout (seconds)",
        "no_network": "No network mode",
        "run_analysis": "Run analysis",
        "spinner": "Running IP risk analysis...",
        "empty_state": "Choose options in the sidebar and run an analysis.",
        "risk_score": "Risk score",
        "verdict": "Verdict",
        "public_ip": "Public IP",
        "country": "Country",
        "unknown": "unknown",
        "no_findings": "No obvious high-risk signal found.",
        "ip_intel": "IP intelligence",
        "getgpt_intel": "GetGPT risk signal",
        "device_context": "Device context",
        "download_json": "Download JSON",
        "tab_findings": "Findings",
        "tab_details": "Details",
        "tab_raw": "Raw JSON",
        "reverse_dns": "Reverse DNS",
        "region": "Region",
        "city": "City",
        "timezone": "Timezone",
        "org": "Organization",
        "asn": "ASN",
        "countries_seen": "Countries seen",
        "flags": "Intel flags",
        "hostname": "Hostname",
        "platform": "Platform",
        "utc_offset_minutes": "UTC offset minutes",
        "locale": "Locale",
        "local_ips": "Local IPs",
        "env_proxy": "Proxy environment variables",
        "status": "Status",
        "error": "Error",
        "risk_level": "Risk level",
        "risk_score_value": "Risk score",
        "risk_tags": "Risk tags",
        "country_code": "Country code",
        "continent": "Continent",
        "currency": "Currency",
        "flag": "Flag",
        "asn_type": "ASN type",
        "network_settings": "Network settings",
        "transport": "HTTP client",
        "retries": "Connection retries",
        "proxy": "Proxy URL (optional)",
        "proxy_help": "Leave empty to use environment or macOS system proxies. An explicit proxy applies to this analysis only. System settings are unchanged and credentials are redacted in reports.",
        "timeout_help": "Default: 12 seconds. Try 20–30 seconds for slow connections. curl limits the whole request; urllib applies connection/read timeouts.",
        "data_quality": "Data coverage",
        "quality_complete": "Primary intelligence is available. Results remain estimates from public signals.",
        "quality_partial": "Some data is available; coverage limits the estimate. Missing proxy flags do not establish that no proxy is used.",
        "quality_insufficient": "Insufficient data to assess overall IP risk. Only observed signals are shown; no low-risk conclusion is issued.",
        "quality_offline": "Offline mode shows local context and supplied parameters without a full risk assessment.",
        "source_count": "Usable intelligence sources: {usable}/{requested} requested",
        "known_signals": "Observed signals total {score} points; this is not a complete risk score.",
        "country_sources": "Country sources",
        "country_single": "Country is based on a single source and has not been corroborated.",
        "country_conflicting": "Country signals conflict across sources. Review the source details.",
        "country_probe_only": "Country comes from an exit-IP probe and is used as a fallback hint.",
        "requests": "Source requests",
        "source": "Source",
        "result": "Result",
        "request_ok": "Usable",
        "request_failed": "Failed or unusable",
        "request_skipped": "Not requested",
        "duration": "Seconds",
        "attempts": "Attempts",
        "error_type": "Error type",
        "request_context": "Request configuration",
        "proxy_context": "Effective proxy configuration (redacted)",
        "tunnels": "Tunnel interfaces",
        "tunnels_help": "A tunnel interface alone does not confirm VPN use or identify the route taken by these requests.",
        "retry_hint": "For timeouts, allow more time and check your proxy connection and port. For rate limits or access denials, wait or follow the provider's requirements. JSON includes errors and per-attempt timing.",
        "invalid_ip": "Enter a valid IP address before running the analysis.",
        "report_time": "Report generated at: {time}",
    },
}

VERDICT_LABELS = {
    "zh": {
        "allow_like": "暂未发现明显风险",
        "allow_with_monitoring": "存在风险信号，需关注",
        "challenge_or_manual_review": "需验证或人工复核",
        "block_like": "高风险，建议拦截",
        "insufficient_data": "资料不足，无法判断",
    },
    "en": {
        "allow_like": "No obvious risk observed",
        "allow_with_monitoring": "Risk signals observed",
        "challenge_or_manual_review": "Challenge or manual review",
        "block_like": "Block-like",
        "insufficient_data": "Insufficient data",
    },
}

SEVERITY_LABELS = {
    "zh": {
        "low": "低",
        "medium": "中",
        "high": "高",
        "critical": "严重",
    },
    "en": {
        "low": "Low",
        "medium": "Medium",
        "high": "High",
        "critical": "Critical",
    },
}


def tr(lang: str, key: str) -> str:
    return TEXT[lang][key]


def json_export(report: dict[str, Any]) -> str:
    return json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True)


def build_options(form_values: dict[str, Any]) -> ProbeOptions:
    return ProbeOptions(
        ip=form_values["ip"] or None,
        timeout=form_values["timeout"],
        no_network=form_values["no_network"],
        retries=form_values.get("retries", DEFAULT_RETRIES),
        transport=form_values.get("transport", "auto"),
        proxy=form_values.get("proxy") or None,
    )


def show_metric_row(report: dict[str, Any], lang: str) -> None:
    risk = report["risk"]
    intel = report["ip_intel_summary"]
    unknown = tr(lang, "unknown")
    columns = st.columns(4)
    columns[0].metric(tr(lang, "risk_score"), f"{risk['score']}/100" if risk["score"] is not None else "—")
    columns[1].metric(tr(lang, "verdict"), VERDICT_LABELS[lang].get(risk["verdict"], risk["verdict"]))
    columns[2].metric(tr(lang, "public_ip"), report.get("public_ip") or unknown)
    columns[3].metric(tr(lang, "country"), intel.get("country") or unknown)


def show_data_quality(report: dict[str, Any], lang: str) -> None:
    quality = report.get("data_quality") or {}
    status = quality.get("status", "insufficient")
    message = tr(lang, "quality_" + status)
    if status in {"insufficient", "partial"}:
        st.warning(message)
    else:
        st.info(message)
    st.caption(tr(lang, "source_count").format(usable=len(quality.get("usable_sources", [])), requested=quality.get("requested_sources", 0)))
    if report["risk"]["score"] is None:
        st.caption(tr(lang, "known_signals").format(score=report["risk"].get("signal_score", 0)))
    intel = report["ip_intel_summary"]
    if intel.get("country_sources"):
        st.caption(tr(lang, "country_sources") + ": " + ", ".join(f"{name}={country}" for name, country in intel["country_sources"].items()))
    if intel.get("country_confidence") == "single_source":
        st.caption(tr(lang, "country_single"))
    elif intel.get("country_confidence") == "conflicting":
        st.warning(tr(lang, "country_conflicting"))
    if intel.get("country_source_type") == "public_ip_probe":
        st.caption(tr(lang, "country_probe_only"))


def show_requests(report: dict[str, Any], lang: str) -> None:
    sources = {**report.get("public_ip_probes", {}), **report.get("ip_intel_raw", {}), "getgpt": report.get("getgpt_intel", {})}
    rows = []
    for name, item in sources.items():
        state = "request_skipped" if item.get("status") == "disabled" else "request_ok" if item.get("usable") else "request_failed"
        rows.append({
            tr(lang, "source"): name, "HTTP": str(item.get("status") or "—"),
            tr(lang, "result"): tr(lang, state), tr(lang, "duration"): round(item.get("duration_ms", 0) / 1000, 2),
            tr(lang, "attempts"): len(item.get("attempts", [])), tr(lang, "transport"): item.get("transport") or "—",
            tr(lang, "error_type"): item.get("error_type") or "—", tr(lang, "error"): item.get("error") or "—",
        })
    st.subheader(tr(lang, "requests"))
    st.dataframe(rows, hide_index=True, use_container_width=True)
    if any(item.get("error") and item.get("status") != "disabled" for item in sources.values()):
        st.caption(tr(lang, "retry_hint"))


def show_findings(report: dict[str, Any], lang: str) -> None:
    findings = report["risk"]["findings"]
    if not findings:
        if report["risk"]["score"] is not None:
            st.info(tr(lang, "no_findings"))
        return
    for item in findings:
        with st.container(border=True):
            severity = SEVERITY_LABELS[lang].get(item["severity"], item["severity"])
            st.write(f"**[{severity}] +{item['points']} {item['title']}**")
            st.caption(item["detail"])


def show_summary(report: dict[str, Any], lang: str) -> None:
    intel = report["ip_intel_summary"]
    getgpt = report.get("getgpt_intel") or {}
    getgpt_normalized = getgpt.get("normalized") or {}
    device = report["device_context"]

    left, right = st.columns(2)
    with left:
        st.subheader(tr(lang, "ip_intel"))
        st.write(
            {
                tr(lang, "reverse_dns"): report.get("reverse_dns"),
                tr(lang, "region"): intel.get("region"),
                tr(lang, "city"): intel.get("city"),
                tr(lang, "timezone"): intel.get("timezone"),
                tr(lang, "org"): intel.get("org"),
                tr(lang, "asn"): intel.get("asn"),
                tr(lang, "countries_seen"): intel.get("countries_seen"),
                tr(lang, "flags"): intel.get("flags"),
                tr(lang, "country_sources"): intel.get("country_sources"),
            }
        )
        st.subheader(tr(lang, "getgpt_intel"))
        st.write(
            {
                tr(lang, "status"): getgpt.get("status"),
                tr(lang, "error"): getgpt.get("error"),
                tr(lang, "risk_level"): getgpt_normalized.get("risk_level"),
                tr(lang, "risk_score_value"): getgpt_normalized.get("risk_score"),
                tr(lang, "risk_tags"): getgpt_normalized.get("risk_tags"),
                tr(lang, "country_code"): getgpt_normalized.get("country_code"),
                tr(lang, "continent"): getgpt_normalized.get("continent"),
                tr(lang, "currency"): getgpt_normalized.get("currency"),
                tr(lang, "flag"): getgpt_normalized.get("flag"),
                tr(lang, "asn_type"): getgpt_normalized.get("asn_type"),
            }
        )
    with right:
        st.subheader(tr(lang, "device_context"))
        st.write(
            {
                tr(lang, "hostname"): device.get("hostname"),
                tr(lang, "platform"): device.get("platform"),
                tr(lang, "timezone"): device.get("timezone"),
                tr(lang, "utc_offset_minutes"): device.get("utc_offset_minutes"),
                tr(lang, "locale"): device.get("locale"),
                tr(lang, "local_ips"): device.get("local_ips"),
                tr(lang, "env_proxy"): sorted((device.get("env_proxy") or {}).keys()),
                tr(lang, "tunnels"): device.get("tunnel_interfaces"),
            }
        )
        st.caption(tr(lang, "tunnels_help"))
        st.subheader(tr(lang, "proxy_context"))
        st.json(device.get("proxy_context") or {})
        st.subheader(tr(lang, "request_context"))
        st.json(report.get("request_context") or {})


def main() -> None:
    st.set_page_config(page_title="IP Risk Probe", layout="wide")

    with st.sidebar:
        language_label = st.selectbox("界面语言 / Language", list(LANGUAGES.keys()), index=0)
        lang = LANGUAGES[language_label]

    st.title(tr(lang, "page_title"))

    with st.sidebar:
        st.header(tr(lang, "run_options"))
        current_network = tr(lang, "current_network")
        specified_ip = tr(lang, "specified_ip")
        mode = st.radio(tr(lang, "analysis_target"), [current_network, specified_ip], horizontal=True)
        ip = ""
        if mode == specified_ip:
            ip = st.text_input(tr(lang, "ip_address"), placeholder="8.8.8.8")
        timeout = st.slider(tr(lang, "timeout"), min_value=1.0, max_value=60.0, value=DEFAULT_TIMEOUT_SECONDS, step=1.0, help=tr(lang, "timeout_help"))
        no_network = st.checkbox(tr(lang, "no_network"), value=False)
        with st.expander(tr(lang, "network_settings")):
            transport = st.selectbox(tr(lang, "transport"), ["auto", "curl", "urllib"])
            retries = st.selectbox(tr(lang, "retries"), [0, 1, 2], index=DEFAULT_RETRIES)
            proxy = st.text_input(tr(lang, "proxy"), type="password", placeholder="http://127.0.0.1:7897", help=tr(lang, "proxy_help"))

        run_clicked = st.button(tr(lang, "run_analysis"), type="primary", use_container_width=True)

    if run_clicked:
        st.session_state.pop("report", None)
        if mode == specified_ip and not ip.strip():
            st.error(tr(lang, "invalid_ip"))
            st.stop()
        values = {
            "ip": ip,
            "timeout": timeout,
            "no_network": no_network,
            "transport": transport,
            "retries": retries,
            "proxy": proxy,
        }
        try:
            with st.spinner(tr(lang, "spinner")):
                st.session_state["report"] = build_report(build_options(values))
        except (ValueError, OSError) as exc:
            st.error(redact_error(str(exc)))
            st.stop()

    report = st.session_state.get("report")
    if not report:
        st.info(tr(lang, "empty_state"))
        return

    show_metric_row(report, lang)
    show_data_quality(report, lang)
    st.caption(tr(lang, "report_time").format(time=report.get("generated_at") or "—"))
    st.download_button(
        tr(lang, "download_json"),
        data=json_export(report),
        file_name="ip-risk-report.json",
        mime="application/json",
    )

    tab_findings, tab_summary, tab_raw = st.tabs(
        [tr(lang, "tab_findings"), tr(lang, "tab_details"), tr(lang, "tab_raw")]
    )
    with tab_findings:
        show_findings(report, lang)
        show_requests(report, lang)
    with tab_summary:
        show_summary(report, lang)
    with tab_raw:
        st.json(report)

    st.caption(report["disclaimer"])


if __name__ == "__main__":
    main()
