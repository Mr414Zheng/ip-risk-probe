"""IP Risk Probe 的可选 Streamlit 可视化界面。"""

from __future__ import annotations

import json
from typing import Any

import streamlit as st

from ipriskprobe.models import ProbeOptions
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
        "supported_countries": "支持地区代码",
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
        "supported_countries": "Supported countries",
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
    },
}

VERDICT_LABELS = {
    "zh": {
        "allow_like": "类似允许通过",
        "allow_with_monitoring": "允许但建议监控",
        "challenge_or_manual_review": "建议挑战或人工审核",
        "block_like": "类似阻断",
    },
    "en": {
        "allow_like": "Allow-like",
        "allow_with_monitoring": "Allow with monitoring",
        "challenge_or_manual_review": "Challenge or manual review",
        "block_like": "Block-like",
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
        supported_countries=form_values["supported_countries"] or None,
    )


def show_metric_row(report: dict[str, Any], lang: str) -> None:
    risk = report["risk"]
    intel = report["ip_intel_summary"]
    unknown = tr(lang, "unknown")
    columns = st.columns(4)
    columns[0].metric(tr(lang, "risk_score"), f"{risk['score']}/100")
    columns[1].metric(tr(lang, "verdict"), VERDICT_LABELS[lang].get(risk["verdict"], risk["verdict"]))
    columns[2].metric(tr(lang, "public_ip"), report.get("public_ip") or unknown)
    columns[3].metric(tr(lang, "country"), intel.get("country") or unknown)


def show_findings(report: dict[str, Any], lang: str) -> None:
    findings = report["risk"]["findings"]
    if not findings:
        st.success(tr(lang, "no_findings"))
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
            }
        )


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
        timeout = st.slider(tr(lang, "timeout"), min_value=1.0, max_value=15.0, value=4.0, step=0.5)
        supported_countries = st.text_input(tr(lang, "supported_countries"), placeholder="US,JP,SG")
        no_network = st.checkbox(tr(lang, "no_network"), value=False)

        run_clicked = st.button(tr(lang, "run_analysis"), type="primary", use_container_width=True)

    if run_clicked:
        values = {
            "ip": ip,
            "timeout": timeout,
            "supported_countries": supported_countries,
            "no_network": no_network,
        }
        with st.spinner(tr(lang, "spinner")):
            st.session_state["report"] = build_report(build_options(values))

    report = st.session_state.get("report")
    if not report:
        st.info(tr(lang, "empty_state"))
        return

    show_metric_row(report, lang)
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
    with tab_summary:
        show_summary(report, lang)
    with tab_raw:
        st.json(report)

    st.caption(report["disclaimer"])


if __name__ == "__main__":
    main()
