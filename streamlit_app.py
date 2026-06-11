"""Optional Streamlit UI for daily IP Risk Probe checks."""

from __future__ import annotations

import json
from typing import Any

import streamlit as st

from ipriskprobe.headers import extract_client_ip_from_headers, parse_headers
from ipriskprobe.models import ProbeOptions
from ipriskprobe.report import build_report


def json_export(report: dict[str, Any]) -> str:
    return json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True)


def split_lines(value: str) -> list[str]:
    return [line.strip() for line in value.splitlines() if line.strip()]


def build_options(form_values: dict[str, Any]) -> ProbeOptions:
    headers = split_lines(form_values["headers_text"])
    trusted_cidrs = [
        item.strip()
        for part in form_values["trusted_cidrs"].replace("\n", ",").split(",")
        if (item := part.strip())
    ]
    return ProbeOptions(
        ip=form_values["ip"] or None,
        timeout=form_values["timeout"],
        no_network=form_values["no_network"],
        supported_countries=form_values["supported_countries"] or None,
        peer_ip=form_values["peer_ip"] or None,
        trusted_proxy_cidr=trusted_cidrs,
        header=headers,
    )


def show_metric_row(report: dict[str, Any]) -> None:
    risk = report["risk"]
    intel = report["ip_intel_summary"]
    columns = st.columns(4)
    columns[0].metric("Risk score", f"{risk['score']}/100")
    columns[1].metric("Verdict", risk["verdict"])
    columns[2].metric("Public IP", report.get("public_ip") or "unknown")
    columns[3].metric("Country", intel.get("country") or "unknown")


def show_findings(report: dict[str, Any]) -> None:
    findings = report["risk"]["findings"]
    if not findings:
        st.success("No obvious high-risk signal found.")
        return
    for item in findings:
        with st.container(border=True):
            st.write(f"**[{item['severity']}] +{item['points']} {item['title']}**")
            st.caption(item["detail"])


def show_summary(report: dict[str, Any]) -> None:
    intel = report["ip_intel_summary"]
    header = report["trusted_header_resolution"]
    device = report["device_context"]

    left, right = st.columns(2)
    with left:
        st.subheader("IP intelligence")
        st.write(
            {
                "reverse_dns": report.get("reverse_dns"),
                "region": intel.get("region"),
                "city": intel.get("city"),
                "timezone": intel.get("timezone"),
                "org": intel.get("org"),
                "asn": intel.get("asn"),
                "countries_seen": intel.get("countries_seen"),
                "flags": intel.get("flags"),
            }
        )
    with right:
        st.subheader("Trusted headers")
        st.write(header)
        st.subheader("Device context")
        st.write(
            {
                "hostname": device.get("hostname"),
                "platform": device.get("platform"),
                "timezone": device.get("timezone"),
                "utc_offset_minutes": device.get("utc_offset_minutes"),
                "locale": device.get("locale"),
                "local_ips": device.get("local_ips"),
                "env_proxy": sorted((device.get("env_proxy") or {}).keys()),
            }
        )


def show_header_preview(peer_ip: str, trusted_cidrs_text: str, headers_text: str) -> None:
    trusted_cidrs = [
        item.strip()
        for part in trusted_cidrs_text.replace("\n", ",").split(",")
        if (item := part.strip())
    ]
    resolution = extract_client_ip_from_headers(peer_ip or None, parse_headers(split_lines(headers_text)), trusted_cidrs)
    st.write(resolution)


def main() -> None:
    st.set_page_config(page_title="IP Risk Probe", layout="wide")
    st.title("IP Risk Probe")

    with st.sidebar:
        st.header("Run options")
        mode = st.radio("Analysis target", ["Current network", "Specified IP"], horizontal=True)
        ip = ""
        if mode == "Specified IP":
            ip = st.text_input("IP address", placeholder="8.8.8.8")
        timeout = st.slider("Request timeout", min_value=1.0, max_value=15.0, value=4.0, step=0.5)
        supported_countries = st.text_input("Supported countries", placeholder="US,JP,SG")
        no_network = st.checkbox("No network mode", value=False)

        st.header("Trusted proxy headers")
        peer_ip = st.text_input("Peer IP", placeholder="203.0.113.10")
        trusted_cidrs = st.text_area("Trusted proxy CIDRs", placeholder="203.0.113.0/24")
        headers_text = st.text_area(
            "HTTP headers",
            placeholder="X-Forwarded-For: 198.51.100.8, 203.0.113.10",
            height=110,
        )
        preview_headers = st.checkbox("Preview header resolution", value=False)
        run_clicked = st.button("Run analysis", type="primary", use_container_width=True)

    if preview_headers:
        with st.expander("Header resolution preview", expanded=True):
            show_header_preview(peer_ip, trusted_cidrs, headers_text)

    if run_clicked:
        values = {
            "ip": ip,
            "timeout": timeout,
            "supported_countries": supported_countries,
            "no_network": no_network,
            "peer_ip": peer_ip,
            "trusted_cidrs": trusted_cidrs,
            "headers_text": headers_text,
        }
        with st.spinner("Running IP risk analysis..."):
            st.session_state["report"] = build_report(build_options(values))

    report = st.session_state.get("report")
    if not report:
        st.info("Choose options in the sidebar and run an analysis.")
        return

    show_metric_row(report)
    st.download_button(
        "Download JSON",
        data=json_export(report),
        file_name="ip-risk-report.json",
        mime="application/json",
    )

    tab_findings, tab_summary, tab_raw = st.tabs(["Findings", "Details", "Raw JSON"])
    with tab_findings:
        show_findings(report)
    with tab_summary:
        show_summary(report)
    with tab_raw:
        st.json(report)

    st.caption(report["disclaimer"])


if __name__ == "__main__":
    main()
