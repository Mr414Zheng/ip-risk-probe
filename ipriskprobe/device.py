"""Local device and Windows network context collection."""

from __future__ import annotations

import locale
import os
import platform
import re
import socket
import subprocess
import time
from typing import Any


def collect_device_context() -> dict[str, Any]:
    hostname = socket.gethostname()
    local_ips: list[str] = []
    try:
        for family, _, _, _, sockaddr in socket.getaddrinfo(hostname, None):
            if family in (socket.AF_INET, socket.AF_INET6):
                local_ips.append(str(sockaddr[0]))
    except socket.gaierror:
        pass

    try:
        locale_name = locale.getlocale()[0]
    except Exception:  # noqa: BLE001 - 平台差异不应阻断诊断。
        locale_name = None

    return {
        "hostname": hostname,
        "platform": platform.platform(),
        "python": platform.python_version(),
        "timezone": time.tzname,
        "utc_offset_minutes": -time.timezone // 60,
        "locale": locale_name,
        "local_ips": sorted(set(local_ips)),
        "env_proxy": {
            key: os.environ.get(key)
            for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")
            if os.environ.get(key)
        },
    }


def collect_windows_network_hint() -> dict[str, Any]:
    if platform.system().lower() != "windows":
        return {"available": False, "reason": "not_windows"}
    try:
        output = subprocess.check_output(
            ["ipconfig", "/all"],
            timeout=5,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except Exception as exc:  # noqa: BLE001
        return {"available": False, "reason": str(exc)}

    dns_servers = re.findall(r"DNS Servers[ .]*: ([^\r\n]+)", output)
    dhcp_enabled = "DHCP Enabled" in output and "Yes" in output
    return {
        "available": True,
        "dhcp_enabled_hint": dhcp_enabled,
        "dns_servers_first_lines": dns_servers[:5],
    }
