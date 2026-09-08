"""Local device and Windows network context collection."""

from __future__ import annotations

import locale
import platform
import re
import socket
import subprocess
import time
from typing import Any

from .proxy import proxy_environment


def collect_device_context(resolve_hostname: bool = True) -> dict[str, Any]:
    hostname = socket.gethostname()
    local_ips: list[str] = []
    try:
        if platform.system() == "Darwin":
            output = subprocess.check_output(["/sbin/ifconfig"], timeout=3, text=True, stderr=subprocess.DEVNULL)
            local_ips.extend(re.findall(r"\binet6?\s+([^\s]+)", output))
        elif resolve_hostname:
            for family, _, _, _, sockaddr in socket.getaddrinfo(hostname, None):
                if family in (socket.AF_INET, socket.AF_INET6):
                    local_ips.append(str(sockaddr[0]))
    except (OSError, subprocess.SubprocessError):
        pass

    try:
        tunnel_interfaces = [name for _, name in socket.if_nameindex() if re.fullmatch(r"(?:utun|tun|tap)\d+", name)]
    except (AttributeError, OSError):
        tunnel_interfaces = []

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
        "env_proxy": proxy_environment(),
        "tunnel_interfaces": tunnel_interfaces,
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
