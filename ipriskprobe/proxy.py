"""解析环境与 macOS 代理配置；只输出脱敏信息，不更改网络设置。"""

from __future__ import annotations

import os
import platform
import re
import subprocess
import urllib.parse
import urllib.request
from typing import Any


PROXY_ENV_KEYS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy")


def normalize_proxy_url(value: str) -> str:
    value = value.strip()
    if any(character in value for character in ("\n", "\r", "\x00")):
        raise ValueError("代理地址不能包含换行或控制字符。")
    if "://" not in value:
        value = "http://" + value
    parsed = urllib.parse.urlsplit(value)
    if parsed.scheme not in {"http", "https", "socks5", "socks5h"} or not parsed.hostname:
        raise ValueError("代理地址须使用 http、https、socks5 或 socks5h，例如 http://127.0.0.1:7897。")
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise ValueError("代理地址只应包含协议、主机和端口，不应包含路径或查询参数。")
    try:
        parsed.port
    except ValueError as exc:
        raise ValueError("代理端口无效。") from exc
    return value


def redact_proxy(value: str) -> str:
    try:
        parsed = urllib.parse.urlsplit(value if "://" in value else "http://" + value)
        hostname = parsed.hostname or "unknown"
        host = f"[{hostname}]" if ":" in hostname else hostname
        port = f":{parsed.port}" if parsed.port else ""
        auth = "***@" if parsed.username is not None or parsed.password is not None else ""
        return f"{parsed.scheme}://{auth}{host}{port}"
    except ValueError:
        return "[invalid proxy address]"


def redact_error(message: str) -> str:
    return re.sub(r"(?i)([a-z][a-z0-9+.-]*://)[^\s/@]+@", r"\1***@", message)


def proxy_environment() -> dict[str, str]:
    return {
        key: "configured" if key.lower() == "no_proxy" else redact_proxy(os.environ[key])
        for key in PROXY_ENV_KEYS if os.environ.get(key)
    }


class ProxySettings:
    def __init__(self, explicit: str | None = None):
        self.environment = urllib.request.getproxies_environment()
        self.system: dict[str, str] = {}
        self.macos_settings: dict[str, Any] = {}
        self.pac_enabled = False
        self.system_read_error: str | None = None
        if platform.system() == "Darwin":
            try:
                import _scproxy
                self.system = _scproxy._get_proxies()
                self.macos_settings = _scproxy._get_proxy_settings()
                result = subprocess.run(["/usr/sbin/scutil", "--proxy"], capture_output=True, text=True, timeout=3, check=False)
                self.pac_enabled = bool(re.search(r"(?:ProxyAutoConfigEnable|ProxyAutoDiscoveryEnable)\s*:\s*1", result.stdout))
                if result.returncode:
                    self.system_read_error = "system_proxy_read_failed"
            except (ImportError, OSError, subprocess.TimeoutExpired):
                self.system_read_error = "system_proxy_read_failed"
        elif not self.environment:
            self.system = urllib.request.getproxies()

        if explicit:
            address = normalize_proxy_url(explicit)
            self.proxies = {"http": address, "https": address}
            self.source = "explicit"
        elif any(key in self.environment for key in ("http", "https", "all", "socks")):
            self.proxies = dict(self.environment)
            self.source = "environment"
        else:
            self.proxies = dict(self.system)
            if self.environment.get("no"):
                self.proxies["no"] = self.environment["no"]
            self.source = "macos_system" if platform.system() == "Darwin" and self.system else "system" if self.system else "none"
        self.unresolved_pac = self.pac_enabled and self.source == "none"

    def proxy_for(self, url: str) -> str | None:
        parsed = urllib.parse.urlsplit(url)
        hostname = parsed.hostname or ""
        if self.source != "explicit":
            if self.proxies.get("no") and urllib.request.proxy_bypass_environment(hostname, self.proxies):
                return None
            if self.source == "macos_system" and urllib.request._proxy_bypass_macosx_sysconf(hostname, self.macos_settings):
                return None
            if self.source == "system" and urllib.request.proxy_bypass(hostname):
                return None
        address = self.proxies.get(parsed.scheme) or self.proxies.get("all") or self.proxies.get("socks")
        if not address:
            return None
        if address.startswith("socks://"):
            address = "socks5h://" + address[len("socks://"):]
        return normalize_proxy_url(address)

    def describe(self) -> dict[str, Any]:
        def safe(values):
            return {key: redact_proxy(value) for key, value in values.items() if key != "no"}
        return {
            "source": self.source,
            "effective_proxies": safe(self.proxies),
            "environment_proxies": safe(self.environment),
            "system_proxies": safe(self.system),
            "no_proxy_configured": bool(self.proxies.get("no")),
            "pac_enabled": self.pac_enabled,
            "pac_requires_explicit_proxy": self.unresolved_pac,
            "system_read_error": self.system_read_error,
        }
