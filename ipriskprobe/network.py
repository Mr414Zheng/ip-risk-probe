"""可诊断的 HTTP 请求与 IP 情报采集；Mac 优先使用系统 curl。"""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import http.client
import math
from pathlib import Path
import platform
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .config import DEFAULT_RETRIES, GETGPT_ANALYZE_IP_ENDPOINT, INTEL_ENDPOINTS, PUBLIC_IP_ENDPOINTS, USER_AGENT
from .intel import country_code, has_risk_signal, intel_fields, normalize_getgpt_intel, normalize_ip, parse_cloudflare_trace, parse_json
from .proxy import ProxySettings, redact_error, redact_proxy


MAX_BODY_BYTES = 512_000
TRANSIENT_ERRORS = {"timeout", "tls_timeout", "connection_error", "proxy_connection_error", "incomplete_response", "server_error"}


def http_error_type(status: int | None) -> str | None:
    if status == 429:
        return "rate_limited"
    if status == 407:
        return "proxy_auth_required"
    if status in {401, 403}:
        return "access_denied"
    if status and status >= 500:
        return "server_error"
    if status and status >= 400:
        return "http_error"
    if status and status >= 300:
        return "redirect_error"
    return None


class NetworkClient:
    def __init__(self, timeout: float, retries: int = DEFAULT_RETRIES, transport: str = "auto", proxy: str | None = None):
        if not math.isfinite(timeout) or not 1 <= timeout <= 60:
            raise ValueError("请求超时须在 1～60 秒之间。")
        if retries not in {0, 1, 2}:
            raise ValueError("重试次数须为 0、1 或 2。")
        if transport not in {"auto", "curl", "urllib"}:
            raise ValueError("请求方式须为 auto、curl 或 urllib。")
        self.timeout = timeout
        self.retries = retries
        self.proxy = ProxySettings(proxy)
        self.curl = "/usr/bin/curl" if platform.system() == "Darwin" and Path("/usr/bin/curl").is_file() else shutil.which("curl")
        self.transport = "curl" if transport == "auto" and platform.system() == "Darwin" and self.curl else "urllib" if transport == "auto" else transport
        if self.transport == "curl" and not self.curl:
            raise ValueError("未找到 curl，请选择 urllib 或安装 curl。")

    def describe(self) -> dict[str, Any]:
        return {
            "timeout_seconds": self.timeout, "retries": self.retries, "transport": self.transport,
            "python_tls": ssl.OPENSSL_VERSION, "proxy": self.proxy.describe(),
        }

    def _curl_get(self, url: str, proxy: str | None) -> dict[str, Any]:
        def quote(value: str) -> str:
            return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'

        # 通过标准输入传入代理，避免认证信息出现在进程参数中；禁用 curlrc 和隐式环境回退。
        config = f"proxy = {quote(proxy or '')}\nnoproxy = \"\"\n"
        with tempfile.TemporaryDirectory(prefix="iprisk-http-") as directory:
            body_path = Path(directory) / "body"
            headers_path = Path(directory) / "headers"
            command = [
                str(self.curl), "-q", "--config", "-", "--silent", "--show-error", "--location", "--max-redirs", "3",
                "--proto", "=http,https", "--proto-redir", "=https" if url.startswith("https:") else "=http,https",
                "--connect-timeout", str(self.timeout), "--max-time", str(self.timeout),
                "--max-filesize", str(MAX_BODY_BYTES), "--user-agent", USER_AGENT,
                "--output", str(body_path), "--dump-header", str(headers_path),
                "--write-out", "%{http_code}\t%{time_namelookup}\t%{time_connect}\t%{time_appconnect}\t%{time_total}", url,
            ]
            try:
                result = subprocess.run(command, input=config, capture_output=True, text=True, timeout=self.timeout + 2, check=False)
            except subprocess.TimeoutExpired:
                return {"status": None, "body": None, "error": "请求超过总时间限制", "error_type": "timeout"}
            except OSError as exc:
                return {"status": None, "body": None, "error": redact_error(str(exc)), "error_type": "transport_error"}
            values = result.stdout.strip().split("\t")
            metadata = dict(zip(("http_code", "time_namelookup", "time_connect", "time_appconnect", "time_total"), values)) if len(values) == 5 else {}
            status = int(metadata.get("http_code") or 0) or None
            timings = {
                key: round(float(metadata.get(source) or 0) * 1000)
                for key, source in (("dns_ms", "time_namelookup"), ("connect_ms", "time_connect"), ("tls_ms", "time_appconnect"), ("total_ms", "time_total"))
            }
            body = body_path.read_bytes()[:MAX_BODY_BYTES].decode("utf-8", errors="replace") if body_path.exists() else None
            headers = {}
            if headers_path.exists():
                for line in headers_path.read_text(encoding="utf-8", errors="replace").splitlines():
                    key, separator, value = line.partition(":")
                    if separator and key.lower() in {"retry-after", "x-rl", "x-ttl"}:
                        headers[key.lower()] = value.strip()
            error_type = http_error_type(status)
            error = f"HTTP {status}" if error_type else None
            if result.returncode:
                error_type = {
                    5: "proxy_dns_error", 6: "dns_error", 7: "proxy_connection_error" if proxy else "connection_error",
                    18: "incomplete_response", 28: "timeout", 35: "tls_error", 60: "certificate_error",
                    47: "redirect_error", 63: "response_too_large", 97: "proxy_error",
                }.get(result.returncode, "transport_error")
                if result.returncode == 28 and url.startswith("https:") and timings["connect_ms"] > 0 and timings["tls_ms"] == 0:
                    error_type = "tls_timeout"
                error = redact_error(result.stderr.strip()) or f"curl 退出码 {result.returncode}"
            if not status and not error:
                error, error_type = "没有收到有效 HTTP 响应", "invalid_response"
            return {"status": status, "body": body, "error": error, "error_type": error_type, "timings": timings, "rate_limit": headers}

    def _urllib_get(self, url: str, proxy: str | None) -> dict[str, Any]:
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        authority = None
        authorization = None
        if proxy:
            parsed = urllib.parse.urlsplit(proxy)
            if parsed.scheme != "http":
                return {"status": None, "body": None, "error": "此代理协议需要 curl，请切换请求方式。", "error_type": "unsupported_proxy"}
            host = parsed.hostname or ""
            authority = f"[{host}]" if ":" in host else host
            authority += f":{parsed.port or 80}"
            if parsed.username is not None:
                credentials = f"{urllib.parse.unquote(parsed.username)}:{urllib.parse.unquote(parsed.password or '')}"
                authorization = "Basic " + base64.b64encode(credentials.encode()).decode()

        class FixedRoute(urllib.request.BaseHandler):
            handler_order = 100

            def http_open(self, req):
                if authority:
                    if authorization:
                        req.add_unredirected_header("Proxy-Authorization", authorization)
                    req.set_proxy(authority, "http")

            https_open = http_open

        class SecureRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                if urllib.parse.urlsplit(newurl).scheme not in {"http", "https"} or (req.full_url.startswith("https:") and not newurl.startswith("https:")):
                    raise ValueError("不允许跳转到非 HTTP 协议或将 HTTPS 降级。")
                return super().redirect_request(req, fp, code, msg, headers, newurl)

        # 初次请求和重定向均走同一代理，不能因构造了新 Request 而悄悄改为直连。
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), FixedRoute(), SecureRedirect())
        try:
            with opener.open(request, timeout=self.timeout) as response:
                body = response.read(MAX_BODY_BYTES + 1)
                if len(body) > MAX_BODY_BYTES:
                    return {"status": response.status, "body": None, "error": "响应超过大小限制", "error_type": "response_too_large"}
                return {"status": response.status, "body": body.decode("utf-8", errors="replace"), "error": None, "error_type": None}
        except urllib.error.HTTPError as exc:
            try:
                try:
                    body = exc.read(MAX_BODY_BYTES).decode("utf-8", errors="replace")
                except (OSError, http.client.HTTPException):
                    body = None
                return {
                    "status": exc.code, "body": body,
                    "error": f"HTTP {exc.code}: {exc.reason}", "error_type": http_error_type(exc.code),
                    "rate_limit": {key.lower(): exc.headers.get(key) for key in ("Retry-After", "X-Rl", "X-Ttl") if exc.headers.get(key)},
                }
            finally:
                exc.close()
        except (OSError, ValueError, http.client.HTTPException) as exc:
            reason = getattr(exc, "reason", exc)
            message = redact_error(str(exc))
            if isinstance(reason, ssl.SSLCertVerificationError):
                kind = "certificate_error"
            elif isinstance(reason, socket.gaierror):
                kind = "dns_error"
            elif "handshake" in message.lower() and "timed out" in message.lower():
                kind = "tls_timeout"
            elif isinstance(reason, TimeoutError) or "timed out" in message.lower():
                kind = "timeout"
            elif isinstance(reason, ssl.SSLError):
                kind = "tls_error"
            elif isinstance(reason, http.client.HTTPException):
                kind = "incomplete_response"
            elif isinstance(reason, ValueError):
                kind = "invalid_response"
            else:
                kind = "proxy_connection_error" if proxy else "connection_error"
            return {"status": None, "body": None, "error": message, "error_type": kind}

    def get(self, url: str) -> dict[str, Any]:
        started = time.monotonic()
        attempts = []
        if self.proxy.unresolved_pac:
            return {"status": None, "body": None, "error": "检测到自动代理配置，请显式填写代理地址后重试。", "error_type": "proxy_configuration", "duration_ms": 0, "attempts": [], "transport": self.transport}
        selected_proxy = self.proxy.proxy_for(url)
        request = self._curl_get if self.transport == "curl" else self._urllib_get
        for attempt in range(self.retries + 1):
            attempt_start = time.monotonic()
            result = request(url, selected_proxy)
            attempts.append({
                "number": attempt + 1, "transport": self.transport, "status": result["status"],
                "error_type": result.get("error_type"), "elapsed_ms": round((time.monotonic() - attempt_start) * 1000),
                "timings": result.get("timings", {}),
            })
            limits = result.get("rate_limit") or {}
            if result.get("error_type") not in TRANSIENT_ERRORS or attempt == self.retries or limits.get("retry-after") or limits.get("x-rl") == "0":
                break
            time.sleep(0.5)
        result.update({
            "duration_ms": round((time.monotonic() - started) * 1000), "attempts": attempts,
            "transport": self.transport, "request_proxy": redact_proxy(selected_proxy) if selected_proxy else None,
        })
        return result


def http_get(url: str, timeout: float) -> tuple[int | None, str | None, str | None]:
    result = NetworkClient(timeout, retries=0).get(url)
    return result["status"], result.get("body"), result.get("error")


def payload_error(result: dict[str, Any], kind: str, message: str) -> None:
    result.update(error_type=kind, error=redact_error(message), usable=False)


def collect_public_ips(timeout: float, *, client: NetworkClient | None = None) -> dict[str, dict[str, Any]]:
    client = client or NetworkClient(timeout)
    def collect(item):
        name, (url, mode) = item
        result = client.get(url)
        body = result.pop("body", None)
        parsed = parse_cloudflare_trace(body) if mode == "cloudflare_trace" else parse_json(body)
        observed_ip = normalize_ip(parsed.get("ip")) if not result.get("error") else None
        geo = country_code(parsed.get("loc")) if mode == "cloudflare_trace" else country_code(parsed.get("country_iso")) or country_code(parsed.get("country_code")) or country_code(parsed.get("country"))
        result.update(ip=observed_ip, country=geo if observed_ip else None, raw=parsed, usable=bool(observed_ip))
        if not observed_ip and not result.get("error"):
            payload_error(result, "invalid_response", "接口未返回有效公网 IP。")
        return name, result
    with ThreadPoolExecutor(max_workers=3) as pool:
        return dict(pool.map(collect, PUBLIC_IP_ENDPOINTS.items()))


def collect_ip_intel(ip: str, timeout: float, *, client: NetworkClient | None = None) -> dict[str, dict[str, Any]]:
    client = client or NetworkClient(timeout)
    def collect(item):
        name, template = item
        result = client.get(template.format(ip=ip))
        payload = parse_json(result.pop("body", None))
        result.update(raw=payload, usable=False)
        if not result.get("error"):
            observed_ip = normalize_ip(payload.get("ip") or payload.get("query"))
            if payload.get("error") or payload.get("status") == "fail":
                payload_error(result, "api_error", str(payload.get("reason") or payload.get("message") or payload.get("error")))
            elif (payload.get("ip") or payload.get("query")) and observed_ip != ip:
                payload_error(result, "ip_mismatch", "接口返回的 IP 与被分析 IP 不一致，未采纳此结果。")
            elif not any(intel_fields(payload).values()) and not any(isinstance(payload.get(key), bool) for key in ("proxy", "hosting")):
                payload_error(result, "invalid_response", "接口未返回可用 IP 情报，可能是空响应、登录页或访问限制页面。")
            else:
                result["usable"] = True
        return name, result
    with ThreadPoolExecutor(max_workers=3) as pool:
        return dict(pool.map(collect, INTEL_ENDPOINTS.items()))


def collect_getgpt_intel(ip: str, timeout: float, *, client: NetworkClient | None = None) -> dict[str, Any]:
    client = client or NetworkClient(timeout)
    result = client.get(GETGPT_ANALYZE_IP_ENDPOINT.format(ip=ip))
    payload = parse_json(result.pop("body", None))
    result.update(raw=payload, usable=False)
    if not result.get("error"):
        normalized = normalize_getgpt_intel(payload)
        if not normalized["available"]:
            payload_error(result, "api_error" if payload else "invalid_response", str(payload.get("message") or payload.get("error") or "接口未返回有效风险数据。"))
        elif normalized.get("ip") and normalized["ip"] != ip:
            payload_error(result, "ip_mismatch", "接口返回的 IP 与被分析 IP 不一致，未采纳此结果。")
        elif not (country_code(normalized.get("country_code")) or normalized.get("isp") or normalized.get("asn") or has_risk_signal(normalized)):
            payload_error(result, "invalid_response", "接口响应缺少可用的地理、网络身份或风险字段。")
        else:
            result["usable"] = True
    return result


def collect_reverse_dns(ip: str | None, timeout: float = 5) -> dict[str, Any]:
    if not ip:
        return {"hostname": None, "error_type": "not_requested"}
    started = time.monotonic()
    try:
        # 单独子进程限制 DNS 等待时间，避免系统解析器长时间阻塞整份报告。
        result = subprocess.run(
            [sys.executable, "-c", "import socket,sys; print(socket.gethostbyaddr(sys.argv[1])[0])", ip],
            capture_output=True, text=True, timeout=timeout, check=False,
        )
        return {"hostname": result.stdout.strip() if result.returncode == 0 else None, "error_type": None if result.returncode == 0 else "dns_lookup_failed", "duration_ms": round((time.monotonic() - started) * 1000)}
    except subprocess.TimeoutExpired:
        return {"hostname": None, "error_type": "dns_timeout", "duration_ms": round((time.monotonic() - started) * 1000)}
    except OSError:
        return {"hostname": None, "error_type": "dns_lookup_failed", "duration_ms": round((time.monotonic() - started) * 1000)}


def reverse_dns(ip: str | None, timeout: float = 5) -> str | None:
    return collect_reverse_dns(ip, timeout)["hostname"]
