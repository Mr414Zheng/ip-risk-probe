"""Trusted proxy header parsing and client IP extraction."""

from __future__ import annotations

import ipaddress
from typing import Any

from .intel import normalize_ip


def parse_headers(header_items: list[str]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for item in header_items:
        if ":" not in item:
            continue
        key, value = item.split(":", 1)
        headers[key.strip().lower()] = value.strip()
    return headers


def is_trusted_proxy(ip: str, trusted_cidrs: list[str]) -> bool:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for cidr in trusted_cidrs:
        try:
            if address in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


def extract_client_ip_from_headers(
    peer_ip: str | None,
    headers: dict[str, str],
    trusted_cidrs: list[str],
) -> dict[str, Any]:
    """按可信代理链规则推断客户端 IP。

    只有连接对端 IP 属于 trusted_cidrs 时，才采纳代理头。这样可以避免客户端
    直接伪造 X-Forwarded-For 影响判定。
    """
    normalized_peer = normalize_ip(peer_ip)
    if not normalized_peer:
        return {"trusted": False, "client_ip": None, "reason": "missing_or_invalid_peer_ip"}
    if not is_trusted_proxy(normalized_peer, trusted_cidrs):
        return {"trusted": False, "client_ip": normalized_peer, "reason": "peer_not_trusted"}

    candidates: list[str] = []
    if headers.get("cf-connecting-ip"):
        candidates.append(headers["cf-connecting-ip"])
    if headers.get("true-client-ip"):
        candidates.append(headers["true-client-ip"])
    if headers.get("x-real-ip"):
        candidates.append(headers["x-real-ip"])
    if headers.get("x-forwarded-for"):
        candidates.extend(part.strip() for part in headers["x-forwarded-for"].split(","))

    clean_candidates = [ip for ip in (normalize_ip(value) for value in candidates) if ip]
    if not clean_candidates:
        return {"trusted": True, "client_ip": normalized_peer, "reason": "no_valid_forwarded_ip"}

    # 从右往左跳过可信代理，取最靠近真实客户端的非可信地址。
    for candidate in reversed(clean_candidates):
        if not is_trusted_proxy(candidate, trusted_cidrs):
            return {"trusted": True, "client_ip": candidate, "reason": "trusted_header_chain"}
    return {"trusted": True, "client_ip": clean_candidates[0], "reason": "all_candidates_trusted"}
