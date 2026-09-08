"""Small data models passed across IP Risk Probe modules."""

from __future__ import annotations

import dataclasses

from .config import DEFAULT_RETRIES, DEFAULT_TIMEOUT_SECONDS


@dataclasses.dataclass
class Finding:
    severity: str
    points: int
    title: str
    detail: str


@dataclasses.dataclass
class ProbeOptions:
    ip: str | None = None
    timeout: float = DEFAULT_TIMEOUT_SECONDS
    no_network: bool = False
    supported_countries: str | None = None
    peer_ip: str | None = None
    trusted_proxy_cidr: list[str] = dataclasses.field(default_factory=list)
    header: list[str] = dataclasses.field(default_factory=list)
    retries: int = DEFAULT_RETRIES
    transport: str = "auto"
    proxy: str | None = None
