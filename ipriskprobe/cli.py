"""Argument parsing and process behavior for the legacy CLI."""

from __future__ import annotations

import argparse

from .config import DEFAULT_RETRIES, DEFAULT_TIMEOUT_SECONDS
from .models import ProbeOptions
from .renderers import print_table, render_json
from .report import build_report


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="查询当前电脑网络公网 IP 信息，并按 OpenAI 风格做多信号风险估算。"
    )
    parser.add_argument("--ip", help="跳过公网 IP 探测，直接分析指定 IP。")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_SECONDS, help="单个网络请求超时秒数。")
    parser.add_argument("--retries", type=int, choices=(0, 1, 2), default=DEFAULT_RETRIES, help="暂时性连接失败的重试次数，默认 1；不自动重试限流或拒绝访问。")
    parser.add_argument("--transport", choices=("auto", "curl", "urllib"), default="auto", help="请求方式；auto 在 Mac 优先使用系统 curl，其他平台使用 urllib。")
    parser.add_argument("--proxy", help="本次请求使用的代理地址，例如 http://127.0.0.1:7897；留空时沿用环境或系统配置。")
    parser.add_argument("--no-network", action="store_true", help="不访问外部网络，只输出本机信号和可传入参数。")
    parser.add_argument("--json", action="store_true", help="输出完整 JSON 报告。")
    parser.add_argument(
        "--supported-countries",
        help="逗号分隔的允许国家/地区代码，例如 US,JP,SG。命中列表外会提高风险分。",
    )
    parser.add_argument("--peer-ip", help="分析 HTTP 代理头时的连接对端 IP。")
    parser.add_argument(
        "--trusted-proxy-cidr",
        action="append",
        default=[],
        help="可信代理网段，可重复传入。例如 --trusted-proxy-cidr 203.0.113.0/24。",
    )
    parser.add_argument(
        "--header",
        action="append",
        default=[],
        help='要分析的 HTTP 请求头，可重复传入。例如 --header "X-Forwarded-For: 1.2.3.4, 10.0.0.2"。',
    )
    return parser.parse_args(argv)


def options_from_args(args: argparse.Namespace) -> ProbeOptions:
    return ProbeOptions(
        ip=args.ip,
        timeout=args.timeout,
        no_network=args.no_network,
        supported_countries=args.supported_countries,
        peer_ip=args.peer_ip,
        trusted_proxy_cidr=args.trusted_proxy_cidr,
        header=args.header,
        retries=args.retries,
        transport=args.transport,
        proxy=args.proxy,
    )


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    try:
        report = build_report(options_from_args(args))
    except (ValueError, OSError) as exc:
        print(f"无法开始分析：{exc}")
        return 2
    if args.json:
        print(render_json(report))
    else:
        print_table(report)
    return 0
