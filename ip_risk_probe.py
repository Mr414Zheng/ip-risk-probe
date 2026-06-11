#!/usr/bin/env python3
"""Backward-compatible CLI entrypoint for IP Risk Probe."""

from __future__ import annotations

import sys

from ipriskprobe.cli import main


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
