"""Command line entry point: ``mail-guard``."""
from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from . import __version__, audit


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mail-guard",
        description="Read-only email authentication check: SPF (with the 10-lookup limit), DMARC, DKIM key strength, MX hosts, MTA-STS and TLS-RPT. No dependencies, sends no mail.",
        epilog="Exit code: 0 all good, 1 warnings, 2 failures, 64 bad command line.",
    )
    p.add_argument("--version", action="version", version="mail-guard " + __version__)
    audit.add_arguments(p)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return audit.run(args)
    except KeyboardInterrupt:
        sys.stderr.write("interrupted\n")
        return 130
    except BrokenPipeError:
        return 0
