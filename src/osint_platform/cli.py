from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .image_osint import ImageOsintError, analyze_image


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="osint", description="Local-first OSINT tools")
    command = parser.add_subparsers(dest="command", required=True)
    image = command.add_parser("image", help="Analyze user-supplied images")
    image_command = image.add_subparsers(dest="image_command", required=True)
    analyze = image_command.add_parser("analyze", help="Preserve and inspect one local image")
    analyze.add_argument("path", type=Path)
    analyze.add_argument("--case-id", default="default")
    analyze.add_argument("--data-dir", type=Path, default=Path(".osint-data"))
    analyze.add_argument("--max-bytes", type=int, default=25 * 1024 * 1024)
    analyze.add_argument("--max-pixels", type=int, default=50_000_000)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        result = analyze_image(
            args.path,
            args.data_dir,
            case_id=args.case_id,
            max_bytes=args.max_bytes,
            max_pixels=args.max_pixels,
        )
    except ImageOsintError as error:
        print(json.dumps({"status": "error", "error": str(error)}), file=sys.stderr)
        return 2

    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0
