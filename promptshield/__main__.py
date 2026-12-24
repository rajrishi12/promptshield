"""CLI for synthetic examples or text received on stdin."""
import argparse
import json
from pathlib import Path
import sys

from .evaluation import evaluate, load_cases
from .guard import MAX_INPUT_CHARS, assess


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="promptshield")
    sub = parser.add_subparsers(dest="command", required=True)
    inspect = sub.add_parser("inspect", help="read text from stdin; output metadata only")
    inspect.add_argument("--show-sanitized", action="store_true", help="include redacted allowed text; use only with synthetic input")
    evaluation = sub.add_parser("evaluate", help="run a labeled synthetic dataset")
    evaluation.add_argument("dataset", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "inspect":
            result, safe_payload = assess(sys.stdin.read(MAX_INPUT_CHARS + 1))
            output = result.to_dict()
            if args.show_sanitized and safe_payload is not None:
                output["sanitized_text"] = safe_payload
        else:
            output = evaluate(load_cases(args.dataset))
    except (OSError, ValueError, TypeError) as exc:
        # Input errors may include raw values or paths; avoid echoing exception strings.
        print(f"promptshield: {type(exc).__name__}: invalid or unreadable input", file=sys.stderr)
        return 2
    print(json.dumps(output, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
