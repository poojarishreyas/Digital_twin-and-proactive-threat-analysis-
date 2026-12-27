"""Entry point: python -m harness --twin <name>  (or set TWIN_NAME)."""
import argparse
import os

from .server import serve


def main() -> None:
    parser = argparse.ArgumentParser(description="MCP server exposing the twin security tools.")
    parser.add_argument("--twin", default=os.environ.get("TWIN_NAME", "shop"),
                        help="Name of the twin to investigate (default: $TWIN_NAME or 'shop').")
    parser.add_argument("--mode", choices=["full", "review"], default="full",
                        help="full: all 9 tools. review: read tools, note and submit_finding only; "
                             "the checker does all active testing.")
    args = parser.parse_args()
    serve(args.twin, mode=args.mode)


if __name__ == "__main__":
    main()
