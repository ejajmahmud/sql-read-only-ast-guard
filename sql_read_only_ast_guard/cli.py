"""CLI entrypoint for SQL Read Only AST Guard."""
import argparse
import json
import sys
from typing import List, Optional

from .core import SqlGuardPolicy, validate_sql


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sql-read-only-ast-guard",
        description="Enforce strict read-only SQL validation for AI agent connectors.",
    )
    parser.add_argument("--query", required=True, help="SQL query string or '-' for stdin")
    parser.add_argument("--max-limit", type=int, default=500)
    parser.add_argument("--no-require-limit", action="store_true")
    parser.add_argument("--no-cte", action="store_true")
    parser.add_argument("--no-select-star", action="store_true")
    args = parser.parse_args(argv)

    try:
        sql = sys.stdin.read() if args.query == "-" else args.query
        policy = SqlGuardPolicy(
            require_limit=not args.no_require_limit,
            max_limit=args.max_limit,
            allow_cte=not args.no_cte,
            allow_select_star=not args.no_select_star,
        )
        result = validate_sql(sql, policy)
        print(json.dumps(result.to_dict(), indent=2))
        return 0 if result.allowed else 2
    except (OSError, ValueError) as exc:
        print(json.dumps({"status": "error", "error": str(exc)}, indent=2), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
