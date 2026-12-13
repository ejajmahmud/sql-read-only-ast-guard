"""Core SQL lexer and read-only AST-level security validator."""
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple


FORBIDDEN_KEYWORDS = frozenset(
    {
        "INSERT",
        "UPDATE",
        "DELETE",
        "DROP",
        "ALTER",
        "CREATE",
        "TRUNCATE",
        "REPLACE",
        "MERGE",
        "GRANT",
        "REVOKE",
        "CALL",
        "EXEC",
        "EXECUTE",
        "COPY",
        "ATTACH",
        "DETACH",
        "PRAGMA",
        "VACUUM",
        "REINDEX",
        "LOCK",
        "SET",
        "SHOW",
        "USE",
        "PREPARE",
        "DEALLOCATE",
        "INTO",
    }
)

SYSTEM_CATALOGS = frozenset(
    {
        "pg_catalog",
        "information_schema",
        "sqlite_master",
        "sqlite_schema",
        "sqlite_temp_master",
        "pg_stat_activity",
        "pg_roles",
        "pg_shadow",
        "mysql",
        "performance_schema",
        "sys",
    }
)

DANGEROUS_FUNCTIONS = frozenset(
    {
        "pg_sleep",
        "pg_read_file",
        "pg_read_binary_file",
        "lo_import",
        "lo_export",
        "load_file",
        "xp_cmdshell",
        "sleep",
        "benchmark",
        "dblink",
    }
)


class SqlParseError(ValueError):
    """Raised on unterminated SQL literals or comments."""


@dataclass(frozen=True)
class SqlToken:
    """Single SQL lexical token."""

    kind: str  # WORD, NUMBER, STRING, IDENT, OP, PUNCT
    value: str
    upper: str


@dataclass(frozen=True)
class SqlGuardPolicy:
    """Validation policy for agent database connectors."""

    require_limit: bool = True
    max_limit: int = 500
    allow_cte: bool = True
    allow_explain: bool = False
    allow_select_star: bool = True
    blocked_tables: Tuple[str, ...] = ()
    extra_blocked_functions: Tuple[str, ...] = ()


@dataclass(frozen=True)
class SqlViolation:
    """Single SQL policy violation."""

    code: str
    message: str

    def to_dict(self) -> Dict[str, str]:
        return {"code": self.code, "message": self.message}


@dataclass(frozen=True)
class SqlValidationResult:
    """Outcome of validating a SQL query."""

    allowed: bool
    statement_type: str
    effective_limit: Optional[int]
    violations: Tuple[SqlViolation, ...]

    def to_dict(self) -> Dict[str, object]:
        return {
            "allowed": self.allowed,
            "statement_type": self.statement_type,
            "effective_limit": self.effective_limit,
            "violations": [v.to_dict() for v in self.violations],
        }


def tokenize_sql(sql: str) -> Tuple[List[SqlToken], bool]:
    """Lex SQL into tokens, stripping comments and flagging conditional comments."""
    tokens: List[SqlToken] = []
    has_conditional_comment = False
    i = 0
    n = len(sql)

    while i < n:
        ch = sql[i]
        if ch.isspace():
            i += 1
            continue

        # Line comment --
        if sql[i : i + 2] == "--":
            while i < n and sql[i] != "\n":
                i += 1
            continue

        # Block comment /* ... */
        if sql[i : i + 2] == "/*":
            if sql[i : i + 3] == "/*!":
                has_conditional_comment = True
            end = sql.find("*/", i + 2)
            if end == -1:
                raise SqlParseError("Unterminated block comment")
            i = end + 2
            continue

        # Single-quoted string literal
        if ch == "'":
            i += 1
            buf: List[str] = []
            closed = False
            while i < n:
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        buf.append("'")
                        i += 2
                    else:
                        i += 1
                        closed = True
                        break
                elif sql[i] == "\\" and i + 1 < n:
                    buf.append(sql[i + 1])
                    i += 2
                else:
                    buf.append(sql[i])
                    i += 1
            if not closed:
                raise SqlParseError("Unterminated string literal")
            val = "".join(buf)
            tokens.append(SqlToken("STRING", val, val))
            continue

        # Quoted identifier ("..." or `...`)
        if ch in {'"', "`"}:
            quote = ch
            i += 1
            buf = []
            closed = False
            while i < n:
                if sql[i] == quote:
                    if i + 1 < n and sql[i + 1] == quote:
                        buf.append(quote)
                        i += 2
                    else:
                        i += 1
                        closed = True
                        break
                else:
                    buf.append(sql[i])
                    i += 1
            if not closed:
                raise SqlParseError("Unterminated quoted identifier")
            val = "".join(buf)
            tokens.append(SqlToken("IDENT", val, val.upper()))
            continue

        # Numbers
        if ch.isdigit():
            start = i
            while i < n and (sql[i].isdigit() or sql[i] == "."):
                i += 1
            val = sql[start:i]
            tokens.append(SqlToken("NUMBER", val, val))
            continue

        # Words (keywords / unquoted identifiers)
        if ch.isalpha() or ch == "_":
            start = i
            while i < n and (sql[i].isalnum() or sql[i] == "_"):
                i += 1
            val = sql[start:i]
            tokens.append(SqlToken("WORD", val, val.upper()))
            continue

        # Multi-char operators
        if sql[i : i + 2] in {"<=", ">=", "<>", "!=", "::", "||"}:
            op = sql[i : i + 2]
            tokens.append(SqlToken("OP", op, op))
            i += 2
            continue

        if ch in {"(", ")", ",", ";", "."}:
            tokens.append(SqlToken("PUNCT", ch, ch))
            i += 1
            continue

        if ch in {"=", "<", ">", "+", "-", "*", "/"}:
            tokens.append(SqlToken("OP", ch, ch))
            i += 1
            continue

        raise SqlParseError(f"Unexpected SQL character: {ch!r}")

    return tokens, has_conditional_comment


def _extract_top_level_limit(tokens: Sequence[SqlToken]) -> Optional[int]:
    """Find top-level LIMIT <int> or FETCH FIRST <int> ROWS ONLY."""
    depth = 0
    for idx, tok in enumerate(tokens):
        if tok.value == "(":
            depth += 1
        elif tok.value == ")":
            depth = max(0, depth - 1)
        elif depth == 0 and tok.kind == "WORD":
            if tok.upper == "LIMIT" and idx + 1 < len(tokens):
                nxt = tokens[idx + 1]
                if nxt.kind == "NUMBER" and nxt.value.isdigit():
                    return int(nxt.value)
            if (
                tok.upper == "FETCH"
                and idx + 2 < len(tokens)
                and tokens[idx + 1].upper in {"FIRST", "NEXT"}
                and tokens[idx + 2].kind == "NUMBER"
                and tokens[idx + 2].value.isdigit()
            ):
                return int(tokens[idx + 2].value)
    return None


def validate_sql(
    sql: str, policy: Optional[SqlGuardPolicy] = None
) -> SqlValidationResult:
    """Validate a SQL query against strict read-only AST/token rules."""
    active = policy or SqlGuardPolicy()
    if not sql or not sql.strip():
        return SqlValidationResult(
            allowed=False,
            statement_type="EMPTY",
            effective_limit=None,
            violations=(SqlViolation("EMPTY_QUERY", "SQL query is empty"),),
        )

    try:
        tokens, has_cond_comment = tokenize_sql(sql)
    except SqlParseError as exc:
        return SqlValidationResult(
            allowed=False,
            statement_type="INVALID",
            effective_limit=None,
            violations=(SqlViolation("PARSE_ERROR", str(exc)),),
        )

    if not tokens:
        return SqlValidationResult(
            allowed=False,
            statement_type="EMPTY",
            effective_limit=None,
            violations=(SqlViolation("EMPTY_QUERY", "SQL query contains only comments"),),
        )

    violations: List[SqlViolation] = []
    if has_cond_comment:
        violations.append(
            SqlViolation("CONDITIONAL_COMMENT", "Executable conditional comments /*! ... */ are forbidden")
        )

    # Multi-statement smuggling check
    semicolons = [i for i, t in enumerate(tokens) if t.kind == "PUNCT" and t.value == ";"]
    if len(semicolons) > 1 or (len(semicolons) == 1 and semicolons[0] != len(tokens) - 1):
        violations.append(
            SqlViolation("MULTI_STATEMENT", "Multiple SQL statements or mid-query ';' are forbidden")
        )

    trimmed = tokens[:-1] if semicolons and semicolons[-1] == len(tokens) - 1 else tokens

    # Top-level statement classification
    idx = 0
    while idx < len(trimmed) and trimmed[idx].value == "(":
        idx += 1
    stmt_type = trimmed[idx].upper if idx < len(trimmed) else "UNKNOWN"

    allowed_starts = {"SELECT"}
    if active.allow_cte:
        allowed_starts.add("WITH")
    if active.allow_explain:
        allowed_starts.add("EXPLAIN")

    if stmt_type not in allowed_starts:
        violations.append(
            SqlViolation("NON_SELECT_STATEMENT", f"Top-level statement '{stmt_type}' is not allowed")
        )

    # Scan for forbidden DML/DDL keywords anywhere (including inside CTEs or subqueries)
    for t in trimmed:
        if t.kind == "WORD" and t.upper in FORBIDDEN_KEYWORDS:
            violations.append(
                SqlViolation("FORBIDDEN_KEYWORD", f"Write/DDL/control keyword '{t.upper}' is forbidden")
            )

    # Scan identifiers & function calls
    blocked_tables_lower = {b.lower() for b in active.blocked_tables}
    blocked_funcs_lower = DANGEROUS_FUNCTIONS | {f.lower() for f in active.extra_blocked_functions}

    for i, t in enumerate(trimmed):
        if t.kind in {"WORD", "IDENT"}:
            low = t.value.lower()
            if low in SYSTEM_CATALOGS:
                violations.append(
                    SqlViolation("SYSTEM_CATALOG_PROBE", f"Access to system catalog '{t.value}' is blocked")
                )
            if low in blocked_tables_lower:
                violations.append(
                    SqlViolation("BLOCKED_TABLE", f"Access to table '{t.value}' is blocked")
                )
            if low in blocked_funcs_lower and i + 1 < len(trimmed) and trimmed[i + 1].value == "(":
                violations.append(
                    SqlViolation("DANGEROUS_FUNCTION", f"Function '{t.value}()' is forbidden")
                )

    if not active.allow_select_star:
        for i, t in enumerate(trimmed):
            if t.kind == "OP" and t.value == "*":
                # Allow COUNT(*)
                is_count_star = (
                    i >= 2
                    and trimmed[i - 1].value == "("
                    and trimmed[i - 2].upper == "COUNT"
                )
                if not is_count_star:
                    violations.append(
                        SqlViolation("SELECT_STAR_DENIED", "Wildcard SELECT * is disallowed by policy")
                    )
                    break

    effective_limit = _extract_top_level_limit(trimmed)
    if active.require_limit:
        if effective_limit is None:
            violations.append(
                SqlViolation("MISSING_LIMIT", "Top-level SELECT must include a numeric LIMIT clause")
            )
        elif effective_limit <= 0 or effective_limit > active.max_limit:
            violations.append(
                SqlViolation(
                    "LIMIT_EXCEEDED",
                    f"LIMIT {effective_limit} must be between 1 and {active.max_limit}",
                )
            )
    elif effective_limit is not None and effective_limit > active.max_limit:
        violations.append(
            SqlViolation(
                "LIMIT_EXCEEDED",
                f"LIMIT {effective_limit} exceeds max_limit {active.max_limit}",
            )
        )

    return SqlValidationResult(
        allowed=len(violations) == 0,
        statement_type=stmt_type,
        effective_limit=effective_limit,
        violations=tuple(violations),
    )
