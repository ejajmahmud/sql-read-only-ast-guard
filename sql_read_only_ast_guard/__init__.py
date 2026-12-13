"""SQL Read Only AST Guard: pure-Python SQL lexer & read-only statement validator."""
from .core import (
    DANGEROUS_FUNCTIONS,
    FORBIDDEN_KEYWORDS,
    SYSTEM_CATALOGS,
    SqlGuardPolicy,
    SqlParseError,
    SqlToken,
    SqlValidationResult,
    SqlViolation,
    tokenize_sql,
    validate_sql,
)

__version__ = "0.1.0"
__all__ = [
    "DANGEROUS_FUNCTIONS",
    "FORBIDDEN_KEYWORDS",
    "SYSTEM_CATALOGS",
    "SqlGuardPolicy",
    "SqlParseError",
    "SqlToken",
    "SqlValidationResult",
    "SqlViolation",
    "tokenize_sql",
    "validate_sql",
]
