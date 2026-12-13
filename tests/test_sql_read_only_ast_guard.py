"""Unit tests for sql_read_only_ast_guard."""
import io
import json
import unittest
from contextlib import redirect_stdout

from sql_read_only_ast_guard import (
    SqlGuardPolicy,
    SqlParseError,
    tokenize_sql,
    validate_sql,
)
from sql_read_only_ast_guard.cli import main


class TestSqlReadOnlyAstGuard(unittest.TestCase):
    def test_valid_select_and_cte_with_limit(self) -> None:
        res = validate_sql(
            "WITH active AS (SELECT id FROM users WHERE ok = 1) "
            "SELECT id FROM active LIMIT 25;"
        )
        self.assertTrue(res.allowed)
        self.assertEqual(res.statement_type, "WITH")
        self.assertEqual(res.effective_limit, 25)

    def test_blocks_multi_statement_smuggling_and_write_cte(self) -> None:
        res1 = validate_sql("SELECT id FROM users LIMIT 10; DROP TABLE users;")
        self.assertFalse(res1.allowed)
        codes1 = {v.code for v in res1.violations}
        self.assertIn("MULTI_STATEMENT", codes1)
        self.assertIn("FORBIDDEN_KEYWORD", codes1)

        res2 = validate_sql("WITH del AS (DELETE FROM users RETURNING id) SELECT * FROM del LIMIT 5")
        self.assertFalse(res2.allowed)
        self.assertIn("FORBIDDEN_KEYWORD", {v.code for v in res2.violations})

    def test_ignores_keywords_inside_string_literals(self) -> None:
        res = validate_sql("SELECT id FROM logs WHERE msg = 'DROP TABLE; pg_sleep(5)' LIMIT 10")
        self.assertTrue(res.allowed)

    def test_blocks_system_catalogs_dangerous_funcs_and_missing_limit(self) -> None:
        res = validate_sql("SELECT pg_sleep(10), table_name FROM information_schema.tables")
        self.assertFalse(res.allowed)
        codes = {v.code for v in res.violations}
        self.assertIn("SYSTEM_CATALOG_PROBE", codes)
        self.assertIn("DANGEROUS_FUNCTION", codes)
        self.assertIn("MISSING_LIMIT", codes)

    def test_limit_cap_and_select_star_policy(self) -> None:
        policy = SqlGuardPolicy(max_limit=100, allow_select_star=False)
        res = validate_sql("SELECT * FROM orders LIMIT 500", policy)
        self.assertFalse(res.allowed)
        codes = {v.code for v in res.violations}
        self.assertIn("SELECT_STAR_DENIED", codes)
        self.assertIn("LIMIT_EXCEEDED", codes)

        ok = validate_sql("SELECT COUNT(*) FROM orders LIMIT 1", policy)
        self.assertTrue(ok.allowed)

    def test_unterminated_literal_and_conditional_comment(self) -> None:
        with self.assertRaises(SqlParseError):
            tokenize_sql("SELECT 'abc")
        res = validate_sql("SELECT /*!50000 1 */ LIMIT 1")
        self.assertFalse(res.allowed)
        self.assertIn("CONDITIONAL_COMMENT", {v.code for v in res.violations})

    def test_cli_exit_codes(self) -> None:
        out_ok = io.StringIO()
        with redirect_stdout(out_ok):
            rc_ok = main(["--query", "SELECT 1 LIMIT 1"])
        self.assertEqual(rc_ok, 0)
        self.assertTrue(json.loads(out_ok.getvalue())["allowed"])

        out_bad = io.StringIO()
        with redirect_stdout(out_bad):
            rc_bad = main(["--query", "DELETE FROM users"])
        self.assertEqual(rc_bad, 2)


if __name__ == "__main__":
    unittest.main()
