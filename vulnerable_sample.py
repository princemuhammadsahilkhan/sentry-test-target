"""Intentionally vulnerable sample code for SAST testing.

This file contains obvious security issues that Semgrep's security-audit rules
should detect. It's used by integration tests to validate that the SAST scanner
correctly parses Semgrep output and creates Finding records.
"""

import sqlite3
import subprocess

# Issue 1: Hardcoded secret (should be flagged by security-audit)
DATABASE_PASSWORD = "super_secret_password_123"  # noqa: S105
API_KEY = "sk-1234567890abcdef"  # noqa: S105


def vulnerable_sql_query(user_id: str) -> list:
    """SQL injection vulnerability: string concatenation in query.

    This is a classic SQL injection risk. A proper fix would use
    parameterized queries.
    """
    conn = sqlite3.connect(":memory:")
    cursor = conn.cursor()

    # Issue 2: SQL concatenation (should be flagged)
    query = f"SELECT * FROM users WHERE id = {user_id}"  # noqa: S608
    cursor.execute(query)
    return cursor.fetchall()


def vulnerable_command_execution(user_input: str) -> str:
    """Command injection vulnerability: unsanitized shell execution.

    User input is passed directly to the shell, allowing injection.
    """
    # Issue 3: Unsafe subprocess call (should be flagged)
    result = subprocess.run(  # noqa: S602
        f"echo {user_input}", shell=True, capture_output=True, text=True
    )
    return result.stdout
