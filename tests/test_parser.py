"""
tests/test_parser.py

Unit tests for core/parser.py — verifies the AST walker catches known
vulnerability patterns and ignores safe equivalents.

Run with:  pytest tests/test_parser.py -v
"""

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from core.parser import parse_source


# ── Helper ────────────────────────────────────────────────────────────────────

def types_found(source: str) -> set[str]:
    return {v.vulnerability_type for v in parse_source(source)}


# ── SQL Injection ─────────────────────────────────────────────────────────────

def test_sql_injection_string_concat():
    src = '''
import sqlite3
conn = sqlite3.connect("app.db")
cur = conn.cursor()
def get_user(uid):
    cur.execute("SELECT * FROM users WHERE id = " + uid)
'''
    assert "SQL Injection" in types_found(src)


def test_sql_injection_parameterized_is_safe():
    src = '''
import sqlite3
cur = None
def get_user(uid):
    cur.execute("SELECT * FROM users WHERE id = ?", (uid,))
'''
    assert "SQL Injection" not in types_found(src)


# ── Hardcoded Secrets ─────────────────────────────────────────────────────────

def test_hardcoded_secret_key():
    src = 'SECRET_KEY = "supersecret123"'
    assert "Hardcoded Secret" in types_found(src)


def test_hardcoded_api_key():
    src = 'API_KEY = "sk-prod-abc123"'
    assert "Hardcoded Secret" in types_found(src)


def test_hardcoded_password():
    src = 'password = "hunter2"'
    assert "Hardcoded Secret" in types_found(src)


def test_env_variable_is_safe():
    src = '''
import os
SECRET_KEY = os.environ.get("SECRET_KEY")
'''
    assert "Hardcoded Secret" not in types_found(src)


# ── Command Injection ─────────────────────────────────────────────────────────

def test_os_system_concat():
    src = '''
import os
def ping(host):
    os.system("ping " + host)
'''
    assert "Command Injection" in types_found(src)


def test_subprocess_list_is_safe():
    src = '''
import subprocess, shlex
def ping(host):
    subprocess.run(["ping", shlex.quote(host)], check=True)
'''
    assert "Command Injection" not in types_found(src)


# ── Insecure Deserialization ──────────────────────────────────────────────────

def test_pickle_loads():
    src = '''
import pickle
def load(data):
    return pickle.loads(data)
'''
    assert "Insecure Deserialization" in types_found(src)


def test_json_loads_is_safe():
    src = '''
import json
def load(data):
    return json.loads(data)
'''
    assert "Insecure Deserialization" not in types_found(src)


# ── Line numbers ──────────────────────────────────────────────────────────────

def test_correct_line_number_reported():
    src = '''\
import sqlite3
cur = None

def search(term):
    cur.execute("SELECT * FROM items WHERE name = " + term)
'''
    findings = parse_source(src)
    sqli = [f for f in findings if f.vulnerability_type == "SQL Injection"]
    assert len(sqli) == 1
    assert sqli[0].line_number == 5


# ── No false positives on clean file ─────────────────────────────────────────

def test_clean_file_has_no_findings():
    src = '''\
import os, json, subprocess, shlex

SECRET_KEY = os.environ.get("SECRET_KEY", "")

def get_user(uid: int):
    import sqlite3
    conn = sqlite3.connect("app.db")
    cur  = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = ?", (uid,))
    return cur.fetchone()

def run_command(host: str):
    subprocess.run(["ping", shlex.quote(host)], check=True)

def deserialise(raw: str):
    return json.loads(raw)
'''
    assert len(parse_source(src)) == 0
