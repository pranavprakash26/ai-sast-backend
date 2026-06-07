"""
tests/test_code_bad.py

A deliberately vulnerable Python file used as a scan target during testing.
Every flaw here should be caught by core/parser.py.
"""

import os
import pickle
import sqlite3

# ── Hardcoded Secret (line ~15) ───────────────────────────────────────────────
SECRET_KEY   = "s3cr3t_k3y_abc123"
DATABASE_URL = "sqlite:///app.db"
API_KEY      = "sk-prod-abc123xyz"

conn   = sqlite3.connect("app.db")
cursor = conn.cursor()


# ── SQL Injection (line ~25) ──────────────────────────────────────────────────
def get_user_by_id(user_id):
    query = "SELECT * FROM users WHERE id = " + user_id
    cursor.execute(query)
    return cursor.fetchone()


def search_products(keyword):
    cursor.execute("SELECT * FROM products WHERE name = '" + keyword + "'")
    return cursor.fetchall()


# ── Command Injection (line ~38) ──────────────────────────────────────────────
def ping_host(host):
    os.system("ping -c 4 " + host)


def list_directory(path):
    os.popen("ls " + path)


# ── Insecure Deserialization (line ~48) ───────────────────────────────────────
def load_session(session_data: bytes):
    return pickle.loads(session_data)


def restore_state(raw: bytes):
    return pickle.load(raw)


# ── Safe code (should NOT be flagged) ────────────────────────────────────────
def get_user_safe(user_id: int):
    query = "SELECT * FROM users WHERE id = ?"
    cursor.execute(query, (user_id,))
    return cursor.fetchone()


def ping_host_safe(host: str):
    import subprocess, shlex
    subprocess.run(["ping", "-c", "4", shlex.quote(host)], check=True)
