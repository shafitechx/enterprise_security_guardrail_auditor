"""Architecture tests: dashboard is API-only (L10, REQUIREMENTS §14.2) and app code never executes input (§15)."""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
FORBIDDEN_DASHBOARD_IMPORTS = ("sqlalchemy", "sqlite3", "app.models", "app.core.database", "app.services")
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__"}
FORBIDDEN_MODULES = {"subprocess", "pty", "pickle", "marshal", "shelve"}


def imported_modules(source: str) -> set[str]:
    mods: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            mods.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            mods.add(node.module)
            mods.update(f"{node.module}.{a.name}" for a in node.names)
    return mods


def _is_session_module(module: str) -> bool:
    """Any module path with a component naming a session (sqlalchemy.orm.session, app.db.session, sessionmaker…)."""
    return any("session" in part.lower() for part in module.split("."))


def dashboard_violations(source: str) -> list[str]:
    """§14.2: the dashboard may not import sqlalchemy, app.models, app.core.database or any backend session module.
    Conservatively (D105) it may import nothing from the backend package ``app`` at all: HTTP is its only channel."""
    return sorted(m for m in imported_modules(source)
                  if any(m == f or m.startswith(f + ".") for f in FORBIDDEN_DASHBOARD_IMPORTS)
                  or m == "app" or m.startswith("app.") or _is_session_module(m))


def execution_violations(source: str) -> list[str]:
    found = []
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in FORBIDDEN_CALLS:
            found.append(f"call:{node.func.id}")
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in {"system", "popen"}:
            found.append(f"call:{node.func.attr}")
    found += [f"import:{m}" for m in imported_modules(source) if m.split(".")[0] in FORBIDDEN_MODULES]
    return found


def _py_files(folder: str) -> list[Path]:
    return sorted((REPO_ROOT / folder).rglob("*.py"))


def test_L10_dashboard_does_not_import_backend_database_layer():
    """L10: dashboard source must not import sqlalchemy / app.models / app.core.database / sessions."""
    files = _py_files("dashboard")
    assert {p.name for p in files} >= {"app.py", "api_client.py", "views.py"}, "dashboard/ modules missing"
    problems = {str(p.relative_to(REPO_ROOT)): v for p in files if (v := dashboard_violations(p.read_text()))}
    assert problems == {}


@pytest.mark.parametrize("snippet", [
    "import sqlalchemy", "from sqlalchemy.orm import Session", "from app.models import Scan",
    "import app.core.database", "from app.core import database", "from app.services.scans import x", "import sqlite3",
    "from app.api.deps import get_db", "import app", "from app import models", "from app.db.session import SessionLocal",
    "from sqlalchemy.orm.session import Session", "import mybackend.session", "from app.engine.risk import risk_summary",
])
def test_L10_checker_detects_violations(snippet):
    """L10: the checker itself fires on a synthetic violating dashboard module."""
    assert dashboard_violations(snippet)


def test_app_code_never_executes_code_or_spawns_processes():
    problems = {str(p.relative_to(REPO_ROOT)): v for p in _py_files("app") if (v := execution_violations(p.read_text()))}
    assert problems == {}


@pytest.mark.parametrize("snippet", ["eval('1')", "exec('x=1')", "import subprocess", "os.system('ls')", "import pickle"])
def test_execution_checker_detects_violations(snippet):
    assert execution_violations(snippet)


FORBIDDEN_EVALUATOR_IMPORTS = ("hcl2", "lark", "app.engine.parser")


def evaluator_violations(source: str) -> list[str]:
    found = [f"import:{m}" for m in imported_modules(source)
             if any(m == f or m.startswith(f + ".") for f in FORBIDDEN_EVALUATOR_IMPORTS)]
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Attribute) and node.attr in {"raw_block", "_raw_block"}:
            found.append(f"attr:{node.attr}")
        if isinstance(node, ast.Constant) and node.value in {"raw_block", "_raw_block", "__is_block__"}:
            found.append(f"const:{node.value}")
    return found


def test_evaluators_never_consume_raw_parser_output():
    """Evaluators may not import the parser/hcl2 or read raw_block (REQUIREMENTS §7.2)."""
    files = _py_files("app/engine/evaluators")
    assert files, "app/engine/evaluators package missing"
    problems = {str(p.relative_to(REPO_ROOT)): v for p in files if (v := evaluator_violations(p.read_text()))}
    assert problems == {}


@pytest.mark.parametrize("snippet", [
    "import hcl2", "from app.engine.parser import parse_hcl", "x = r.raw_block", "getattr(r, 'raw_block')",
    "from lark import Tree", "v.get('__is_block__')",
])
def test_evaluator_checker_detects_violations(snippet):
    assert evaluator_violations(snippet)


@pytest.mark.parametrize("snippet", [
    "import httpx", "import streamlit as st", "import plotly.graph_objects as go", "from dashboard import views",
    "from dashboard.api_client import ApiClient", "import json",
])
def test_L10_checker_allows_api_client_dependencies(snippet):
    """L10: the checker does not flag what an HTTP-only client legitimately needs."""
    assert dashboard_violations(snippet) == []


def test_L10_dashboard_reaches_backend_only_through_api_client():
    """L10: only dashboard/api_client.py may import an HTTP library; the pages go through it."""
    roots, modules = {"httpx", "requests", "aiohttp", "urllib3", "socket"}, ("urllib.request", "http.client")

    def is_http(m: str) -> bool:
        return m.split(".")[0] in roots or any(m == h or m.startswith(h + ".") for h in modules)

    users = {p.name for p in _py_files("dashboard") if any(is_http(m) for m in imported_modules(p.read_text()))}
    assert users == {"api_client.py"}
