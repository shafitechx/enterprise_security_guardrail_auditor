"""GuardRail Streamlit dashboard (skeleton). Talks to the FastAPI backend over HTTP only (API_BASE_URL).

The full six-page dashboard is built in Phase 7. This module must never import the database layer
(enforced by tests/architecture/test_dashboard_boundary.py).
"""
from __future__ import annotations

import os

import httpx
import streamlit as st

API_BASE_URL = os.environ.get("API_BASE_URL", "http://127.0.0.1:8000").rstrip("/")

st.set_page_config(page_title="GuardRail", layout="wide")
st.title("GuardRail — Enterprise Security Guardrail Auditor")
st.caption(f"API: {API_BASE_URL} · local-only, no authentication")

try:
    resp = httpx.get(f"{API_BASE_URL}/health", timeout=5)
    resp.raise_for_status()
    st.success(f"API healthy — version {resp.json().get('version')}")
except httpx.HTTPError:
    st.error("API not reachable. Start it with `make api`.")
