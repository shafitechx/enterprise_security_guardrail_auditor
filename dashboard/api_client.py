"""HTTP client for the GuardRail API. The dashboard's ONLY channel to the backend (REQUIREMENTS §14.2).

Every non-2xx response is turned into ``ApiError(code, message)`` from the API's structured shape
``{"error": {"code", "message", [scan_id]}}``. Transport failures become ``API_UNREACHABLE`` (a dashboard-side
code, never sent by the API). No response text other than the structured fields is ever shown.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

import httpx

DEFAULT_API_BASE_URL = "http://127.0.0.1:8000"
UNREACHABLE = "API_UNREACHABLE"
UNEXPECTED = "UNEXPECTED_RESPONSE"


def api_base_url() -> str:
    return os.environ.get("API_BASE_URL", DEFAULT_API_BASE_URL).rstrip("/")


@dataclass
class ApiError(Exception):
    status: int | None
    code: str
    message: str
    scan_id: int | None = None

    def __str__(self) -> str:
        return f"{self.code}: {self.message}"


class ApiClient:
    def __init__(self, base_url: str | None = None, http: httpx.Client | None = None, timeout: float = 60.0) -> None:
        self.base_url = (base_url or api_base_url()).rstrip("/")
        self._http = http or httpx.Client(base_url=self.base_url, timeout=timeout)

    # ------------------------------------------------------------------ transport
    def _request(self, method: str, path: str, **kwargs: Any) -> Any:
        try:
            response = self._http.request(method, path, **kwargs)
        except httpx.HTTPError:
            raise ApiError(None, UNREACHABLE, f"The API at {self.base_url} is not reachable. Start it with `make api`.") from None
        if response.is_success:
            return response.json()
        try:
            err = response.json()["error"]
            raise ApiError(response.status_code, str(err["code"]), str(err["message"]), err.get("scan_id"))
        except (ValueError, KeyError, TypeError):
            raise ApiError(response.status_code, UNEXPECTED, f"Unexpected response (HTTP {response.status_code}).") from None

    # ------------------------------------------------------------------ endpoints (§14.1)
    def health(self) -> dict[str, Any]:
        return self._request("GET", "/health")

    def list_controls(self, **filters: str | None) -> list[dict[str, Any]]:
        return self._request("GET", "/api/controls", params={k: v for k, v in filters.items() if v})

    def get_control(self, control_id: int) -> dict[str, Any]:
        return self._request("GET", f"/api/controls/{control_id}")

    def update_control(self, control_id: int, changes: dict[str, Any]) -> dict[str, Any]:
        return self._request("PUT", f"/api/controls/{control_id}", json=changes)

    def archive_control(self, control_id: int) -> dict[str, Any]:
        return self._request("POST", f"/api/controls/{control_id}/archive")

    def list_policies(self) -> list[dict[str, Any]]:
        return self._request("GET", "/api/policies")

    def get_policy(self, policy_id: int) -> dict[str, Any]:
        return self._request("GET", f"/api/policies/{policy_id}")

    def create_policy(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/policies", json=payload)

    def update_policy(self, policy_id: int, changes: dict[str, Any]) -> dict[str, Any]:
        return self._request("PUT", f"/api/policies/{policy_id}", json=changes)

    def create_scan(self, filename: str, content: bytes, policy_id: int) -> dict[str, Any]:
        return self._request("POST", "/api/scans", files={"file": (filename, content)},
                             data={"policy_id": str(policy_id)})

    def list_scans(self) -> list[dict[str, Any]]:
        return self._request("GET", "/api/scans")

    def get_scan(self, scan_id: int) -> dict[str, Any]:
        return self._request("GET", f"/api/scans/{scan_id}")

    def get_findings(self, scan_id: int) -> list[dict[str, Any]]:
        return self._request("GET", f"/api/scans/{scan_id}/findings")

    def get_settings(self) -> dict[str, Any]:
        return self._request("GET", "/api/settings")

    def create_control(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/controls", json=payload)


@lru_cache(maxsize=8)
def shared_client(base_url: str) -> ApiClient:
    """One ApiClient (and one httpx connection pool) per API base URL for the whole dashboard process, instead of
    a new, never-closed pool on every Streamlit rerun (audit C3, D119)."""
    return ApiClient(base_url)
