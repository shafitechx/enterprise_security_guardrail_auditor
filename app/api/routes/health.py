from __future__ import annotations

from fastapi import APIRouter

from app.version import APP_VERSION, hcl2_version

router = APIRouter(tags=["health"])


@router.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "version": APP_VERSION, "python_hcl2": hcl2_version()}
