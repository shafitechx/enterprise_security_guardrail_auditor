from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.schemas.api import SettingsOut, SettingsUpdate
from app.services import settings as service

router = APIRouter(prefix="/api/settings", tags=["settings"])


@router.get("", response_model=SettingsOut)
def read_settings(request: Request, db: Session = Depends(get_db)):
    return service.read_settings(db, request.app.state.settings)


@router.put("", response_model=SettingsOut)
def update_settings(body: SettingsUpdate, request: Request, db: Session = Depends(get_db)):
    return service.update_settings(db, request.app.state.settings, body)
