"""Idempotent seeding (REQUIREMENTS §5).

* Controls: insert missing control_keys only; existing rows (and user edits) are never touched.
* Policies: insert missing policy_keys only. Policy-control associations are created ONLY when the policy
  itself is first inserted, so a control the user removed from a seeded policy is never re-added.
* Settings: insert missing keys only; values changed through PUT /api/settings are preserved.
"""
from __future__ import annotations

import copy

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Policy, SecurityControl, SystemSetting, utcnow
from app.seed.data import SEED_CONTROLS, SEED_POLICIES, SEED_SETTINGS


def seed_database(session: Session) -> dict[str, int]:
    inserted = {"controls": 0, "policies": 0, "settings": 0}

    existing_controls = {c.control_key: c for c in session.scalars(select(SecurityControl))}
    for data in SEED_CONTROLS:
        if data["control_key"] in existing_controls:
            continue
        now = utcnow()
        control = SecurityControl(**copy.deepcopy(data), status="ACTIVE", created_at=now, updated_at=now)
        session.add(control)
        existing_controls[control.control_key] = control
        inserted["controls"] += 1
    session.flush()

    existing_policies = set(session.scalars(select(Policy.policy_key)))
    for data in SEED_POLICIES:
        if data["policy_key"] in existing_policies:
            continue  # never re-seed associations of an existing policy
        now = utcnow()
        policy = Policy(policy_key=data["policy_key"], name=data["name"], description=data["description"],
                        status="ACTIVE", created_at=now, updated_at=now)
        policy.controls = [existing_controls[k] for k in data["control_keys"] if k in existing_controls]
        session.add(policy)
        inserted["policies"] += 1

    existing_settings = set(session.scalars(select(SystemSetting.key)))
    for key, value in SEED_SETTINGS.items():
        if key not in existing_settings:
            session.add(SystemSetting(key=key, value=copy.deepcopy(value)))
            inserted["settings"] += 1

    session.commit()
    return inserted
