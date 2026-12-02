"""
roles.py
========

Role-based access control. Deny by default: if an action isn't in the
PERMISSIONS map, no role can perform it.

The point of having this in its own module (rather than `if role == "..."`
sprinkled through the code) is that the entire access policy fits on
one screen and a code reviewer can audit it in one pass.

Note: RBAC is the FIRST gate. The second gate is cryptographic -- e.g.
auditors are never wrapped to with DEKs, so even if RBAC was bypassed,
they could not decrypt anything. Belt and braces.
"""

from __future__ import annotations

from enum import Enum


class Role(str, Enum):
    RESEARCHER = "researcher"
    CLINICIAN  = "clinician"
    AUDITOR    = "auditor"


# The full permission map. One source of truth.
PERMISSIONS: dict[str, set[Role]] = {
    # Authentication
    "login":                       {Role.RESEARCHER, Role.CLINICIAN, Role.AUDITOR},

    # Data plane
    "upload_patient_data":         {Role.CLINICIAN},
    "retrieve_own_patient_data":   {Role.CLINICIAN},
    "decrypt_research_data":       {Role.RESEARCHER},
    "publish_finding":             {Role.RESEARCHER},

    # Audit plane
    "verify_signature":            {Role.AUDITOR, Role.RESEARCHER},
    "verify_integrity":            {Role.AUDITOR},
    "view_audit_log":              {Role.AUDITOR},
    "verify_audit_chain":          {Role.AUDITOR},

    # Read-only listings (everyone can see record IDs; only auditors see users)
    "list_records":                {Role.AUDITOR, Role.CLINICIAN, Role.RESEARCHER},
    "list_users":                  {Role.AUDITOR},
}


def is_allowed(role: str, permission: str) -> bool:
    """Check if a role holds a permission."""
    if permission not in PERMISSIONS:
        return False  # unknown permissions fail closed
    try:
        return Role(role) in PERMISSIONS[permission]
    except ValueError:
        return False  # unknown role


def require(role: str, permission: str) -> None:
    """Raise PermissionError if the role lacks the permission."""
    if not is_allowed(role, permission):
        raise PermissionError(
            f"Role '{role}' is not authorised for action '{permission}'")
