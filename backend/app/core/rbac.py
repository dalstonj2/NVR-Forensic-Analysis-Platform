from enum import Enum
from typing import Set, Dict


class UserRole(str, Enum):
    """Forensic System Roles."""
    ADMIN = "ADMIN"
    EXAMINER = "EXAMINER"
    REVIEWER = "REVIEWER"
    PARSER_WORKER = "PARSER_WORKER"
    AUDITOR = "AUDITOR"


class Permission(str, Enum):
    """Granular Forensic Permissions."""
    USER_MANAGE = "user:manage"
    CASE_CREATE = "case:create"
    CASE_READ = "case:read"
    CASE_UPDATE = "case:update"
    CASE_TRANSFER = "case:transfer"
    CASE_DELETE = "case:delete"
    EVIDENCE_INGEST = "evidence:ingest"
    EVIDENCE_READ = "evidence:read"
    EVIDENCE_VERIFY = "evidence:verify"
    EVIDENCE_PARSE = "evidence:parse"
    EVIDENCE_PRESERVE = "evidence:preserve"
    EVIDENCE_DEREGISTER = "evidence:deregister"
    EVIDENCE_DELETE = "evidence:delete"
    AUDIT_READ = "audit:read"


# Role to Permission Matrix
ROLE_PERMISSIONS: Dict[UserRole, Set[Permission]] = {
    UserRole.ADMIN: {
        Permission.USER_MANAGE,
        Permission.CASE_CREATE,
        Permission.CASE_READ,
        Permission.CASE_UPDATE,
        Permission.CASE_TRANSFER,
        Permission.CASE_DELETE,
        Permission.EVIDENCE_INGEST,
        Permission.EVIDENCE_READ,
        Permission.EVIDENCE_VERIFY,
        Permission.EVIDENCE_PARSE,
        Permission.EVIDENCE_PRESERVE,
        Permission.EVIDENCE_DEREGISTER,
        Permission.EVIDENCE_DELETE,
        Permission.AUDIT_READ,
    },
    UserRole.EXAMINER: {
        Permission.CASE_CREATE,
        Permission.CASE_READ,
        Permission.CASE_UPDATE,
        Permission.CASE_TRANSFER,
        Permission.CASE_DELETE,
        Permission.EVIDENCE_INGEST,
        Permission.EVIDENCE_READ,
        Permission.EVIDENCE_VERIFY,
        Permission.EVIDENCE_PARSE,
        Permission.EVIDENCE_PRESERVE,
        Permission.EVIDENCE_DEREGISTER,
        Permission.EVIDENCE_DELETE,
        Permission.AUDIT_READ,
    },
    UserRole.REVIEWER: {
        Permission.CASE_READ,
        Permission.EVIDENCE_READ,
    },
    UserRole.PARSER_WORKER: {
        Permission.EVIDENCE_READ,
        Permission.EVIDENCE_VERIFY,
        Permission.EVIDENCE_PARSE,
    },
    UserRole.AUDITOR: {
        Permission.CASE_READ,
        Permission.EVIDENCE_READ,
        Permission.EVIDENCE_VERIFY,
        Permission.AUDIT_READ,
    },
}


def get_permissions_for_role(role_name: str) -> Set[Permission]:
    """Retrieves allowed permission set for a given role name."""
    try:
        role = UserRole(role_name.upper())
        return ROLE_PERMISSIONS.get(role, set())
    except (ValueError, KeyError):
        return set()


def has_permission(role_name: str, permission: Permission) -> bool:
    """Checks if a role has the required permission."""
    return permission in get_permissions_for_role(role_name)
