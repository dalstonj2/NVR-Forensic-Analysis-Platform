from typing import Generator, List, Callable, Optional, Union
from fastapi import Depends, HTTPException, status, Request, Query
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import decode_access_token
from app.core.rbac import Permission, UserRole, has_permission
from app.models.user import User

# HTTP Bearer token extractor
http_bearer = HTTPBearer(auto_error=False)


def get_current_user(
    request: Request,
    auth_credentials: Optional[HTTPAuthorizationCredentials] = Depends(http_bearer),
    token: Optional[str] = Query(None),
    db: Session = Depends(get_db),
) -> User:
    """
    Validates the bearer JWT token and extracts the active authenticated forensic user.
    Supports Authorization header, query parameter (?token=...), or cookie for media streams.
    """
    raw_token = None
    if auth_credentials and auth_credentials.credentials:
        raw_token = auth_credentials.credentials
    elif token:
        raw_token = token
    elif request.cookies.get("access_token"):
        raw_token = request.cookies.get("access_token")

    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials required. Please provide a valid Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    payload = decode_access_token(raw_token)
    if not payload or "sub" not in payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired forensic authentication token.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    username: str = payload["sub"]
    user = db.query(User).filter(User.username == username).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authenticated user record no longer exists.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is deactivated.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    return user


def require_roles(allowed_roles: List[Union[UserRole, str]]) -> Callable:
    """
    Role-Based Access Control (RBAC) dependency factory.
    Example: require_roles([UserRole.ADMIN, UserRole.EXAMINER])
    """
    normalized_roles = [r.value if isinstance(r, UserRole) else str(r).upper() for r in allowed_roles]

    def role_checker(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role.upper() not in normalized_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Operation requires one of the following roles: {', '.join(normalized_roles)}.",
            )
        return current_user
    
    return role_checker


def require_permission(permission: Union[Permission, str]) -> Callable:
    """
    Granular Permission Dependency factory.
    Example: require_permission(Permission.CASE_CREATE)
    """
    perm_enum = Permission(permission) if isinstance(permission, str) else permission

    def permission_checker(current_user: User = Depends(get_current_user)) -> User:
        if not current_user.has_permission(perm_enum):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied. User role '{current_user.role}' lacks permission: '{perm_enum.value}'.",
            )
        return current_user

    return permission_checker


__all__ = ["get_db", "get_current_user", "require_roles", "require_permission", "http_bearer"]
