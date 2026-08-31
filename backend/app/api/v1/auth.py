from datetime import timedelta
from typing import List
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.deps import get_db, get_current_user, require_roles, require_permission
from app.core.config import settings
from app.core.security import verify_password, create_access_token, hash_password
from app.core.rbac import UserRole, Permission, get_permissions_for_role
from app.models.user import User
from app.schemas.user import UserLogin, UserCreate, UserResponse, TokenResponse

router = APIRouter()


@router.post("/login", response_model=TokenResponse)
def login(login_data: UserLogin, db: Session = Depends(get_db)):
    """Authenticates a forensic user and issues an access JWT token."""
    user = db.query(User).filter(User.username == login_data.username).first()
    if not user or not verify_password(login_data.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account has been deactivated. Contact forensic lab administrator.",
        )

    token = create_access_token(data={"sub": user.username, "role": user.role, "uid": user.id})
    return TokenResponse(
        access_token=token,
        token_type="bearer",
        expires_in_minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES,
        user=UserResponse.model_validate(user),
    )


@router.post("/token", response_model=TokenResponse)
def login_token(login_data: UserLogin, db: Session = Depends(get_db)):
    """Token generation endpoint for API clients and automated pipelines."""
    return login(login_data, db=db)


@router.get("/me", response_model=UserResponse)
def get_current_user_profile(current_user: User = Depends(get_current_user)):
    """Retrieves profile and active permissions of the authenticated user."""
    return current_user


@router.get("/me/permissions", response_model=List[str])
def get_current_user_permissions(current_user: User = Depends(get_current_user)):
    """Returns the list of granular permissions granted to the authenticated user's role."""
    perms = get_permissions_for_role(current_user.role)
    return sorted([p.value for p in perms])


@router.post("/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def create_user(
    user_in: UserCreate,
    db: Session = Depends(get_db),
    admin_user: User = Depends(require_permission(Permission.USER_MANAGE)),
):
    """Admin-only endpoint to provision new forensic examiner or viewer credentials."""
    existing = db.query(User).filter(User.username == user_in.username).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Username '{user_in.username}' already exists.",
        )
    
    new_user = User(
        username=user_in.username,
        hashed_password=hash_password(user_in.password),
        full_name=user_in.full_name,
        role=UserRole(user_in.role.upper()).value,
        is_active=True,
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    return new_user
