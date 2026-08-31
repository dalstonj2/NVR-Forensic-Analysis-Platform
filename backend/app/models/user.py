from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, Boolean, DateTime
from app.core.database import Base


class User(Base):
    """Forensic Platform User Entity with Role-Based Access Control."""
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(64), unique=True, index=True, nullable=False)
    hashed_password = Column(String(256), nullable=False)
    full_name = Column(String(128), nullable=False)
    role = Column(String(32), default="EXAMINER", nullable=False)  # ADMIN, EXAMINER, VIEWER
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)

    def has_permission(self, permission: str) -> bool:
        """Checks whether the user has a specific granular forensic permission."""
        from app.core.rbac import has_permission, Permission
        if isinstance(permission, str):
            try:
                permission = Permission(permission)
            except ValueError:
                return False
        return has_permission(self.role, permission)

    def __repr__(self) -> str:
        return f"<User(username='{self.username}', role='{self.role}')>"
