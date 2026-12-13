from collections.abc import Callable
from typing import Annotated

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import get_db
from app.core.security import decode_access_token
from app.models.user import User


VALID_ROLES = {"admin", "security_analyst", "viewer"}

oauth2_scheme = OAuth2PasswordBearer(
    tokenUrl=f"{settings.API_V1_PREFIX}/auth/login"
)


def get_current_user(
    token: Annotated[str, Depends(oauth2_scheme)],
    db: Annotated[Session, Depends(get_db)],
) -> User:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired authentication credentials.",
        headers={"WWW-Authenticate": "Bearer"},
    )

    try:
        payload = decode_access_token(token)
        subject = payload.get("sub")

        if not subject or not str(subject).isdigit():
            raise credentials_exception

    except (jwt.InvalidTokenError, ValueError, TypeError):
        raise credentials_exception

    user = db.query(User).filter(User.id == int(subject)).first()

    if user is None or not user.is_active:
        raise credentials_exception

    if user.role not in VALID_ROLES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account has an invalid role.",
        )

    return user


def require_roles(*allowed_roles: str) -> Callable:
    if not allowed_roles or not set(allowed_roles).issubset(VALID_ROLES):
        raise ValueError("One or more RBAC roles are invalid.")

    def role_checker(
        current_user: Annotated[User, Depends(get_current_user)],
    ) -> User:
        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You do not have permission to perform this action.",
            )

        return current_user

    return role_checker


AdminUser = Annotated[User, Depends(require_roles("admin"))]

AnalystUser = Annotated[
    User,
    Depends(require_roles("admin", "security_analyst")),
]

AuthenticatedUser = Annotated[
    User,
    Depends(require_roles("admin", "security_analyst", "viewer")),
]
