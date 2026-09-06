from __future__ import annotations

from dataclasses import dataclass

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from qrypta.config import get_settings

bearer = HTTPBearer(auto_error=False)


@dataclass(frozen=True, slots=True)
class Principal:
    subject: str
    organization_id: str
    roles: frozenset[str]

    def require(self, permission: str) -> None:
        if "admin" not in self.roles and permission not in self.roles:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="permission denied")


async def current_principal(credentials: HTTPAuthorizationCredentials | None = Depends(bearer)) -> Principal:
    settings = get_settings()
    if credentials is None:
        if settings.environment == "development":
            return Principal("local-developer", "00000000-0000-0000-0000-000000000001", frozenset({"admin"}))
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="authentication required")
    try:
        payload = jwt.decode(credentials.credentials, settings.jwt_secret.get_secret_value(), algorithms=["HS256"], options={"require": ["sub", "org_id", "exp"]})
        return Principal(payload["sub"], payload["org_id"], frozenset(payload.get("roles", ())))
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid access token") from exc

