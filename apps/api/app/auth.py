from dataclasses import dataclass
from functools import lru_cache

import jwt
from fastapi import HTTPException, Request, status
from jwt import PyJWKClient
from jwt.exceptions import PyJWKClientConnectionError

from app.settings import Settings


@dataclass(frozen=True)
class Identity:
    subject: str
    email: str
    role: str


def resolve_role(email: str, settings: Settings) -> str:
    normalized = email.strip().lower()
    if normalized in settings.emails("owner_emails"):
        return "owner"
    if normalized in settings.emails("operator_emails"):
        return "operator"
    return "viewer"


@lru_cache(maxsize=8)
def jwks_client(url: str) -> PyJWKClient:
    return PyJWKClient(url, cache_jwk_set=True, lifespan=3600, timeout=3)


def _header_token(request: Request, name: str) -> str | None:
    value = request.headers.get(name, "").strip()
    return value or None


def _decode_access_token(token: str, settings: Settings, audiences: list[str], require_subject: bool):
    key = jwks_client(settings.jwks_url).get_signing_key_from_jwt(token).key
    required = ["exp", "iss", "aud"]
    if require_subject:
        required.append("sub")
    return jwt.decode(
        token,
        key,
        algorithms=["RS256"],
        issuer=settings.cf_access_issuer,
        audience=audiences,
        options={"require": required},
        leeway=30,
    )


def _user_identity(claims: dict, settings: Settings) -> Identity:
    subject = claims.get("sub")
    email = claims.get("email", "")
    if not isinstance(subject, str) or not subject or not isinstance(email, str) or not email:
        raise ValueError("invalid identity claims")
    return Identity(subject, email, resolve_role(email, settings))


def current_identity(request: Request) -> Identity:
    settings: Settings = request.app.state.settings
    injected = _header_token(request, "cf-access-jwt-assertion")
    forwarded = _header_token(request, "x-hs-user-access-jwt")
    if not injected and settings.app_env == "development" and settings.app_mode == "mock":
        return Identity("local-development", "local@development.invalid", "owner")
    if not injected:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Access assertion required")
    try:
        claims = _decode_access_token(injected, settings, settings.access_audiences, False)
        email = claims.get("email", "")
        if isinstance(email, str) and email:
            return _user_identity(claims, settings)
        common_name = claims.get("common_name")
        if not isinstance(common_name, str) or not common_name.strip():
            raise ValueError("invalid service token claims")
        if not forwarded or not settings.user_access_audiences:
            raise ValueError("trusted proxy user assertion required")
        user_claims = _decode_access_token(
            forwarded, settings, settings.user_access_audiences, True
        )
        return _user_identity(user_claims, settings)
    except PyJWKClientConnectionError as error:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE, "Access signing keys unavailable"
        ) from error
    except HTTPException:
        raise
    except Exception as error:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid Access assertion") from error


def require_role(identity: Identity, *roles: str) -> Identity:
    if identity.role not in roles:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Insufficient role")
    return identity
