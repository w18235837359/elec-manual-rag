"""Authentication routes: login (brute-force locked, HttpOnly Cookie), logout, forced password change."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Request, Response

from app.api.deps import (
    get_client_ip,
    get_current_user_allow_pw_change,
    get_jwt_dep,
    get_pg_dep,
    get_settings_dep,
)
from app.api.schemas import ChangePasswordRequest, LoginRequest
from app.core.auth import (
    AuthError,
    JWTManager,
    UserContext,
    hash_password,
    verify_password,
)
from app.core.config import Settings, UserRole
from app.storage.postgres import PostgresRepository

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/login")
async def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    pg: PostgresRepository = Depends(get_pg_dep),
    jwt_mgr: JWTManager = Depends(get_jwt_dep),
    settings: Settings = Depends(get_settings_dep),
):
    ip = get_client_ip(request)
    request.app.state.login_limiter.check_and_record(f"{ip}:{body.username}")

    row = await pg.get_user_by_username(body.username)
    if not row:
        raise AuthError("用户名或密码错误。", 401, "INVALID_CREDENTIALS")
    if not row["is_active"]:
        raise AuthError("账号已被停用，请联系系统管理员。", 403, "ACCOUNT_DISABLED")

    locked_until = row.get("locked_until")
    if locked_until and locked_until > datetime.now(timezone.utc):
        raise AuthError("连续登录失败次数过多，账号已暂时锁定 15 分钟。", 423, "ACCOUNT_LOCKED")

    if not verify_password(body.password, row["password_hash"]):
        await pg.record_login_result(row["user_id"], success=False)
        await pg.append_audit_log(
            actor_user_id=row["user_id"],
            actor_role=row["role"],
            action="LOGIN_FAILED",
            target_type="user",
            target_id=row["user_id"],
            client_ip=ip,
        )
        raise AuthError("用户名或密码错误。", 401, "INVALID_CREDENTIALS")

    await pg.record_login_result(row["user_id"], success=True)
    ctx = UserContext(
        user_id=row["user_id"],
        username=row["username"],
        role=UserRole(row["role"]),
        department=row["department"],
        managed_departments=tuple(row.get("managed_departments") or ()),
        is_active=True,
        must_change_password=bool(row["must_change_password"]),
        token_version=int(row["token_version"]),
    )
    token, csrf_token = jwt_mgr.create_token(ctx)

    # Set HttpOnly Cookie (JS cannot steal token via XSS!) + readable CSRF cookie
    max_age = settings.jwt_expire_minutes * 60
    response.set_cookie(
        key="access_token",
        value=token,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
        max_age=max_age,
        path="/api",
    )
    response.set_cookie(
        key="csrf_token",
        value=csrf_token,
        httponly=False,
        secure=settings.cookie_secure,
        samesite="strict",
        max_age=max_age,
        path="/",
    )

    await pg.append_audit_log(
        actor_user_id=ctx.user_id,
        actor_role=ctx.role.value,
        action="LOGIN_SUCCESS",
        target_type="user",
        target_id=ctx.user_id,
        client_ip=ip,
    )

    return {
        "user": {
            "user_id": ctx.user_id,
            "username": ctx.username,
            "role": ctx.role.value,
            "department": ctx.department,
            "managed_departments": list(ctx.managed_departments),
            "must_change_password": ctx.must_change_password,
            "default_sensitivities": [s.value for s in ctx.default_sensitivities],
        },
        "csrf_token": csrf_token,
    }


@router.post("/logout")
async def logout(
    request: Request,
    response: Response,
    user: UserContext = Depends(get_current_user_allow_pw_change),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    await pg.increment_token_version(user.user_id)
    response.delete_cookie("access_token", path="/api")
    response.delete_cookie("csrf_token", path="/")
    await pg.append_audit_log(
        actor_user_id=user.user_id,
        actor_role=user.role.value,
        action="LOGOUT",
        target_type="user",
        target_id=user.user_id,
        client_ip=get_client_ip(request),
    )
    return {"status": "ok"}


@router.post("/change-password")
async def change_password(
    body: ChangePasswordRequest,
    request: Request,
    response: Response,
    user: UserContext = Depends(get_current_user_allow_pw_change),
    pg: PostgresRepository = Depends(get_pg_dep),
    jwt_mgr: JWTManager = Depends(get_jwt_dep),
    settings: Settings = Depends(get_settings_dep),
):
    row = await pg.get_user_by_id(user.user_id)
    if not row or not verify_password(body.old_password, row["password_hash"]):
        raise AuthError("原密码不正确。", 400, "OLD_PASSWORD_MISMATCH")
    if body.old_password == body.new_password:
        raise AuthError("新密码不可与原密码相同。", 400, "SAME_PASSWORD")

    await pg.update_user_password(user.user_id, hash_password(body.new_password), must_change=False)
    refreshed = await pg.get_user_by_id(user.user_id)
    assert refreshed is not None
    new_ctx = UserContext(
        user_id=refreshed["user_id"],
        username=refreshed["username"],
        role=UserRole(refreshed["role"]),
        department=refreshed["department"],
        managed_departments=tuple(refreshed.get("managed_departments") or ()),
        is_active=True,
        must_change_password=False,
        token_version=int(refreshed["token_version"]),
    )
    token, csrf_token = jwt_mgr.create_token(new_ctx)
    max_age = settings.jwt_expire_minutes * 60
    response.set_cookie(
        "access_token", token, httponly=True, secure=settings.cookie_secure, samesite="strict", max_age=max_age, path="/api"
    )
    response.set_cookie(
        "csrf_token", csrf_token, httponly=False, secure=settings.cookie_secure, samesite="strict", max_age=max_age, path="/"
    )
    await pg.append_audit_log(
        actor_user_id=user.user_id,
        actor_role=user.role.value,
        action="PASSWORD_CHANGED",
        target_type="user",
        target_id=user.user_id,
        client_ip=get_client_ip(request),
    )
    return {"status": "ok", "must_change_password": False, "csrf_token": csrf_token}


@router.get("/me")
async def get_me(user: UserContext = Depends(get_current_user_allow_pw_change)):
    return {
        "user_id": user.user_id,
        "username": user.username,
        "role": user.role.value,
        "department": user.department,
        "managed_departments": list(user.managed_departments),
        "must_change_password": user.must_change_password,
        "default_sensitivities": [s.value for s in user.default_sensitivities],
    }
