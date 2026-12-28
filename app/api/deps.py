"""FastAPI request dependencies: direct uncached PG JWT verification, CSRF check, and RBAC guards."""

from __future__ import annotations

from typing import Callable, Optional

from fastapi import Depends, Request

from app.core.auth import AuthError, JWTManager, UserContext, assert_password_changed
from app.core.config import Settings, UserRole
from app.core.security import resolve_trusted_client_ip
from app.storage.postgres import PostgresRepository


def get_client_ip(request: Request) -> str:
    """安全的拿到对方的真实IP"""
    peer_ip = request.client.host if request.client else "unknown" #拿去底层TCP连接的IP
    state = getattr(getattr(request, "app", None), "state", None)
    settings: Optional[Settings] = getattr(state, "settings", None) if state is not None else None
    trusted = settings.trusted_proxy_ip_set if settings is not None else {"127.0.0.1", "::1"}
    return resolve_trusted_client_ip(peer_ip, dict(request.headers), trusted) #只有在IP在放行的地址中 才信任请求头中的IP 否则直接忽略


def get_settings_dep(request: Request) -> Settings:
    return request.app.state.settings


def get_pg_dep(request: Request) -> PostgresRepository:
    return request.app.state.pg


def get_jwt_dep(request: Request) -> JWTManager:
    return request.app.state.jwt_manager

# 取全局单例的小依赖函数


async def _authenticate_user(
    request: Request,
    allow_must_change_password: bool = False,
) -> UserContext:
    settings: Settings = request.app.state.settings
    pg: PostgresRepository = request.app.state.pg
    jwt_mgr: JWTManager = request.app.state.jwt_manager
    # 收凭证
    # Prefer HttpOnly Cookie for browser clients; allow Bearer header for CLI/eval API clients
    cookie_token = request.cookies.get("access_token")
    auth_header = request.headers.get("authorization", "")
    used_cookie = False

    if cookie_token:
        token = cookie_token
        used_cookie = True
    elif auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
    else:
        raise AuthError("未登录或缺少认证凭证。", 401, "UNAUTHENTICATED")
    # 如果能从Cookie中取到token 那就标记user_cookie 如果没有就在看请求头中是否有 有就取出来 如果都没有 返回报错

    # CSRF 双提交
    # CSRF double-submit verification for state-changing requests authenticated via Cookie
    if (
        used_cookie
        and settings.enable_csrf_check
        and request.method in ("POST", "PUT", "PATCH", "DELETE")
    ): #满足三个条件才往下走 used_cookie为真+开启enable_csrf_check+满足会改数据的HTTP方法
        csrf_cookie = request.cookies.get("csrf_token")
        csrf_header = request.headers.get("x-csrf-token")
        if not csrf_cookie or not csrf_header or csrf_cookie != csrf_header: #如果没有cookie 或者没有请求头 或者cookie不等于请求头
            raise AuthError("CSRF 校验失败。", 403, "CSRF_FAILED")
    # 解JWT
    claims = jwt_mgr.decode_token(token) # 把token解码出来
    user_id = claims.get("sub")
    token_ver = claims.get("ver")
    if not user_id or token_ver is None: # 如果没有id 或者ver
        raise AuthError("认证令牌载荷不完整。", 401, "INVALID_TOKEN")

    # 直查PG
    # Direct uncached PostgreSQL lookup guarantees instant cross-worker revocation!
    row = await pg.get_user_by_id(str(user_id))
    if not row:
        raise AuthError("用户不存在。", 401, "USER_NOT_FOUND")
    if not row["is_active"]:
        raise AuthError("账号已停用。", 403, "ACCOUNT_DISABLED")
    if int(row["token_version"]) != int(token_ver):
        raise AuthError("登录状态已失效（令牌已吊销），请重新登录。", 401, "TOKEN_REVOKED")
    # 不满足直接返回报错

    ctx = UserContext(
        user_id=row["user_id"],
        username=row["username"],
        role=UserRole(row["role"]),
        department=row["department"],
        managed_departments=tuple(row.get("managed_departments") or ()),
        is_active=bool(row["is_active"]),
        must_change_password=bool(row["must_change_password"]),
        token_version=int(row["token_version"]),
    )
    if not allow_must_change_password: # False 不允许没改密码进来 True 放行进来改密码
        assert_password_changed(ctx)
    return ctx


async def get_current_user(request: Request) -> UserContext: # 包了一层开关 Depends（）智能传函数名 不能直接传参数
    return await _authenticate_user(request, allow_must_change_password=False)


async def get_current_user_allow_pw_change(request: Request) -> UserContext:
    return await _authenticate_user(request, allow_must_change_password=True)

# 角色门卫的工厂函数
def require_roles(*allowed_roles: UserRole) -> Callable[..., UserContext]:
    allowed_set = set(allowed_roles)
    # 查证件
    async def _checker(user: UserContext = Depends(get_current_user)) -> UserContext:
        if user.role not in allowed_set:
            raise AuthError("当前角色无权执行该操作（三员分立/最小权限拦截）。", 403, "FORBIDDEN")
        return user

    return _checker
