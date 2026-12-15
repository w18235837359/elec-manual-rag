"""Three-Officer user management, dual-reviewed high-sensitivity password reset, and L4 dual-approval grants."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query, Request

from app.api.deps import get_client_ip, get_current_user, get_pg_dep, require_roles
from app.api.schemas import (
    CreateDepartmentRequest,
    CreateGrantRequest,
    CreateUserRequest,
    PasswordResetRequest,
    UpdateUserRequest,
    UpdateUserRoleRequest,
    UpdateUserStatusRequest,
)
from app.core.auth import (
    AuthError,
    UserContext,
    assert_valid_grant_request,
    generate_one_time_password,
    hash_password,
    requires_dual_password_reset_approval,
)
from app.core.config import SensitivityLevel, UserRole
from app.storage.postgres import PostgresRepository

router = APIRouter(tags=["Users & Grants"])


@router.get("/departments")
async def list_departments(
    _: UserContext = Depends(get_current_user),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    items = await pg.list_departments()
    return {"items": items}


@router.post("/departments", status_code=201)
async def create_department(
    body: CreateDepartmentRequest,
    request: Request,
    actor: UserContext = Depends(require_roles(UserRole.SUPER_ADMIN, UserRole.SYS_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute("SELECT 1 FROM departments WHERE dept_code = %s", (body.dept_code,))
            if await cur.fetchone():
                raise AuthError(f"部门编码 '{body.dept_code}' 已存在。", 409, "DEPARTMENT_EXISTS")
            await cur.execute(
                """
                INSERT INTO departments (dept_code, dept_name, description)
                VALUES (%s, %s, %s)
                RETURNING dept_code, dept_name, description, created_at
                """,
                (body.dept_code, body.dept_name.strip(), body.description.strip()),
            )
            created = dict(await cur.fetchone())
        await conn.commit()

    await pg.append_audit_log(
        actor_user_id=actor.user_id,
        actor_role=actor.role.value,
        action="DEPARTMENT_CREATED",
        target_type="department",
        target_id=body.dept_code,
        after_state={"dept_code": body.dept_code, "dept_name": body.dept_name.strip()},
        client_ip=get_client_ip(request),
    )
    return created


@router.delete("/departments/{dept_code}")
async def delete_department(
    dept_code: str,
    request: Request,
    actor: UserContext = Depends(require_roles(UserRole.SUPER_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute("SELECT * FROM departments WHERE dept_code = %s", (dept_code,))
            target = await cur.fetchone()
            if not target:
                raise AuthError("部门不存在。", 404, "NOT_FOUND")
            await cur.execute(
                "SELECT COUNT(*) AS cnt FROM users WHERE department = %s OR %s = ANY(managed_departments)",
                (dept_code, dept_code),
            )
            u_cnt = (await cur.fetchone())["cnt"]
            await cur.execute(
                "SELECT COUNT(*) AS cnt FROM document_families WHERE %s = ANY(allowed_departments)",
                (dept_code,),
            )
            f_cnt = (await cur.fetchone())["cnt"]
            if u_cnt > 0 or f_cnt > 0:
                raise AuthError(
                    f"部门 '{dept_code}' 仍被 {u_cnt} 个账号与 {f_cnt} 个文档族引用，请先调整关联后再删除。",
                    409,
                    "DEPARTMENT_IN_USE",
                )
            await cur.execute("DELETE FROM departments WHERE dept_code = %s", (dept_code,))
        await conn.commit()

    await pg.append_audit_log(
        actor_user_id=actor.user_id,
        actor_role=actor.role.value,
        action="DEPARTMENT_DELETED",
        target_type="department",
        target_id=dept_code,
        before_state={"dept_code": dept_code, "dept_name": target["dept_name"]},
        client_ip=get_client_ip(request),
    )
    return {"status": "deleted", "dept_code": dept_code}


@router.get("/users")
async def list_users(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=100),
    keyword: str = Query("", max_length=64),
    _: UserContext = Depends(
        require_roles(UserRole.SUPER_ADMIN, UserRole.SYS_ADMIN, UserRole.SEC_ADMIN, UserRole.AUDITOR)
    ),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    offset = (page - 1) * page_size
    kw = keyword.strip()
    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            if kw:
                like = f"%{kw}%"
                await cur.execute(
                    "SELECT COUNT(*) AS total FROM users WHERE username ILIKE %s OR department ILIKE %s OR role ILIKE %s",
                    (like, like, like),
                )
                total = (await cur.fetchone())["total"]
                await cur.execute(
                    """
                    SELECT user_id, username, role, department, managed_departments,
                           is_active, must_change_password, created_at
                    FROM users
                    WHERE username ILIKE %s OR department ILIKE %s OR role ILIKE %s
                    ORDER BY created_at DESC LIMIT %s OFFSET %s
                    """,
                    (like, like, like, page_size, offset),
                )
            else:
                await cur.execute("SELECT COUNT(*) AS total FROM users")
                total = (await cur.fetchone())["total"]
                await cur.execute(
                    """
                    SELECT user_id, username, role, department, managed_departments,
                           is_active, must_change_password, created_at
                    FROM users ORDER BY created_at DESC LIMIT %s OFFSET %s
                    """,
                    (page_size, offset),
                )
            items = [dict(r) for r in await cur.fetchall()]
    return {"page": page, "page_size": page_size, "total": total, "items": items}


@router.post("/users", status_code=201)
async def create_user(
    body: CreateUserRequest,
    request: Request,
    actor: UserContext = Depends(require_roles(UserRole.SUPER_ADMIN, UserRole.SYS_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    # Three-Officer Separation: sys_admin may only create low-privilege accounts; super_admin (root) has full CRUD.
    if actor.role == UserRole.SYS_ADMIN:
        if body.role not in (UserRole.GUEST_VIEWER, UserRole.FIELD_ENGINEER):
            raise AuthError(
                "三员分立限制：系统管理员（sys_admin）仅可创建基础业务账号，高密级/管理员角色须由安全保密管理员分配。",
                403,
                "ROLE_ASSIGNMENT_REQUIRES_SEC_ADMIN",
            )
        if len(body.password) < 8:
            raise AuthError("密码长度至少为 8 位。", 400, "WEAK_PASSWORD")
        must_change = True
    else:
        must_change = body.must_change_password

    existing = await pg.get_user_by_username(body.username)
    if existing:
        raise AuthError(f"用户名 '{body.username}' 已存在。", 409, "USERNAME_EXISTS")

    invalid_depts = await pg.find_invalid_departments([body.department] + list(body.managed_departments))
    if invalid_depts:
        raise AuthError(
            f"防呆拦截：以下部门尚未在部门管理中创建：{', '.join(invalid_depts)}，请先创建部门再选择。",
            400,
            "INVALID_DEPARTMENT",
        )

    uid = f"u_{uuid.uuid4().hex[:12]}"
    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                INSERT INTO users (user_id, username, password_hash, role, department, managed_departments, must_change_password)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    uid,
                    body.username,
                    hash_password(body.password, enforce_min_length=(actor.role != UserRole.SUPER_ADMIN)),
                    body.role.value,
                    body.department,
                    body.managed_departments,
                    must_change,
                ),
            )
        await conn.commit()

    await pg.append_audit_log(
        actor_user_id=actor.user_id,
        actor_role=actor.role.value,
        action="USER_CREATED",
        target_type="user",
        target_id=uid,
        after_state={
            "username": body.username,
            "role": body.role.value,
            "department": body.department,
            "managed_departments": body.managed_departments,
        },
        client_ip=get_client_ip(request),
    )
    return {
        "user_id": uid,
        "username": body.username,
        "role": body.role.value,
        "department": body.department,
        "must_change_password": must_change,
    }


@router.put("/users/{user_id}")
async def update_user_full(
    user_id: str,
    body: UpdateUserRequest,
    request: Request,
    actor: UserContext = Depends(require_roles(UserRole.SUPER_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    """Full user update for root (super_admin): role, department, managed_departments, status, password."""
    target = await pg.get_user_by_id(user_id)
    if not target:
        raise AuthError("用户不存在。", 404, "NOT_FOUND")
    if user_id == actor.user_id and (
        body.is_active is False or (body.role is not None and body.role != UserRole.SUPER_ADMIN)
    ):
        raise AuthError("禁止停用或降权当前登录的 root 超级管理员自身。", 400, "CANNOT_LOCKOUT_SELF")

    new_role = body.role.value if body.role is not None else target["role"]
    new_dept = body.department if body.department is not None else target["department"]
    new_managed = body.managed_departments if body.managed_departments is not None else list(target.get("managed_departments") or [])
    invalid_depts = await pg.find_invalid_departments([new_dept] + list(new_managed))
    if invalid_depts:
        raise AuthError(
            f"防呆拦截：以下部门尚未在部门管理中创建：{', '.join(invalid_depts)}，请先创建部门再选择。",
            400,
            "INVALID_DEPARTMENT",
        )
    new_active = body.is_active if body.is_active is not None else bool(target["is_active"])
    new_must_change = (
        body.must_change_password
        if body.must_change_password is not None
        else bool(target["must_change_password"])
    )
    new_pw_hash = (
        hash_password(body.new_password, enforce_min_length=False)
        if body.new_password
        else target["password_hash"]
    )
    # Increment token_version whenever privilege/status/password changes (except editing self without password change)
    bump_ver = 1 if (user_id != actor.user_id or body.new_password) else 0

    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                UPDATE users
                SET role = %s,
                    department = %s,
                    managed_departments = %s,
                    is_active = %s,
                    password_hash = %s,
                    must_change_password = %s,
                    token_version = token_version + %s,
                    failed_login_attempts = 0,
                    locked_until = NULL,
                    updated_at = NOW()
                WHERE user_id = %s
                RETURNING user_id, username, role, department, managed_departments, is_active, must_change_password
                """,
                (new_role, new_dept, new_managed, new_active, new_pw_hash, new_must_change, bump_ver, user_id),
            )
            updated = await cur.fetchone()
        await conn.commit()

    await pg.append_audit_log(
        actor_user_id=actor.user_id,
        actor_role=actor.role.value,
        action="USER_UPDATED_BY_ROOT",
        target_type="user",
        target_id=user_id,
        before_state={
            "role": target["role"],
            "department": target["department"],
            "is_active": target["is_active"],
        },
        after_state={
            "role": new_role,
            "department": new_dept,
            "managed_departments": new_managed,
            "is_active": new_active,
            "password_changed": bool(body.new_password),
        },
        client_ip=get_client_ip(request),
    )
    return dict(updated)


@router.delete("/users/{user_id}")
async def delete_user(
    user_id: str,
    request: Request,
    actor: UserContext = Depends(require_roles(UserRole.SUPER_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    """Delete a user account (root/super_admin only; forbids deleting self or users owning uploaded manuals)."""
    if user_id == actor.user_id:
        raise AuthError("禁止删除当前登录的 root 账号自身。", 400, "CANNOT_DELETE_SELF")
    target = await pg.get_user_by_id(user_id)
    if not target:
        raise AuthError("用户不存在。", 404, "NOT_FOUND")

    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute("SELECT COUNT(*) AS cnt FROM documents WHERE uploaded_by = %s", (user_id,))
            doc_cnt = (await cur.fetchone())["cnt"]
            if doc_cnt > 0:
                raise AuthError(
                    f"该账号名下仍有 {doc_cnt} 份已上传手册历史记录，为保证审计完整性请改用【停用】账号。",
                    409,
                    "USER_HAS_DOCUMENTS",
                )
            # Clean up non-audit references in FK-safe order before deleting user
            await cur.execute("UPDATE document_families SET owner_user_id = NULL WHERE owner_user_id = %s", (user_id,))
            await cur.execute("UPDATE document_families SET created_by = NULL WHERE created_by = %s", (user_id,))
            await cur.execute("UPDATE device_model_dict SET updated_by = NULL WHERE updated_by = %s", (user_id,))
            await cur.execute("UPDATE eval_runs SET created_by = NULL WHERE created_by = %s", (user_id,))
            await cur.execute("UPDATE emergency_purge_requests SET approved_by = NULL WHERE approved_by = %s", (user_id,))
            await cur.execute("DELETE FROM emergency_purge_requests WHERE requested_by = %s", (user_id,))
            await cur.execute("DELETE FROM feedback WHERE user_id = %s", (user_id,))
            await cur.execute(
                "DELETE FROM password_reset_approvals WHERE target_user_id = %s OR requested_by = %s OR approved_by = %s",
                (user_id, user_id, user_id),
            )
            await cur.execute(
                """
                DELETE FROM user_document_grants
                WHERE user_id = %s OR granted_by = %s
                   OR grant_request_id IN (
                       SELECT request_id FROM grant_requests
                       WHERE target_user_id = %s OR requested_by = %s OR approver_1 = %s OR approver_2 = %s
                   )
                """,
                (user_id, user_id, user_id, user_id, user_id, user_id),
            )
            await cur.execute(
                "DELETE FROM grant_requests WHERE target_user_id = %s OR requested_by = %s OR approver_1 = %s OR approver_2 = %s",
                (user_id, user_id, user_id, user_id),
            )
            await cur.execute("DELETE FROM users WHERE user_id = %s", (user_id,))
        await conn.commit()

    await pg.append_audit_log(
        actor_user_id=actor.user_id,
        actor_role=actor.role.value,
        action="USER_DELETED_BY_ROOT",
        target_type="user",
        target_id=user_id,
        before_state={"username": target["username"], "role": target["role"], "department": target["department"]},
        client_ip=get_client_ip(request),
    )
    return {"status": "deleted", "user_id": user_id, "username": target["username"]}


@router.patch("/users/{user_id}/status")
async def update_user_status(
    user_id: str,
    body: UpdateUserStatusRequest,
    request: Request,
    actor: UserContext = Depends(require_roles(UserRole.SUPER_ADMIN, UserRole.SYS_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    if user_id == actor.user_id and not body.is_active:
        raise AuthError("禁止停用当前登录账号自身。", 400, "CANNOT_LOCKOUT_SELF")
    target = await pg.get_user_by_id(user_id)
    if not target:
        raise AuthError("用户不存在。", 404, "NOT_FOUND")
    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                "UPDATE users SET is_active = %s, token_version = token_version + 1, updated_at = NOW() WHERE user_id = %s",
                (body.is_active, user_id),
            )
        await conn.commit()
    await pg.append_audit_log(
        actor_user_id=actor.user_id,
        actor_role=actor.role.value,
        action="USER_STATUS_CHANGED",
        target_type="user",
        target_id=user_id,
        before_state={"is_active": target["is_active"]},
        after_state={"is_active": body.is_active},
        client_ip=get_client_ip(request),
    )
    return {"user_id": user_id, "is_active": body.is_active}


@router.post("/users/{user_id}/reset-password")
async def request_password_reset(
    user_id: str,
    body: PasswordResetRequest,
    request: Request,
    actor: UserContext = Depends(require_roles(UserRole.SYS_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    target = await pg.get_user_by_id(user_id)
    if not target:
        raise AuthError("用户不存在。", 404, "NOT_FOUND")

    target_role = UserRole(target["role"])
    has_high = await pg.has_active_high_grants(user_id)

    # Anti-Bypass #2: high-sensitivity accounts require sec_admin dual review!
    if requires_dual_password_reset_approval(target_role, has_high):
        req_id = f"pwr_{uuid.uuid4().hex[:12]}"
        assert pg.pool is not None
        async with pg.pool.connection() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    INSERT INTO password_reset_approvals (request_id, target_user_id, requested_by, status, reason)
                    VALUES (%s, %s, %s, 'pending', %s)
                    """,
                    (req_id, user_id, actor.user_id, body.reason),
                )
            await conn.commit()
        await pg.append_audit_log(
            actor_user_id=actor.user_id,
            actor_role=actor.role.value,
            action="PASSWORD_RESET_REQUESTED_DUAL_REVIEW",
            target_type="user",
            target_id=user_id,
            after_state={"request_id": req_id, "reason": body.reason},
            client_ip=get_client_ip(request),
        )
        return {
            "status": "pending_sec_admin_approval",
            "request_id": req_id,
            "message": "目标账号属于高密级角色或持有高密级授权，需经安全保密管理员（sec_admin）复核后方可生效。",
        }

    # Low-sensitivity account: issue one-time password + forced password change on first login
    temp_pw = generate_one_time_password()
    await pg.update_user_password(user_id, hash_password(temp_pw), must_change=True)
    await pg.append_audit_log(
        actor_user_id=actor.user_id,
        actor_role=actor.role.value,
        action="PASSWORD_RESET_ISSUED_ONE_TIME",
        target_type="user",
        target_id=user_id,
        after_state={"must_change_password": True},
        client_ip=get_client_ip(request),
    )
    return {
        "status": "reset_completed",
        "one_time_password": temp_pw,
        "must_change_password": True,
        "notice": "已生成一次性口令并强制首次登录修改密码，请通过安全通道通知用户本人。",
    }


@router.get("/users/reset-approvals")
async def list_password_reset_approvals(
    _: UserContext = Depends(
        require_roles(UserRole.SUPER_ADMIN, UserRole.SYS_ADMIN, UserRole.SEC_ADMIN, UserRole.AUDITOR)
    ),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                SELECT r.request_id, r.target_user_id, tu.username AS target_username, tu.role AS target_role,
                       r.requested_by, ru.username AS requested_by_username,
                       r.approved_by, au.username AS approved_by_username,
                       r.status, r.reason, r.created_at, r.approved_at
                FROM password_reset_approvals r
                LEFT JOIN users tu ON tu.user_id = r.target_user_id
                LEFT JOIN users ru ON ru.user_id = r.requested_by
                LEFT JOIN users au ON au.user_id = r.approved_by
                ORDER BY r.created_at DESC LIMIT 50
                """
            )
            items = [dict(r) for r in await cur.fetchall()]
    return {"items": items}


@router.post("/users/reset-approvals/{req_id}/approve")
async def approve_password_reset(
    req_id: str,
    request: Request,
    actor: UserContext = Depends(require_roles(UserRole.SEC_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute("SELECT * FROM password_reset_approvals WHERE request_id = %s", (req_id,))
            req = await cur.fetchone()
            if not req or req["status"] != "pending":
                raise AuthError("审批单不存在或已处理。", 404, "NOT_FOUND")
            if req["requested_by"] == actor.user_id:
                raise AuthError("复核人不可与申请人相同。", 403, "DUPLICATE_APPROVER")
            temp_pw = generate_one_time_password()
            pw_hash = hash_password(temp_pw)
            await cur.execute(
                """
                UPDATE password_reset_approvals
                SET status = 'approved', approved_by = %s, approved_at = NOW()
                WHERE request_id = %s
                """,
                (actor.user_id, req_id),
            )
            await cur.execute(
                """
                UPDATE users
                SET password_hash = %s, must_change_password = TRUE, token_version = token_version + 1, updated_at = NOW()
                WHERE user_id = %s
                """,
                (pw_hash, req["target_user_id"]),
            )
        await conn.commit()

    await pg.append_audit_log(
        actor_user_id=actor.user_id,
        actor_role=actor.role.value,
        action="PASSWORD_RESET_APPROVED_AND_ISSUED",
        target_type="user",
        target_id=req["target_user_id"],
        after_state={"request_id": req_id, "must_change_password": True, "notify_user_required": True},
        client_ip=get_client_ip(request),
    )
    return {
        "status": "approved",
        "target_user_id": req["target_user_id"],
        "one_time_password": temp_pw,
        "must_change_password": True,
    }


@router.patch("/users/{user_id}/role")
async def update_user_role(
    user_id: str,
    body: UpdateUserRoleRequest,
    request: Request,
    actor: UserContext = Depends(require_roles(UserRole.SEC_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    if user_id == actor.user_id:
        raise AuthError("禁止修改自身角色。", 403, "SELF_ROLE_CHANGE_FORBIDDEN")
    target = await pg.get_user_by_id(user_id)
    if not target:
        raise AuthError("用户不存在。", 404, "NOT_FOUND")
    invalid_depts = await pg.find_invalid_departments([body.department] + list(body.managed_departments))
    if invalid_depts:
        raise AuthError(
            f"防呆拦截：以下部门尚未在部门管理中创建：{', '.join(invalid_depts)}，请先创建部门再选择。",
            400,
            "INVALID_DEPARTMENT",
        )

    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                UPDATE users
                SET role = %s, department = %s, managed_departments = %s,
                    token_version = token_version + 1, updated_at = NOW()
                WHERE user_id = %s
                """,
                (body.role.value, body.department, body.managed_departments, user_id),
            )
        await conn.commit()

    await pg.append_audit_log(
        actor_user_id=actor.user_id,
        actor_role=actor.role.value,
        action="USER_ROLE_UPDATED",
        target_type="user",
        target_id=user_id,
        before_state={"role": target["role"], "department": target["department"]},
        after_state={
            "role": body.role.value,
            "department": body.department,
            "managed_departments": body.managed_departments,
        },
        client_ip=get_client_ip(request),
    )
    return {"user_id": user_id, "role": body.role.value, "department": body.department}


@router.get("/grants/requests")
async def list_grant_requests(
    _: UserContext = Depends(
        require_roles(
            UserRole.SUPER_ADMIN,
            UserRole.SEC_ADMIN,
            UserRole.RD_ENGINEER,
            UserRole.DOC_ADMIN,
            UserRole.AUDITOR,
        )
    ),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                SELECT g.request_id, g.target_user_id, tu.username AS target_username,
                       g.doc_family_id, f.brand, f.family_name, f.sensitivity, f.owner_user_id,
                       g.requested_by, ru.username AS requested_by_username,
                       g.approver_1, a1.username AS approver_1_username,
                       g.approver_2, a2.username AS approver_2_username,
                       g.status, g.reason, g.expires_at, g.created_at
                FROM grant_requests g
                LEFT JOIN users tu ON tu.user_id = g.target_user_id
                LEFT JOIN document_families f ON f.doc_family_id = g.doc_family_id
                LEFT JOIN users ru ON ru.user_id = g.requested_by
                LEFT JOIN users a1 ON a1.user_id = g.approver_1
                LEFT JOIN users a2 ON a2.user_id = g.approver_2
                ORDER BY g.created_at DESC LIMIT 50
                """
            )
            items = [dict(r) for r in await cur.fetchall()]
    return {"items": items}


@router.get("/grants")
async def list_active_grants(
    _: UserContext = Depends(require_roles(UserRole.SUPER_ADMIN, UserRole.SEC_ADMIN, UserRole.AUDITOR)),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                SELECT g.grant_id, g.user_id, u.username, g.doc_family_id,
                       f.brand, f.family_name, f.sensitivity,
                       g.granted_by, gu.username AS granted_by_username,
                       g.expires_at, g.created_at
                FROM user_document_grants g
                LEFT JOIN users u ON u.user_id = g.user_id
                LEFT JOIN users gu ON gu.user_id = g.granted_by
                LEFT JOIN document_families f ON f.doc_family_id = g.doc_family_id
                ORDER BY g.created_at DESC LIMIT 50
                """
            )
            items = [dict(r) for r in await cur.fetchall()]
    return {"items": items}


@router.post("/grants/requests", status_code=201)
async def create_grant_request(
    body: CreateGrantRequest,
    request: Request,
    actor: UserContext = Depends(require_roles(UserRole.SEC_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    family = await pg.get_document_family(body.doc_family_id)
    if not family:
        raise AuthError("文档族不存在。", 404, "FAMILY_NOT_FOUND")

    sens = SensitivityLevel(family["sensitivity"])
    if body.target_user_id == actor.user_id:
        raise AuthError("禁止给自己发起/审批高密级授权。", 403, "SELF_GRANT_FORBIDDEN")

    req_id = f"gr_{uuid.uuid4().hex[:12]}"
    expires_at = datetime.now(timezone.utc) + timedelta(days=body.expires_days) if body.expires_days else None

    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            if sens == SensitivityLevel.L4_RESTRICTED:
                # L4 requires TWO distinct approvers: record approver_1 and wait for approver_2!
                await cur.execute(
                    """
                    INSERT INTO grant_requests (
                        request_id, target_user_id, doc_family_id, requested_by,
                        approver_1, expires_at, reason, status
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, 'partially_approved')
                    """,
                    (req_id, body.target_user_id, body.doc_family_id, actor.user_id, actor.user_id, expires_at, body.reason),
                )
                status = "partially_approved"
            else:
                assert_valid_grant_request(body.target_user_id, actor.user_id, None, sens)
                await cur.execute(
                    """
                    INSERT INTO grant_requests (
                        request_id, target_user_id, doc_family_id, requested_by,
                        approver_1, expires_at, reason, status
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, 'approved')
                    """,
                    (req_id, body.target_user_id, body.doc_family_id, actor.user_id, actor.user_id, expires_at, body.reason),
                )
                grant_id = f"g_{uuid.uuid4().hex[:12]}"
                await cur.execute(
                    """
                    INSERT INTO user_document_grants (grant_id, user_id, doc_family_id, granted_by, grant_request_id, expires_at)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    ON CONFLICT (user_id, doc_family_id)
                    DO UPDATE SET granted_by = EXCLUDED.granted_by, expires_at = EXCLUDED.expires_at
                    """,
                    (grant_id, body.target_user_id, body.doc_family_id, actor.user_id, req_id, expires_at),
                )
                status = "approved"
        await conn.commit()

    await pg.append_audit_log(
        actor_user_id=actor.user_id,
        actor_role=actor.role.value,
        action="GRANT_REQUEST_CREATED",
        target_type="doc_family",
        target_id=body.doc_family_id,
        after_state={"request_id": req_id, "target_user_id": body.target_user_id, "status": status},
        client_ip=get_client_ip(request),
    )
    return {"request_id": req_id, "status": status}


@router.post("/grants/requests/{req_id}/approve")
async def countersign_l4_grant_request(
    req_id: str,
    request: Request,
    actor: UserContext = Depends(require_roles(UserRole.SEC_ADMIN, UserRole.RD_ENGINEER, UserRole.DOC_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    """Second countersignature for L4 dual-approval (either a second sec_admin or the family owner_user_id)."""
    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute("SELECT * FROM grant_requests WHERE request_id = %s", (req_id,))
            req = await cur.fetchone()
            if not req or req["status"] != "partially_approved":
                raise AuthError("双人会签审批单不存在或状态不合法。", 404, "NOT_FOUND")

            family = await pg.get_document_family(req["doc_family_id"])
            assert family is not None
            is_second_sec_admin = actor.role == UserRole.SEC_ADMIN
            is_family_owner = family.get("owner_user_id") == actor.user_id
            if not (is_second_sec_admin or is_family_owner):
                raise AuthError("仅另一名安全保密管理员或该文档族业务负责人可进行二次会签。", 403, "FORBIDDEN")

            assert_valid_grant_request(
                target_user_id=req["target_user_id"],
                approver_1=req["approver_1"],
                approver_2=actor.user_id,
                sensitivity=SensitivityLevel(family["sensitivity"]),
            )
            await cur.execute(
                """
                UPDATE grant_requests
                SET approver_2 = %s, status = 'approved', updated_at = NOW()
                WHERE request_id = %s
                """,
                (actor.user_id, req_id),
            )
            grant_id = f"g_{uuid.uuid4().hex[:12]}"
            await cur.execute(
                """
                INSERT INTO user_document_grants (grant_id, user_id, doc_family_id, granted_by, grant_request_id, expires_at)
                VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT (user_id, doc_family_id)
                DO UPDATE SET granted_by = EXCLUDED.granted_by, expires_at = EXCLUDED.expires_at
                """,
                (grant_id, req["target_user_id"], req["doc_family_id"], actor.user_id, req_id, req["expires_at"]),
            )
        await conn.commit()

    await pg.append_audit_log(
        actor_user_id=actor.user_id,
        actor_role=actor.role.value,
        action="L4_GRANT_COUNTERSIGNED",
        target_type="doc_family",
        target_id=req["doc_family_id"],
        after_state={"request_id": req_id, "target_user_id": req["target_user_id"], "grant_id": grant_id},
        client_ip=get_client_ip(request),
    )
    return {"request_id": req_id, "grant_id": grant_id, "status": "approved"}


@router.delete("/grants/{grant_id}")
async def revoke_grant(
    grant_id: str,
    request: Request,
    actor: UserContext = Depends(require_roles(UserRole.SEC_ADMIN)),
    pg: PostgresRepository = Depends(get_pg_dep),
):
    assert pg.pool is not None
    async with pg.pool.connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute("DELETE FROM user_document_grants WHERE grant_id = %s RETURNING *", (grant_id,))
            deleted = await cur.fetchone()
        await conn.commit()
    if not deleted:
        raise AuthError("授权记录不存在。", 404, "NOT_FOUND")
    await pg.append_audit_log(
        actor_user_id=actor.user_id,
        actor_role=actor.role.value,
        action="GRANT_REVOKED",
        target_type="doc_family",
        target_id=deleted["doc_family_id"],
        before_state={"user_id": deleted["user_id"], "grant_id": grant_id},
        client_ip=get_client_ip(request),
    )
    return {"status": "revoked", "grant_id": grant_id}
