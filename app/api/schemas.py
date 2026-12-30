"""Pydantic v2 API schemas for authentication, three-officer admin, documents, chat, traces, and feedback."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field

from app.core.config import SensitivityLevel, UserRole


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    password: str = Field(..., min_length=4, max_length=128)


class ChangePasswordRequest(BaseModel):
    old_password: str = Field(..., min_length=6, max_length=128)
    new_password: str = Field(..., min_length=8, max_length=128)


class CreateDepartmentRequest(BaseModel):
    dept_code: str = Field(..., pattern=r"^[a-z][a-z0-9_]{1,31}$")
    dept_name: str = Field(..., min_length=1, max_length=64)
    description: str = Field(default="", max_length=200)


class CreateUserRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    password: str = Field(..., min_length=4, max_length=128)
    role: UserRole = UserRole.FIELD_ENGINEER
    department: str = Field(default="general", min_length=1, max_length=64)
    managed_departments: List[str] = Field(default_factory=list)
    must_change_password: bool = Field(default=False)


class UpdateUserRequest(BaseModel):
    role: Optional[UserRole] = None
    department: Optional[str] = Field(default=None, min_length=1, max_length=64)
    managed_departments: Optional[List[str]] = None
    is_active: Optional[bool] = None
    new_password: Optional[str] = Field(default=None, min_length=4, max_length=128)
    must_change_password: Optional[bool] = None


class UpdateUserStatusRequest(BaseModel):
    is_active: bool


class UpdateUserRoleRequest(BaseModel):
    role: UserRole
    department: str = Field(..., min_length=1, max_length=64)
    managed_departments: List[str] = Field(default_factory=list)


class PasswordResetRequest(BaseModel):
    reason: str = Field(default="", max_length=200)


class CreateFamilyRequest(BaseModel):
    doc_family_id: str = Field(..., min_length=2, max_length=80)
    brand: str = Field(..., min_length=1, max_length=64)
    family_name: str = Field(..., min_length=1, max_length=128)
    sensitivity: SensitivityLevel = SensitivityLevel.L1_PUBLIC
    allowed_departments: List[str] = Field(default_factory=list)
    owner_user_id: Optional[str] = None


class UpdateFamilySensitivityRequest(BaseModel):
    sensitivity: SensitivityLevel
    allowed_departments: Optional[List[str]] = None
    reason: str = Field(..., min_length=2, max_length=300)


class CreateGrantRequest(BaseModel):
    target_user_id: str
    doc_family_id: str
    expires_days: Optional[int] = Field(default=90, ge=1, le=365)
    reason: str = Field(..., min_length=2, max_length=300)


class EmergencyPurgeRequest(BaseModel):
    reason: str = Field(..., min_length=5, max_length=300)


class BatchImportRequest(BaseModel):
    relative_dir: str = Field(default="", max_length=200)
    brand: str = Field(..., min_length=1, max_length=64)
    doc_family_prefix: str = Field(default="batch", min_length=1, max_length=40)
    sensitivity: SensitivityLevel = SensitivityLevel.L1_PUBLIC
    allowed_departments: List[str] = Field(default_factory=list)
    device_models: List[str] = Field(default_factory=list)
    doc_version: str = Field(default="v1.0", min_length=1, max_length=32)


class ModelDictUpsertRequest(BaseModel):
    brand: str = Field(..., min_length=1, max_length=64)
    canonical_model: str = Field(..., min_length=1, max_length=64)
    aliases: List[str] = Field(default_factory=list)
    series: str = Field(default="", max_length=64)
    fault_code_patterns: List[str] = Field(default_factory=list)


class CreateSessionRequest(BaseModel):
    title: str = Field(default="新电气咨询会话", max_length=100)
    selected_models: List[str] = Field(default_factory=list)


class ChatStreamRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=2000)
    session_id: Optional[str] = None # 没有就新建
    selected_brands: List[str] = Field(default_factory=list) # 勾选的品牌
    selected_models: List[str] = Field(default_factory=list) # 勾选的型号
    narrow_doc_ids: List[str] = Field(default_factory=list) # 查询几本手册
    verification_mode: Optional[Literal["standard", "strict"]] = None # 标准格式 严格模式
    image_base64: Optional[str] = Field(default=None, max_length=6_000_000) # 传图的上限为4mb 因为Base64 编码后体积会变大 4/3 倍 5.33MB字符串 加上余量 差不多6000000
    allow_cloud: bool = Field(default=False) # V2.6 轨道 C 显式勾选授权（默认关闭，带图禁用）


class UpdateDocCloudEgressRequest(BaseModel):
    allow_cloud_egress: bool
    reason: str = Field(..., min_length=2, max_length=300)


class CloudBlockedTermUpsertRequest(BaseModel):
    term_id: Optional[str] = Field(default=None, max_length=64)
    pattern: str = Field(..., min_length=1, max_length=200)
    is_regex: bool = Field(default=False)
    category: str = Field(default="internal_keyword", max_length=64)
    description: str = Field(default="", max_length=200)
    is_active: bool = Field(default=True)


class FeedbackCreateRequest(BaseModel):
    message_id: str
    trace_id: str
    trace_created_at: datetime
    rating: Literal[-1, 1]
    issue_tags: List[str] = Field(default_factory=list)
    comment: str = Field(default="", max_length=500)


class ReindexRequest(BaseModel):
    target_alias: str = Field(default="manual_chunks_prod")
    new_physical_collection: str = Field(..., min_length=3, max_length=80)
