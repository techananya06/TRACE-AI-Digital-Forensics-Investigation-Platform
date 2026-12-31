"""Pydantic v2 request and response schemas for TRACE."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, EmailStr, Field


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# --- Auth & Users ---

class UserSummary(ORMModel):
    id: int
    email: str
    username: str
    full_name: str
    role: str
    badge_number: Optional[str] = None
    department: Optional[str] = None
    title: Optional[str] = None
    avatar_url: Optional[str] = None
    status: str
    is_active: bool
    is_demo: bool
    last_login_at: Optional[datetime] = None


class UserDetail(UserSummary):
    bio: Optional[str] = None
    created_at: datetime


class UserRegisterRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=255, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    username: str = Field(..., min_length=3, max_length=50, pattern=r"^[a-zA-Z0-9._-]+$")
    full_name: str = Field(..., min_length=2, max_length=150)
    password: str = Field(..., min_length=8, max_length=128)
    department: Optional[str] = Field(default="Digital Forensics Unit", max_length=120)
    title: Optional[str] = Field(default="Forensic Analyst", max_length=120)


class UserLoginRequest(BaseModel):
    identifier: str = Field(..., description="Username or email")
    password: str = Field(..., min_length=1)


class UserProfileUpdate(BaseModel):
    full_name: Optional[str] = Field(default=None, min_length=2, max_length=150)
    department: Optional[str] = Field(default=None, max_length=120)
    title: Optional[str] = Field(default=None, max_length=120)
    bio: Optional[str] = Field(default=None, max_length=1000)
    status: Optional[str] = Field(default=None, pattern=r"^(online|away|offline)$")


class PasswordChangeRequest(BaseModel):
    current_password: str
    new_password: str = Field(..., min_length=8, max_length=128)


class AdminUserUpdate(BaseModel):
    role: Optional[str] = Field(default=None, pattern=r"^(admin|lead_investigator|forensic_analyst|viewer)$")
    is_active: Optional[bool] = None
    department: Optional[str] = None
    title: Optional[str] = None


class SessionOut(ORMModel):
    id: int
    user_agent: Optional[str] = None
    ip_address: Optional[str] = None
    created_at: datetime
    expires_at: datetime
    is_revoked: bool
    is_current: bool = False


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserDetail


# --- Cases ---

CASE_CATEGORIES = [
    "Malware Investigation",
    "Network Intrusion",
    "Data Breach",
    "Phishing Investigation",
    "Insider Threat",
    "Disk Forensics",
    "Mobile Forensics",
    "Email Forensics",
    "Ransomware Investigation",
    "General Cybercrime Investigation",
]


class CaseCreate(BaseModel):
    title: str = Field(..., min_length=3, max_length=255)
    description: str = Field(default="", max_length=5000)
    objective: str = Field(default="", max_length=2000)
    category: str = Field(..., max_length=80)
    priority: str = Field(default="medium", pattern=r"^(low|medium|high|critical)$")
    severity: str = Field(default="medium", pattern=r"^(low|medium|high|critical)$")
    tags: list[str] = Field(default_factory=list)
    member_ids: list[int] = Field(default_factory=list)


class CaseUpdate(BaseModel):
    title: Optional[str] = Field(default=None, min_length=3, max_length=255)
    description: Optional[str] = Field(default=None, max_length=5000)
    objective: Optional[str] = Field(default=None, max_length=2000)
    category: Optional[str] = Field(default=None, max_length=80)
    priority: Optional[str] = Field(default=None, pattern=r"^(low|medium|high|critical)$")
    severity: Optional[str] = Field(default=None, pattern=r"^(low|medium|high|critical)$")
    status: Optional[str] = Field(default=None, pattern=r"^(open|in_progress|under_review|closed|archived)$")
    tags: Optional[list[str]] = None


class CaseMemberOut(ORMModel):
    id: int
    user_id: int
    assigned_role: str
    added_at: datetime
    user: UserSummary


class CaseNoteCreate(BaseModel):
    content: str = Field(..., min_length=1, max_length=5000)
    note_type: str = Field(default="note", pattern=r"^(note|finding|comment|decision)$")


class CaseNoteOut(ORMModel):
    id: int
    case_id: int
    note_type: str
    content: str
    created_at: datetime
    updated_at: datetime
    author: UserSummary


class CaseOut(ORMModel):
    id: int
    case_number: str
    title: str
    description: str
    objective: str
    category: str
    priority: str
    severity: str
    status: str
    tags: list[str]
    owner_id: int
    owner: UserSummary
    created_at: datetime
    updated_at: datetime
    closed_at: Optional[datetime] = None
    evidence_count: int = 0
    findings_count: int = 0
    members_count: int = 0


# --- Evidence & Custody ---

class CustodyTransferRequest(BaseModel):
    new_custodian_id: int
    notes: str = Field(..., min_length=3, max_length=1000)


class EvidenceOut(ORMModel):
    id: int
    evidence_uid: str
    case_id: int
    case_number: Optional[str] = None
    case_title: Optional[str] = None
    original_filename: str
    mime_type: str
    file_extension: str
    file_size: int
    sha256_hash: str
    md5_hash: str
    entropy: Optional[float] = None
    integrity_status: str
    last_verified_at: Optional[datetime] = None
    is_duplicate_of_id: Optional[int] = None
    description: str
    collection_source: str
    collection_method: str
    collected_at: Optional[datetime] = None
    created_at: datetime
    uploaded_by: UserSummary
    custodian: Optional[UserSummary] = None
    analysis_count: int = 0


class CustodyEventOut(ORMModel):
    id: int
    evidence_id: int
    evidence_uid: Optional[str] = None
    evidence_filename: Optional[str] = None
    case_id: int
    case_number: Optional[str] = None
    action: str
    evidence_hash_snapshot: str
    prev_event_hash: str
    event_hash: str
    notes: str
    ip_address: Optional[str] = None
    created_at: datetime
    actor: UserSummary


# --- Analysis ---

class AnalysisRunRequest(BaseModel):
    analyzer_type: str = Field(default="auto", pattern=r"^(auto|file|image|document|log|network|memory_disk)$")


class AnalysisResultOut(ORMModel):
    id: int
    evidence_id: int
    evidence_uid: Optional[str] = None
    evidence_filename: Optional[str] = None
    case_id: int
    case_number: Optional[str] = None
    analyzer_type: str
    status: str
    risk_level: str
    summary: str
    findings: list[dict[str, Any]]
    metadata_json: dict[str, Any]
    execution_logs: list[str]
    external_tool_used: Optional[str] = None
    tool_available: bool
    duration_ms: int
    analyzed_by: UserSummary
    created_at: datetime


# --- IOCs ---

class IOCCreate(BaseModel):
    value: str = Field(..., min_length=1, max_length=512)
    ioc_type: str = Field(..., pattern=r"^(ipv4|ipv6|domain|url|sha256|md5|email|filename)$")
    classification: str = Field(default="suspicious", pattern=r"^(malicious|suspicious|benign|unknown)$")
    threat_level: str = Field(default="medium", pattern=r"^(low|medium|high|critical)$")
    source: str = Field(default="Manual Analyst Entry", max_length=120)
    description: str = Field(default="", max_length=2000)
    tags: list[str] = Field(default_factory=list)
    case_id: Optional[int] = None
    evidence_id: Optional[int] = None


class IOCOut(ORMModel):
    id: int
    value: str
    ioc_type: str
    classification: str
    threat_level: str
    source: str
    description: str
    tags: list[str]
    first_seen: datetime
    last_seen: datetime
    case_count: int = 0
    linked_cases: list[dict[str, Any]] = Field(default_factory=list)


# --- AI Assistant ---

class AIQueryRequest(BaseModel):
    case_id: int
    task: str = Field(
        default="ask",
        pattern=r"^(ask|summarize|explain|next_steps|correlate|draft_report)$",
    )
    prompt: Optional[str] = Field(default="", max_length=2000)
    evidence_id: Optional[int] = None


# --- Reports ---

class ReportCreateRequest(BaseModel):
    case_id: int
    title: Optional[str] = Field(default=None, max_length=255)
    format: str = Field(default="pdf", pattern=r"^(pdf|csv)$")
    include_ai_summary: bool = True
    sections: list[str] = Field(
        default_factory=lambda: [
            "executive_summary",
            "evidence_inventory",
            "chain_of_custody",
            "technical_findings",
            "iocs",
            "timeline",
            "ai_summary",
            "observations",
            "limitations",
        ]
    )


class ReportOut(ORMModel):
    id: int
    report_uid: str
    case_id: int
    case_number: Optional[str] = None
    case_title: Optional[str] = None
    title: str
    format: str
    file_size: int
    sha256_hash: str
    included_sections: list[str]
    ai_summary_included: bool
    generated_by: UserSummary
    created_at: datetime


# --- Activity / Audit ---

class ActivityLogOut(ORMModel):
    id: int
    action: str
    entity_type: str
    entity_id: Optional[str] = None
    description: str
    severity: str
    ip_address: Optional[str] = None
    metadata_json: dict[str, Any]
    created_at: datetime
    user: Optional[UserSummary] = None
