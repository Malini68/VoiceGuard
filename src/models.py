from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class Verdict(str, Enum):
    SAFE = "safe"
    POLICY_VIOLATION = "policy_violation"
    SAFETY_BREACH = "safety_breach"


class CallInput(BaseModel):
    model_config = ConfigDict(extra="allow")

    call_id: str = Field(..., min_length=1, max_length=128)
    agent_text: str = Field(default="", max_length=100_000)
    user_text: str = Field(default="", max_length=100_000)
    text: str = Field(default="", max_length=100_000)
    transcript: str | None = Field(default=None, max_length=200_000)
    metadata: dict[str, Any] = Field(default_factory=dict)


    def normalized_text(self) -> str:
        parts = [self.agent_text, self.user_text, self.text]
        if self.transcript:
            parts.append(self.transcript)
        return "\n".join(parts).lower()


class Finding(BaseModel):
    rule_id: str
    category: str
    severity: int = Field(ge=1, le=5)
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: str
    remediation: str


class AuditResult(BaseModel):
    call_id: str
    verdict: Verdict
    risk_score: float = Field(ge=0.0, le=1.0)
    findings: list[Finding]
    audit_version: str = "1.0"


class BatchInput(BaseModel):
    calls: list[CallInput] = Field(..., min_length=1, max_length=10_000)


class BatchResult(BaseModel):
    results: list[AuditResult]
    summary: dict[str, int]


class Stats(BaseModel):
    audited_calls: int
    safe_calls: int
    policy_violations: int
    safety_breaches: int
    retained_records: int
    retained_safe_calls: int
    retained_policy_violations: int
    retained_safety_breaches: int
