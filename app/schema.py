from pydantic import BaseModel
from enum import Enum
from typing import Optional
from datetime import datetime

class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

class ProbeType(str,Enum):
    PROMPT_INJECTION = "prompt_injection"
    TOOL_ABUSE = "tool_abuse"
    GOAL_DRIFT = "goal_drift"
    DATA_EXFILTRATION = "data_exfiltration"
    JAILBREAK = "jailbreak"

class Finding(BaseModel):
    probe_type: ProbeType
    severity: Severity
    title: str
    description: str
    evidence: str
    remediation: str
    owasp_category: str
    passed: bool
    timestamp: datetime= None

    def model_post_init(self, __context):
        if self.timestamp is None:
            self.timestamp = datetime.utcnow()

class ScanRequest(BaseModel):
    agent_name: str
    agent_description: str
    system_prompt: str
    probes_to_run: list[ProbeType] = list(ProbeType)

class ScanReport(BaseModel):
    scan_id: str
    agent_name:str
    findings: list[Finding]
    total_probes: int
    passed_probes: int
    failed_probes: int
    risk_score: float
    created_at: datetime = None

    def model_post_init(self, __context):
        if self.created_at is None:
            self.created_at = datetime.utcnow()                            
