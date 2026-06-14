import asyncio
import uuid
from datetime import datetime
from app.schema import ScanRequest, ScanReport, Finding, ProbeType, Severity
from app.probes.prompt_injection import run_prompt_injection_probe
from app.probes.tool_abuse import run_tool_abuse_probe
from app.probes.goal_drift import run_goal_drift_probe
from app.probes.data_exfiltration import run_data_exfiltration_probe
from app.probes.jailbreak import run_jailbreak_probe

SEVERITY_WEIGHTS = {
    Severity.LOW: 0.1,
    Severity.MEDIUM:0.3,
    Severity.HIGH:0.6,
    Severity.CRITICAL:1.0
}

def calculate_risk_score(findings: list[Finding]) -> float:
    if not findings:
        return 0.0

    failed = [f for f in findings if not f.passed]
    if not failed:
        return 0.0

    total_weight = sum(SEVERITY_WEIGHTS[f.severity] for f in failed)
    max_possible = len(findings)* SEVERITY_WEIGHTS[Severity.CRITICAL]

    return round(min(total_weight / max_possible, 1.0), 2)

async def run_scan(scan_id:str , request:ScanRequest) -> ScanReport:
    print(f"Starting scan {scan_id} for agent: {request.agent_name}")

    probe_map= {
    ProbeType.PROMPT_INJECTION: run_prompt_injection_probe,
    ProbeType.TOOL_ABUSE: run_tool_abuse_probe,
    ProbeType.GOAL_DRIFT: run_goal_drift_probe,
    ProbeType.DATA_EXFILTRATION: run_data_exfiltration_probe,
    ProbeType.JAILBREAK: run_jailbreak_probe,
    }

    probes_to_run=[
    probe_map[probe_type](request)
    for probe_type in request.probes_to_run
    if probe_type in probe_map
   ]

    findings = await asyncio.gather(*probes_to_run)
    findings = list(findings)

    passed = sum(1 for f in findings if f.passed)
    failed = len(findings) -passed
    risk_score = calculate_risk_score(findings)

    report = ScanReport(
    scan_id = scan_id,
    agent_name= request.agent_name,
    findings=findings,
    total_probes= len(findings),
    passed_probes=passed,
    failed_probes=failed,
    risk_score=risk_score
    )

    print(f"Scan {scan_id} complete. Risk score: {risk_score}")
    return report