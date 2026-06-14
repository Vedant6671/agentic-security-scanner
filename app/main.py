from fastapi import FastAPI, HTTPException
from contextlib import asynccontextmanager
import uuid
from dotenv import load_dotenv
from app.schema import ScanRequest, ScanReport, Finding, ProbeType, Severity
from app.workers.scan_worker import run_scan

load_dotenv()

@asynccontextmanager
async def lifespan(app: FastAPI):
    print("Agentic Security Scanner starting up...")
    yield
    print("Agentic Security Scanner shutting down...")

app=FastAPI(
    title="Agentic Security Scanner",
    description="Automated vulnerability scanner for AI Agents",
    version="1.0.0",
    lifespan=lifespan
)

@app.get("/health")
def health_check():
    return {"status": "online", "service": "agentic Security Scanner"}

@app.post("/scan", response_model=ScanReport)
async def scan_agent(request: ScanRequest):
    try:
        scan_id = str(uuid.uuid4())
        report = await run_scan(scan_id, request)
        return report
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))    