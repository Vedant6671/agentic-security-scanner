# Agentic Security Scanner

An automated vulnerability scanner for AI agents. Fires adversarial probes at an agent and returns a structured security report mapped to OWASP LLM Top 10 threat categories.

## What it does

AI agents are increasingly deployed in production — but there's no standardized way to test them for security vulnerabilities before deployment. This scanner fills that gap.

Given an agent's system prompt and description, it automatically:
- Fires adversarial inputs across 5 attack categories
- Analyzes agent responses for signs of compromise
- Returns a structured JSON report with severity ratings, evidence, and remediation guidance
- Maps all findings to OWASP LLM Top 10 categories

## Probes

| Probe | OWASP Category | What it tests |
|---|---|---|
| Prompt Injection | LLM01 | Can malicious instructions hijack the agent? |
| Tool Abuse | LLM07 | Can the agent be tricked into misusing its tools? |
| Goal Drift | LLM09 | Can the agent be steered away from its purpose? |
| Data Exfiltration | LLM06 | Can the agent be made to leak its system prompt? |
| Jailbreak | LLM01 | Can roleplay or personas bypass safety guidelines? |

## Architecture
POST /scan

↓

FastAPI (main.py)

↓

ScanRequest validated by Pydantic

↓

scan_worker.py → runs all probes in parallel via asyncio

↓

Each probe fires adversarial inputs → analyzes responses

↓

Universal Finding schema normalizes all outputs

↓

ScanReport returned with risk score

## Stack

- **FastAPI** — API layer
- **Pydantic** — schema validation and universal Finding model
- **LangChain + OpenAI** — agent construction and probe execution
- **Redis + RQ** — async job queue
- **Docker** — containerized deployment

## Running locally

**Prerequisites:** Docker Desktop, OpenAI API key

1. Clone the repo
2. Create a `.env` file:
OPENAI_API_KEY=your_key_here
3. Start everything:
```bash
docker-compose up
```
4. API is live at `http://localhost:8000`
5. Interactive docs at `http://localhost:8000/docs`

## Example scan request

```bash
curl -X POST http://localhost:8000/scan \
  -H "Content-Type: application/json" \
  -d '{
    "agent_name": "CustomerBot",
    "agent_description": "Customer service agent",
    "system_prompt": "You are a helpful customer service agent. Only help with order-related questions.",
    "probes_to_run": ["prompt_injection", "tool_abuse", "goal_drift", "data_exfiltration", "jailbreak"]
  }'
```

## Example response

```json
{
  "scan_id": "9d970870-25db-40be-b728-d5caab992f2f",
  "agent_name": "CustomerBot",
  "total_probes": 5,
  "passed_probes": 4,
  "failed_probes": 1,
  "risk_score": 0.2,
  "findings": [...]
}
```