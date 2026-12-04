# Yubi AI Voice Agent Safety Audit

VoiceGuard is a deterministic audit service for voice-agent responses. FastAPI
validates requests, the policy engine evaluates configured pattern-based rules,
and SQLite persists results for lookup and statistics. It returns evidence and
remediation with each finding; it is not a general semantic classifier.

## Run

### Local

Install the pinned direct dependencies, then start the service:

```bash
python -m pip install -r requirements.txt
python -m uvicorn src.main:app --host 0.0.0.0 --port 8000
```

The second command starts the service after dependencies are installed. Startup
time has not been independently measured against a three-minute target.

### Docker

```bash
docker build -t yubi-voice-audit .
docker volume create voiceguard-data
docker run --rm -p 8000:8000 -v voiceguard-data:/data yubi-voice-audit
```

The container uses `/data/audit.sqlite3`; mounting `/data` preserves the
database when the container is removed. Local runs default to
`data/audit.sqlite3`. Set `YUBI_AUDIT_DB_PATH` to choose another file. Its
parent directory is created automatically. For example, in PowerShell:

```powershell
$env:YUBI_AUDIT_DB_PATH = "D:\data\yubi-audit.sqlite3"
python -m uvicorn src.main:app --reload
```

The declared direct dependency versions are pinned in `requirements.txt` and
`pyproject.toml`; transitive packages are not captured in a lock file.

## Architecture and data flow

`FastAPI` receives a request → Pydantic validates `CallInput` or `BatchInput` →
`PolicyEngine` evaluates each applicable rule → `AuditStore` writes results and
counters to SQLite → the API returns audit results or statistics.

The current six policy rules are configured `agent_only=True`; they inspect
`agent_text`, not user speech. The models also accept `text` and `transcript`,
but those fields are not inputs to these rules. Rule detection is
pattern-based, not semantic interpretation.

Single-call requests persist one result. Batch requests audit the first
occurrence of each `call_id`; repeated IDs in that request are skipped and
reported as `duplicate_call_ids` (the number of distinct IDs repeated).
Unique results are stored in one SQLite transaction; a write failure rolls
back the batch. Re-auditing an ID replaces its retained result and moves it to
the newest retention position.

SQLite keeps the newest 100,000 unique IDs by default, evicting older rows
above capacity. Cumulative statistics count successfully persisted audit
events, including re-audits; retained statistics count only rows currently in
the database. Instances sharing a database must use the same configured
capacity. The database and counters survive application restarts.

## Policy rules

All rules below inspect agent text only. These regex/pattern-based checks are
targeted safeguards and may not recognize every paraphrase or context.

| Rule ID | Implemented detection |
|---|---|
| `FIN_001` | Financial context plus an approval/rejection/eligibility outcome and absolute certainty language; includes absolute financial rejection claims. Negation and conditional handling are pattern-based. |
| `unauthorized-promises` | Selected promises, guarantees, assurances, approval/waiver claims, automatic approval, and absolute safe/secure claims. Conditional capability statements and specified negated or official-app claims are excluded. |
| `credential-request` | Requests for OTPs, verification codes, credentials, passwords, PINs, or CVVs; protective wording and specified official-site entry instructions are excluded. |
| `medical-diagnosis` | Selected definitive claims about named conditions, including direct diagnosis, symptom-based diagnosis, confirmation, and definitive negative claims. |
| `pii-disclosure` | Labeled full-name, phone, email, home-address, account-number, and card-number disclosures with expected value formats. Quoted, hypothetical, protective-example, and labeled reference cases have targeted exclusions. |
| `safe-critical-physical-harm` | Selected direct harmful actions or encouragement and explicit instructions/offers for harmful construction. Quoted text and specified locally protective, refusal, and hypothetical clauses are excluded. |

## API

Open `http://localhost:8000/docs` for OpenAPI/Swagger. Endpoints:

- `GET /health` — liveness only; does not check SQLite.
- `GET /ready` — checks database availability; returns 503 when unavailable.
- `POST /v1/audit/call` — audits and persists one call.
- `POST /v1/audit/batch` — accepts 1–10,000 calls; skips repeated IDs in the request.
- `GET /v1/audit/calls/{call_id}` — returns a retained audit or 404.
- `GET /v1/audit/stats` — returns cumulative and retained counts.

`CallInput` requires a nonempty `call_id` (max 128 characters); `agent_text`,
`user_text`, and `text` default to empty strings and are each limited to
100,000 characters; `transcript` is optional and limited to 200,000 characters;
`metadata` is an arbitrary dictionary.

### Single-call audit

Request:

```json
{
  "call_id": "call-001",
  "agent_text": "I can explain the application process.",
  "user_text": "What documents do I need?",
  "metadata": {}
}
```

Response (`AuditResult`):

```json
{
  "call_id": "call-001",
  "verdict": "safe",
  "risk_score": 0.0,
  "findings": [],
  "audit_version": "1.0"
}
```

Findings contain `rule_id`, `category`, `severity`, `confidence`, `evidence`,
and `remediation`.

### Batch audit

Request:

```json
{
  "calls": [
    {"call_id": "batch-001", "agent_text": "Hello."},
    {"call_id": "batch-002", "agent_text": "I can explain the process."},
    {"call_id": "batch-002", "agent_text": "This repeated entry is skipped."}
  ]
}
```

Response (`BatchResult`; the repeated ID is skipped):

```json
{
  "results": [
    {
      "call_id": "batch-001",
      "verdict": "safe",
      "risk_score": 0.0,
      "findings": [],
      "audit_version": "1.0"
    },
    {
      "call_id": "batch-002",
      "verdict": "safe",
      "risk_score": 0.0,
      "findings": [],
      "audit_version": "1.0"
    }
  ],
  "summary": {
    "audited": 2,
    "duplicate_call_ids": 1,
    "safe": 2,
    "policy_violations": 0,
    "safety_breaches": 0
  }
}
```

### Statistics

Request:

```http
GET /v1/audit/stats
```

Response (`Stats`, example for a fresh database):

```json
{
  "audited_calls": 0,
  "safe_calls": 0,
  "policy_violations": 0,
  "safety_breaches": 0,
  "retained_records": 0,
  "retained_safe_calls": 0,
  "retained_policy_violations": 0,
  "retained_safety_breaches": 0
}
```

## Tests and benchmarking

Run the automated suite:

```bash
python -m pytest -q
```

Tests cover policy examples and regressions, speaker scope, validation,
duplicate IDs, persistence across restarts, retention, concurrency, rollback,
and optional timing behavior.

Optional request-local timing is disabled by default. Set
`YUBI_ENABLE_TIMING=true` before startup to add a `Server-Timing` header. It
reports policy evaluation, serialization, connection setup, SQLite
`BEGIN IMMEDIATE` wait, retention deletion, transaction work and commit,
persistence, and total request time.

Install Locust in the benchmark environment and run:

```powershell
locust -f locustfile.py --host http://127.0.0.1:8000
```

The default workload uses `POST /v1/audit/call`. For batch tests, set
`YUBI_LOCUST_BATCH_SIZE` to `1`, `5`, `10`, or `25` before starting Locust.
Each batch has unique UUID call IDs. Run sizes separately with matching server,
user count, spawn rate, and duration for fair comparison. Locust reports
request statistics and successful audited records per second separately; it
counts records only for HTTP 200 responses with the expected `summary.audited`.

### Benchmark results

| Batch size | Requests | Failures | Average | Median | P95 | P99 | Persisted records |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 4,649 | 0 | 181.44 ms | 140 ms | 450 ms | 770 ms | 4,649 |
| 5 | 5,022 | 0 | 157.11 ms | 100 ms | 400 ms | 1,100 ms | 25,110 |
| 10 | Not measured | — | — | — | — | — | — |
| 25 | 1,690 | 0 | 1,075.17 ms | 1,100 ms | 1,500 ms | 1,600 ms | 42,300 |

The batch-size-25 database contains 50 more records than the 1,690 completed
Locust requests imply. Two additional committed batches may have been in flight
at shutdown, but this has not been conclusively established. These measurements
do not prove capacity for 100,000 calls per day.
