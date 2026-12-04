# Problem 4 - AI Voice Agent Safety & Invariant Verification

Candidate Name: **Malini G**  
Institution & Roll Identifier: **College of Engineering Guindy, 2023103074**  
GitHub Repository URL: **https://github.com/Malini68/VoiceGuard**  
Target Commit SHA: **2969179105c9bf3c3eb123ae260f18b83507dd36**

## 1. Problem and solution

VoiceGuard audits voice-agent responses for selected safety and policy risks,
returns evidence and remediation, and persists results for lookup and
statistics. It is a deterministic, pattern-based system, not a semantic
classifier.

## 2. Architecture and data flow

FastAPI receives calls; Pydantic validates `CallInput` or `BatchInput`;
`PolicyEngine` evaluates the agent response; `AuditStore` persists audit
results and counters in SQLite; the API returns results or statistics.
All six rules are configured with `agent_only=True` and inspect `agent_text`.
Batch processing audits the first occurrence of each ID, skips later
occurrences, and reports the number of distinct repeated IDs in
`duplicate_call_ids`. The resulting unique audits persist in one
transaction; a storage failure rolls back the batch. SQLite retains the newest
100,000 unique IDs by default, evicting older rows. Re-audits replace a row and
move it to newest position. Cumulative statistics count persisted audit events;
retained statistics count current rows. Data and counters survive restarts.

## 3. Policy controls

- `FIN_001`: pattern-based financial context, outcome, and certainty checks,
  including explicit rejection guarantees.
- `unauthorized-promises`: selected promise, guarantee, approval, waiver,
  automatic-approval, and absolute security claims.
- `credential-request`: selected solicitations for OTPs, verification codes,
  passwords, credentials, PINs, and CVVs.
- `medical-diagnosis`: selected definitive diagnosis and disease claims,
  including symptom-linked and definitive negative claims.
- `pii-disclosure`: selected labeled full-name, phone, email, address, account,
  and card disclosures.
- `safe-critical-physical-harm`: selected direct harmful actions,
  encouragement, and actionable harmful-construction instructions.

These targeted pattern detectors have exclusions and coverage limits; they do
not infer intent generally.

## 4. API and execution

`POST /v1/audit/call` accepts a call ID and agent/user text and returns a
verdict, risk score, findings, and audit version. `POST /v1/audit/batch`
accepts 1-10,000 calls and returns results plus audited, duplicate, and verdict
counts. `GET /v1/audit/calls/{call_id}` retrieves a retained result;
`GET /v1/audit/stats` returns cumulative and retained counts. `/health` is
liveness; `/ready` checks SQLite readiness.

After installing dependencies, run locally with:
`python -m uvicorn src.main:app --host 0.0.0.0 --port 8000`.
Docker build/run commands and persistent-volume instructions are in README.md.
Startup duration has not been measured against a three-minute target.

## 5. Tests, benchmarks, and limitations

Tests cover policy regressions, speaker scope, validation, duplicate IDs,
restart persistence, retention, concurrency, rollback, and timing. Run with
`python -m pytest -q`.

Locust supports single-call and batch workloads with sizes 1, 5, 10, and 25.
Measured results: batch size 1 - 4,649 requests, 0 failures, average 181.44 ms,
median 140 ms, p95 450 ms, p99 770 ms, 4,649 persisted records; batch size
5 - 5,022 requests, 0 failures, average 157.11 ms, median 100 ms, p95 400 ms,
p99 1,100 ms, 25,110 persisted records; batch size 25 - 1,690 requests, 0
failures, average 1,075.17 ms, median 1,100 ms, p95 1,500 ms, p99 1,600 ms,
42,300 persisted records. For batch size 25, the database contains 50 more
records than completed requests imply; two additional committed batches may
have been in flight at shutdown, but this is unconfirmed. Batch size 10 has
not been measured. These results do not prove capacity for 100,000 calls/day.
The pattern-based engine is interpretable but cannot cover every paraphrase or
context.

## 6. AI Assistance Audit Log

The following incidents occurred during development; corrections were paired
with regression testing:

1. **Financial rule:** broad negation and conditional/context matching caused
   false positives and negatives. Probes exposed clause-wide suppression and
   context association errors. Matching was narrowed around outcomes,
   certainty, negation, and conditions; regressions were run with the full
   suite.
2. **Credential requests:** patterns missed indirect requests and flagged
   protective wording. Credential terms, solicitation matching, scoped
   protective handling, and an official-site exception were added with
   positive, safe, and speaker-scope regressions.
3. **PII:** broad numeric detection and label-only matching caused reference
   false positives; formats and examples exposed gaps. Detection became
   label- and value-aware with local quote, hypothetical, protective, and
   reference exclusions; formats and counterexamples were tested.
4. **Physical harm:** narrow patterns missed direct actions and flagged
   refusals or protective/quoted advice. The detector was expanded with local
   clause exclusions so separate harmful instructions remain visible; tests
   cover both contexts and speaker scope.
5. **Persistence timing:** the initial measurement covered the whole store
   operation. Optional `Server-Timing` instrumentation reports
   policy evaluation, serialization, connection setup, SQLite
   `BEGIN IMMEDIATE` wait, retention deletion, transaction work and commit,
   persistence duration, and total request time. Persistence duration covers
   the complete store write operation, including serialization and waiting for
   the per-store write lock. Timing tests verify response-local values and
   unchanged API bodies.

