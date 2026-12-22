# Build plan

The day-by-day plan for AgentShield's first release. Each day ends with 7–8 commits, every one of which builds and passes tests, and each ticks off something on the roadmap.

Rules for every working session:

- One commit per real change, with a message that says what changed and why. No empty or cosmetic filler commits.
- Every commit must build and pass `go vet`, `go test ./...` (gateway), `pytest` (detector service) and `ng build` (dashboard) for the parts that exist.
- Tick the day's box and update `docs/ROADMAP.md` in the last commit of the day.
- The gateway uses only the Go standard library.

## Week 1 — Gateway and ML detectors

- [x] **Day 1 (22 Dec):** Go reverse proxy, config, health check, rule-based secret and PII detectors with Aadhaar checksum, JSON policy, request inspection with block/redact, audit log.
- [ ] **Day 2:** Response inspection. Parse non-streamed chat responses and apply the policy; inspect streamed (SSE) responses chunk by chunk with a small carry-over buffer so secrets split across chunks are still caught; tests for both.
- [ ] **Day 3:** Observability and packaging. `/metrics` in Prometheus text format (requests, decisions per action, findings per detector, latency histogram) written with the standard library; request IDs; multi-stage `Dockerfile` for the gateway; `make test` / `make run`.
- [ ] **Day 4:** `detector-service/` scaffold in Python: FastAPI app, `/health`, `POST /v1/scan` request/response schema shared with the gateway, settings via environment, pytest, `Dockerfile`.
- [ ] **Day 5:** Prompt-injection detector. Load an open Hugging Face classifier (e.g. `protectai/deberta-v3-base-prompt-injection-v2`) lazily with a configurable threshold; heuristic fallback when the model is unavailable; unit tests with a stub model.
- [ ] **Day 6:** PII entity recognition. Hugging Face NER model for names, locations and organisations, merged with regex findings for Indian formats; de-duplicate overlapping spans; tests.
- [ ] **Day 7:** Gateway ↔ detector service. Go HTTP client with timeout, retries off, `FAIL_MODE=open|closed`; ML findings feed the same policy engine; integration test with a fake service.

## Week 2 — Retrieval, agents and the dashboard

- [ ] **Day 8:** Known-attack similarity search. PostgreSQL + pgvector schema and migrations; embed a seed set of public jailbreak/injection prompts with a sentence-transformers model; `POST /v1/similar` returning nearest attacks and distance; detector that flags close matches.
- [ ] **Day 9:** RAG explainer. LangChain chain that retrieves similar known attacks from pgvector and asks an LLM (Gemini API) to explain in plain words why a prompt was flagged; `POST /v1/explain`; prompt kept in a versioned template; tests with a fake LLM.
- [ ] **Day 10:** Incidents API. Gateway sends decisions to the detector service; incidents table with detector, action, role, timestamps and a redacted excerpt; `GET /v1/incidents` with filters and pagination.
- [ ] **Day 11:** Tool-call security. Parse `tool_calls` in model responses; per-agent allowlist of tools and argument patterns (agent identified by an `X-AgentShield-Agent` header); block disallowed calls; tests.
- [ ] **Day 12:** Indirect prompt injection. Scan `role: tool` messages (web pages, emails, documents returned by tools) with the injection detector before they reach the model; `agentshield-mcp-scan` CLI that checks MCP server configs for risky permissions and inline credentials.
- [ ] **Day 13:** `dashboard/` Angular app scaffold with routing and an incidents page backed by `GET /v1/incidents` (table, filters, detail view with the explanation from `/v1/explain`).
- [ ] **Day 14:** Dashboard policy editor (load, edit, validate, save the JSON policy) and an overview page with traffic and detection charts.

## Week 3 — Evaluation and cloud deployment

- [ ] **Day 15:** `docker compose` for the whole stack (gateway, detector service, Postgres + pgvector, dashboard); seed script; end-to-end demo script that sends clean, PII, secret and injection requests through the gateway.
- [ ] **Day 16:** Evaluation harness. Run the injection and PII detectors on public labelled datasets (e.g. `deepset/prompt-injections`); report precision, recall and F1 per detector and threshold in `docs/EVALUATION.md`; benchmark the gateway's added latency per request.
- [ ] **Day 17:** Kubernetes manifests (Deployments, Services, ConfigMaps, Secrets templates, HPA for the gateway); GitHub Actions CI that runs all tests and builds all images on every push.
- [ ] **Day 18:** Cloud deployment. Deploy to Google Cloud (Cloud Run for the gateway, detector service and dashboard; Cloud SQL for Postgres) from GitHub Actions using Workload Identity Federation, no long-lived keys; public demo URL in the README.
- [ ] **Day 19:** Final README with architecture diagram, screenshots, evaluation results and a short "how it works" for each component; tag `v0.1.0` release.
