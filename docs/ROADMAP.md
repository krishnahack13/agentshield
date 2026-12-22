# Roadmap

Each phase ends with something that runs and can be demoed.

## Phase 1 — Gateway core (Go)
- [x] OpenAI-compatible reverse proxy with health check and request logging
- [x] Detector interface and first rule-based detectors (API keys and secrets, emails, phone numbers)
- [x] Inspect request bodies (chat messages) before forwarding; block or redact by policy
- [ ] Inspect responses, including streamed (SSE) responses
- [x] JSON policy file: per-detector and per-category action (allow, redact, block)
- [x] Structured audit log of every decision (detector, role, length; never the matched text)

## Phase 2 — ML detectors (Python, FastAPI)
- [ ] Prompt-injection classifier using an open Hugging Face model
- [ ] PII entity recognition (names, addresses, Indian ID formats like Aadhaar and PAN)
- [ ] Embeddings of known jailbreak and injection prompts in pgvector; flag close matches
- [ ] Gateway calls the detector service with a strict timeout and a fail-open/fail-closed setting

## Phase 3 — Agent and tool-call security
- [ ] Parse tool calls in model responses; allowlist tools and argument patterns per agent
- [ ] Detect indirect prompt injection in tool results (web pages, emails, documents)
- [ ] MCP server config scanner: risky tool permissions and exposed credentials

## Phase 4 — Dashboard (Angular)
- [ ] Incident list with the flagged text, detector, and decision
- [ ] Policy editor
- [ ] Traffic and detection charts

## Phase 5 — Evaluation and deployment
- [ ] Evaluation harness: precision and recall of each detector on public injection datasets
- [ ] Latency benchmark of the gateway (added overhead per request)
- [ ] `docker compose` for local use, Kubernetes manifests, GitHub Actions CI
