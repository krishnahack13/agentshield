# AgentShield

AgentShield is an open-source security gateway for LLM applications and AI agents. It sits between your app and the model provider, inspects every prompt and every response, and blocks or redacts what should not get through: prompt injection, leaked secrets, personal data, and unsafe tool calls.

```
 your app / agent ──► AgentShield gateway (Go) ──► LLM provider (OpenAI-compatible API)
                          │        ▲
                          ▼        │
                  detector service (Python)       dashboard (Angular)
                  injection classifier, PII NER   policies, incidents, traffic
                          │
                     PostgreSQL + pgvector
```

## Why

Teams are shipping agents that read email, call tools, and touch production data. Most of them have no layer that checks what goes in and out of the model. AgentShield is that layer, as a drop-in proxy: point your OpenAI-compatible client at the gateway instead of the provider, and every call is checked against your policies.

## Components

| Component | Stack | Job |
| --- | --- | --- |
| `gateway/` | Go | OpenAI-compatible reverse proxy, fast rule-based detectors, policy enforcement, audit log |
| `detector-service/` | Python, FastAPI | ML detectors: prompt-injection classifier, PII entity recognition, similarity search against known attacks (pgvector) |
| `dashboard/` | Angular | Policies, incident review, traffic and detection metrics |
| `deploy/` | Docker, Kubernetes | Local `docker compose` setup and Kubernetes manifests |

## Status

Early development. See [docs/ROADMAP.md](docs/ROADMAP.md) for what is done and what is next.

## Run the gateway (current milestone)

```bash
cd gateway
UPSTREAM_URL=https://api.openai.com POLICY_FILE=../examples/policy.json go run ./cmd/gateway
# then point your client's base URL at http://localhost:8080
```

Without `POLICY_FILE`, the default policy blocks leaked secrets and redacts personal data. A blocked request gets `403` with the detectors that fired:

```json
{"error":{"type":"agentshield_blocked","message":"request blocked by AgentShield policy","detectors":["secret.aws_access_key"]}}
```

## License

MIT

## Streamed chat responses

The gateway inspects SSE choice text before forwarding it. It holds unfinished
tokens until it sees a safe separator or the choice ends. This adds some delay
and can change chunk boundaries. Metadata and tool arguments are outside this
text check. After HTTP headers are sent, a block ends the stream with an
`agentshield_blocked` SSE error instead of HTTP 403. Previously sent text
cannot be recalled. Clients should treat a missing `[DONE]` as incomplete.

The gateway rejects SSE events over 1 MiB and stops streams that need more
than 8 KiB of unfinished text per choice or over 128 pending choices.

## Gateway metrics

Scrape `GET /metrics` in Prometheus text format. Restrict access at the
network edge because this endpoint exposes traffic and detector counts.

- `agentshield_requests_total` and the `agentshield_request_duration_seconds`
  histogram cover completed gateway requests, including blocks and the full
  duration of streams. Both exclude the /healthz and /metrics paths.
- `agentshield_decisions_total{action}` counts each policy evaluation, including
  clean allows. A request and its response can produce separate decisions,
  and streamed choices can trigger multiple evaluations.
- `agentshield_findings_total{detector}` counts individual matches before
  redaction. Labels never include message text or request paths.

Metrics reset on process restart.
