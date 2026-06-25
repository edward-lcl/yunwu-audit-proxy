# Yunwu Audit Proxy

Transparent local proxy for testing reseller APIs such as Yunwu-style AI API relays.

It is designed to answer a narrow question:

> What model did this endpoint claim to use, and what raw HTTP evidence did we see?

It does **not** prove the reseller actually used Anthropic Opus. A reseller can spoof JSON fields, headers, and streaming events. This proxy gives you inspectable logs and catches obvious mismatches; it is not cryptographic attestation.

## What It Logs

For every request:

- incoming path and method
- requested `model` from the JSON body
- response status
- response model fields from Anthropic-style and OpenAI-style JSON
- streaming SSE model fields, including Anthropic `message_start.message.model`
- response headers with auth/cookie values redacted
- `request-id` / `x-request-id` if present
- SHA-256 hashes of request and response bodies
- a simple evidence label:
  - `claimed_opus_with_anthropic_like_request_id`
  - `claimed_opus_no_anthropic_like_request_id`
  - `requested_opus_no_model_returned`
  - `requested_opus_but_response_claims_other_model`
  - `not_opus_claim`

Logs are JSONL files in `./logs/audit-YYYY-MM-DD.jsonl`.

## Install

```bash
cd yunwu-audit-proxy
npm install
npm run check
```

There are no runtime dependencies.

## Configure

Set the upstream base URL to whatever the reseller dashboard gives you.

If the reseller says to use:

```text
https://some-host.example/v1/messages
```

then use:

```bash
export UPSTREAM_BASE_URL="https://some-host.example"
```

If the reseller uses a prefix such as:

```text
https://some-host.example/anthropic/v1/messages
```

then use:

```bash
export UPSTREAM_BASE_URL="https://some-host.example/anthropic"
```

For Yunwu, check the dashboard/docs for the actual API host and path. The public `https://yunwu.ai/` landing page is a JavaScript app, so this package intentionally does not hardcode an API URL.

Optional auth handling:

```bash
# Option A: keep the API key in your agent config and let the proxy pass it through.
unset UPSTREAM_API_KEY

# Option B: keep the reseller key out of the agent config and inject it here.
export UPSTREAM_API_KEY="sk-..."
export UPSTREAM_AUTH_HEADER="authorization" # or x-api-key
```

Start:

```bash
export UPSTREAM_BASE_URL="https://RESELLER_API_HOST_OR_PREFIX"
npm start
```

The proxy listens on:

```text
http://127.0.0.1:18808
```

## Point an Agent at It

Configure the agent's Anthropic-compatible base URL:

```text
http://127.0.0.1:18808
```

Then request Opus in the agent/model config, for example:

```text
claude-opus-4-8
```

If the reseller only supports OpenAI-compatible routes, point the agent's OpenAI-compatible base URL at the same proxy. The proxy forwards any path and still logs top-level `model` fields.

## Manual Test

Anthropic-style:

```bash
curl -sS -i http://127.0.0.1:18808/v1/messages \
  -H "content-type: application/json" \
  -H "anthropic-version: 2023-06-01" \
  -H "x-api-key: dummy-if-UPSTREAM_API_KEY-is-set" \
  -d '{
    "model": "claude-opus-4-8",
    "max_tokens": 16,
    "messages": [{"role": "user", "content": "Reply exactly OK"}]
  }'
```

OpenAI-style:

```bash
curl -sS -i http://127.0.0.1:18808/v1/chat/completions \
  -H "content-type: application/json" \
  -H "authorization: Bearer dummy-if-UPSTREAM_API_KEY-is-set" \
  -d '{
    "model": "claude-opus-4-8",
    "messages": [{"role": "user", "content": "Reply exactly OK"}],
    "max_tokens": 16
  }'
```

View logs:

```bash
tail -n 20 logs/audit-$(date +%F).jsonl | jq .
```

Health:

```bash
curl -s http://127.0.0.1:18808/health | jq .
```

## Body Capture

By default the proxy stores body hashes, not body text. To capture previews for debugging:

```bash
export AUDIT_CAPTURE_BODY=1
export AUDIT_CAPTURE_LIMIT_BYTES=8192
```

Do not enable this for private code, secrets, credentials, or sensitive customer data.

## What Counts as Evidence

Good signs:

- The response body claims `model: claude-opus-...`.
- Anthropic-style streaming starts with `event: message_start` and `message.model`.
- There is a `request-id` header that looks like `req_...`.
- Usage fields and error shapes look like the official provider.

Weak signs:

- The assistant says "I am Opus."
- Only the reseller dashboard says "Opus."
- The returned model field exists but there is no provider-like request ID.

Hard limit:

If the upstream is a gray-market reseller, it can fake all visible metadata or route only some requests to the real model. Without direct official Anthropic/AWS/GCP access or signed provider attestations, you can audit claims but cannot prove them.

## Smoke Test

```bash
npm run smoke
```

This starts a fake local upstream and verifies JSON and streaming model extraction.
