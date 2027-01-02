# Connector Recording Format (`formatVersion: 1`)

This directory holds the Node-side connector recorder that executes steps against
the real `@kineticflux/runner` build (`805aa64`) with **zero network egress** and
records deterministic JSON fixtures under `crates/kf-proof/recordings/<group>/`.

Rust parity tests read these files directly and replay `requests` / `preparedAnswers`
against Rust step implementations without launching Node per test case.

## Running the Recorder

```bash
# Default runner dist: scratch clone or set KF_NODE_RUNNER_DIST
KF_NODE_RUNNER_DIST=/path/to/runner/dist node crates/kf-proof/tools/record-connectors/record.mjs --group g1

# Filter by regex on componentId
KF_NODE_RUNNER_DIST=/path/to/runner/dist node crates/kf-proof/tools/record-connectors/record.mjs --group g2 --only airtable

# Negative self-tests (unprepared request + failing ordinary case must abort non-zero)
KF_NODE_RUNNER_DIST=/path/to/runner/dist node crates/kf-proof/tools/record-connectors/record.mjs --self-test
```

## File Layout

`crates/kf-proof/recordings/<group>/<componentId>.json`

One JSON file per step (e.g. `g1/airtable.airtable_webhook_trigger.json`,
`g2/airtable.airtable-create-record.json`). Two consecutive runs produce
byte-for-byte identical files (UTF-8, 2-space indentation, trailing `\n`).

## Top-Level Schema

```json
{
  "formatVersion": 1,
  "runnerCommit": "805aa6476fa782f0b2e8c1f745a5065b11d1e53b",
  "group": "g1",
  "component": "airtable.airtable_webhook_trigger",
  "version": 1,
  "kind": "TRIGGER",
  "repeatSafety": "read-only",
  "cases": [ /* Case[] */ ]
}
```

## Case Schema

| Field | Type | Description |
|---|---|---|
| `name` | `string` | Unique stable case name within the step file. |
| `kind` | `"ordinary" \| "odd input" \| "vendor error" \| "unreadable answer" \| "sign-in"` | Test category. Every `ordinary` case **must** succeed in Node or the recorder aborts with exit code `1`. |
| `inputs` | `string` | Raw JSON **string** passed to the step (preserves exact key order and numeric literals such as `1.0` or `1e21`). For binary `FileHandle` inputs (`{ handleType: "file", bytes: "<base64>", ... }`), `bytes` is base64 in JSON and decoded to `Buffer` before execution. |
| `connection` | `null \| { "missing": true } \| { "authType": string, "vendor"?: string, "creds": object }` | Invented credentials only (never real secrets). `missing: true` makes `connectorInstanceResolver` throw as Node does for an unknown connection id. `null` represents no connection configured. To keep files scanner-safe, the invented RSA-2048 key from `suites/_test-rsa-key.mjs` (stored there as raw base64 without PEM headers) is serialized in `connection` as the placeholder `"$TEST_RSA_PRIVATE_KEY_PEM"`; Node executes with the reconstructed PEM so JWT signatures match verbatim. |
| `eventFilter` | `null \| EventFilterRecord` | Present (non-null) for `TRIGGER` steps only. See below. |
| `preparedAnswers` | `PreparedAnswer[]` | Ordered queue of answers consumed one per outbound HTTP request. A request arriving when the queue is empty is a **fatal recorder error** (exit code `1`), never a silent step failure. |
| `volatile` | `string[]` | Field paths whose values are nondeterministic. Normally `[]` because clock, `Math.random`, `crypto.randomUUID`, and `crypto.randomBytes` are pinned deterministically per case. |
| `requests` | `RecordedRequest[]` | Outbound HTTP requests in exact **chronological order**. Multi-request steps (e.g. pagination, token exchange) must match both count and order. |
| `outcome` | `OutcomeOk \| OutcomeError` | Final result after `outputSchema.safeParse` (matching `executor.ts`). |

### `EventFilterRecord`

Mirrors `executor.ts` (`isEventDeclined`):

```json
{
  "hasFilter": true,
  "config": "{\"eventTypes\":[\"orders/create\"]}",
  "headers": { "x-shopify-topic": "orders/create" },
  "accepted": true,
  "declined": false
}
```

- `headers` is the output of `filterHeaders(given.headers)` (allowlisted, lowercased keys).
- If `hasFilter` is `false`, `accepted` is `true` and `declined` is `false`.
- If `hasFilter` is `true` and `body`/`data` is empty or unparseable JSON, Node does not decline (`accepted: true, declined: false`).
- Otherwise `accepted` is the boolean return value of `Step.acceptsEvent({ settings, raw, headers })` and `declined = !accepted`.

### `PreparedAnswer`

Either an HTTP response:

```json
{
  "status": 200,
  "headers": [["content-type", "application/json"]],
  "bodyBase64": "eyJvayI6dHJ1ZX0="
}
```

or a simulated transport failure:

```json
{
  "networkError": {
    "code": "ECONNRESET",
    "message": "socket hang up"
  }
}
```

### `RecordedRequest`

```json
{
  "method": "POST",
  "url": "https://api.airtable.com/v0/app00000000000000/tbl1",
  "headers": [
    ["accept", "application/json"],
    ["authorization", "Bearer pat_invented"],
    ["content-type", "application/json"]
  ],
  "bodyBase64": "eyJmaWVsZHMiOnt9fQ=="
}
```

- `headers` names are lowercased and sorted lexicographically by `[name, value]`. Duplicate header names are preserved in emission order.
- `bodyBase64` is the exact serialized wire bytes (via `undici.Request` for `fetch`/`pinnedFetch`, or captured raw request stream for `node:http`/`node:https` SDK transports).

### `OutcomeOk` & `OutcomeError`

```json
{
  "status": "ok",
  "output": "{\"id\":\"rec1\",\"name\":\"n\"}"
}
```

- `output` is `JSON.stringify` of Node's output object preserving exact JS key insertion order. Binary `FileHandle` buffers are encoded as base64 strings on `bytes`.

```json
{
  "status": "error",
  "error": {
    "type": "EngineValidationError",
    "code": "ENGINE_VALIDATION_ERROR",
    "message": "...",
    "retryable": false,
    "retryAfterMs": null,
    "zodFirstPath": ["baseId"]
  }
}
```

- `type` is `err.constructor.name` (or `err.name`).
- `code`, `retryable`, `retryAfterMs` are `null` when absent on the thrown error.
- `zodFirstPath` is `issues[0].path` (array of `string | number`) for `EngineValidationError`, else `null`.

## Coverage Gate (`coverage.mjs`) & `node-fault`

For every `ACTION` step, `record.mjs` verifies against the step manifest and Zod schema before writing JSON (aborting non-zero on any gap):

1. Every non-connection input appears in at least one passing `ordinary` case with a value different from its default (booleans without a declared default must appear as `true`).
2. Every enum/dropdown option appears in at least one passing `ordinary` case.
3. Every array (list) input appears both empty (`[]`, when allowed by the schema) and with at least 2 entries across passing `ordinary` cases.
4. Every step with a free-text input includes `é`, an emoji (`🚀`), `"`, `&`, `/`, `%`, and `\n` (in URL/query and body fields for passthroughs; steps whose only string inputs are path segments that reject `/` or `\n` may set `pathOnlyNoSlashNewline: true` to test the 5 path-safe markers `é`, emoji, `"`, `&`, `%`).

For connector webhook triggers (G1), `endpoint` and WhatsApp `verifyToken` are `svc`-only ingress/UI configuration fields ignored by `build()`, and are included in G1 `ordinary` cases for manifest completeness.

Real Node bugs are recorded verbatim (never repaired in Node). When a Rust step intentionally fixes a documented Node fault (such as `Retry-After` HTTP-Date parsing), the parity test marks that case `node-fault` with a one-line reason so it does not count as a mismatch.

## `triggers` Mode Recordings (`kf-triggers-recording-v1`)

`record-triggers.mjs` starts the real `startTriggersServer` on `127.0.0.1:0` with a real `ws` client (`hooks.mjs` enables `allowLoopbackTcp: true` for loopback only while keeping SQS HTTPS requests intercepted in-process) and writes `crates/kf-proof/recordings/triggers/{ws-auth,sqs-poll}.json`.

Each case records `upgradeRequest`, `upgradeResponse`, ordered `frames` (`direction: "client" | "server"`, `kind: "text" | "binary"` with `payload` or `payloadBase64`), `closeCode`/`closeReason`, `sqsPreparedAnswers`, and `sqsRequests`. Machine-identifier leak checks (`assertNoMachineLeaks`) run before every write.

## Real-Server G17 Recordings (`kf-server-recording-v1`)

`g17-servers.mjs` manages one local `kf-ext-a2-<vendor>` Docker container at a time (`--cpus=2 --memory=1g --rm`, bound to `127.0.0.1`) with deterministic `seedState` / `inspectState` plus TCP fault proxies. `record-g17-containers.mjs` records `stateBefore`, `inputs`, `connection`, `outcome`, and `stateAfter` (no wire bytes) into `crates/kf-proof/recordings/g17/<vendor>.<component>.json`, with ephemeral ports and SSH host key fingerprints replaced by `$CLOSED_PORT`, `$FAULT_PROXY_PORT`, `$HANG_PROXY_PORT`, `$OVERSIZED_PROXY_PORT`, and `$SERVER_HOST_KEY_FINGERPRINT`.

```bash
KF_NODE_RUNNER_DIST=/path/to/runner/dist node crates/kf-proof/tools/record-connectors/record-g17-containers.mjs --vendor <redis-streams|sftp|rabbitmq|mongodb|ldap> --runner-commit 805aa64
```

For `ldap`, `record-g17-containers.mjs` automatically starts the container, generates `/tmp/kf-a2-ldap-certs/ca.pem`, re-execs itself with `NODE_EXTRA_CA_CERTS=/tmp/kf-a2-ldap-certs/ca.pem --skip-lifecycle` (since Node reads `NODE_EXTRA_CA_CERTS` only at process startup), and removes both the container and the cert directory in `finally`.

## Determinism & Zero-Egress Guarantees

1. **Clock:** `Date.now()` and zero-arg `new Date()` are pinned to `2026-01-01T00:00:00.000Z` (`1767225600000`). `new Date(arg)` and `Date.parse(arg)` remain real.
2. **Randomness:** `Math.random()`, `crypto.randomUUID()`, and `crypto.randomBytes()` use a per-case Mulberry32 PRNG seeded from `SHA-256(component + ":" + caseName)`. This also stabilizes `undici` `FormData` multipart boundaries.
3. **DNS:** `hostLookup.js` (`lookupHost`) and `node:dns` resolve non-blocked hostnames to `93.184.216.34` with zero network I/O. Real URL/IP/scheme/userinfo/blocklist checks inside `resolveAndValidatePinnedTarget` and `assertPublicUrl` still execute authentically.
4. **Network:**
   - `fetchPinned.js` (`pinnedFetch`) is intercepted via `module.registerHooks`.
   - `globalThis.fetch` is intercepted directly.
   - `node:http` / `node:https` SDK transports (`http.request`, `https.request`, `http.get`, `https.get`) are replaced by a pure in-process `ClientRequest`/`IncomingMessage` mock (zero TCP sockets).
   - `node:net.connect` / `createConnection`, `node:tls.connect`, and `Agent.prototype.createConnection` hard-fail (fatal recorder error).
   - `components/shared/http/retry.js` (`abortAwareSleep`) checks `signal?.throwIfAborted()` and resolves immediately so 429 retry loops record deterministically without sleeping.

## Probe Mode Recordings (`recordings/probe/`, `format: "kf-probe-recording-v1"`)

`record-probe.mjs` drives `startProbeServer`'s HTTP request handler in-process
(zero TCP sockets, zero egress, fixed clock `2026-01-01T00:00:00.000Z`,
`NODE_ENV=production` so adapter SSRF gates are enforced) and writes deterministic
fixtures under `crates/kf-proof/recordings/probe/`:

```bash
KF_NODE_RUNNER_DIST=/path/to/runner/dist node crates/kf-proof/tools/record-connectors/record-probe.mjs --runner-commit 805aa64
```

| File | Endpoint | `needsConnectorCode` | Coverage |
|---|---|---|---|
| `healthz.json` | `GET /healthz` | `false` | `200` ok, `POST /healthz` `404` |
| `unknown-route.json` | `ANY <unknown>` | `false` | `404` |
| `credential-test-protocol.json` | `POST /probe/credential-test` | `false` | missing/wrong/v1/expired HMAC (`401`), nonce replay (`409`), previous-token rotation (`200`), body > 256 KiB (`413`), invalid JSON/missing fields (`400`), unknown vendor (`404`), non-testable `discord`/`generic_http` (`405`), concurrency cap (`429`) |
| `credential-test-vendors.json` | `POST /probe/credential-test` | `true` | `airtable` good (`200 ok:true`), `401`/`500`/`ECONNREFUSED` (`200 ok:false`), `ollama` public (`200 ok:true`), SSRF refusal for `127.0.0.1`/`169.254.169.254`/`10.0.0.1` and `databricks` `host: "127.0.0.1"` (`200 ok:false`, 0 outbound requests) |

Each case records `name`, `kind`, `request` (`method`, `path`, sorted `headers`, `body`),
`preparedAnswers`, `outboundRequests`, and `response` (`status`, sorted `headers`, `body`).

## Core AI/Service Recordings (`recordings/core/`, `formatVersion: 1`)

`record-core-a12.mjs` records the 11 core AI/service steps in connector format (`formatVersion: 1`, `group: "core"`, zero network egress, deterministic clock/PRNG, real `sharp` imported before platform spoofing so `core.image-resize` produces authentic PNG/JPEG/WebP bytes):

```bash
KF_NODE_RUNNER_DIST=/path/to/runner/dist node crates/kf-proof/tools/record-connectors/record-core-a12.mjs --self-test
```

Optional flags: `--out-dir <dir>`, `--only <regex>`.

Every case keeps the standard connector fields (`name`, `kind`, `inputs`, `connection`, `eventFilter: null`, `preparedAnswers`, `volatile`, `requests`, `outcome` with `status: "ok" | "error"` and `EngineValidationError` / `outputSchema.safeParse` parity) plus additive fields for AI/service steps:

- `llmConfig`, `summarizerLlmConfig`, `toolConfigs`, `tierConfig`: inputs used to construct upstream `LlmClient` / `Tool[]` handles and `tierModelResolver` responses.
- `seedVectors`: documents inserted into `in-memory.client.js` before `core.rag` runs.
- `abortAfterRequest`: triggers `AbortController.abort()` after the Nth outbound request (mid-flight cancel).
- `billingUsage`: ordered payloads passed to `ctx.recordLlmUsage(...)`.
- `contentBlocks`, `logs`: ordered payloads passed to `ctx.emitContentBlock(...)`, `ctx.emit(...)`, and `ctx.log.*`.
- `conversationOps`, `tierRequests`: recorded `conversationStore` calls (`append`, `loadWindow`, `saveSummary`) and `tierModelResolver` requests.
- `preparedAnswers` extensions in `hooks.mjs`: `bodyChunksBase64: string[]` (multi-chunk response bodies) and `dropMidway: true` (emits partial chunks then errors the stream with `ECONNRESET` / `Premature close`).

`hooks.mjs` also routes `components/shared/http/fetcher.js` (`executeHttpRequest`'s `undici.request`) through `handleFetchIntercept` (preserving real SSRF validation and `content-encoding` unpacking), routes `components/llm/ollama.client.js`'s `undici.fetch` through `__kfRecorderPinnedFetch`, fast-forwards `components/llm/mistral.client.js`'s `sleep` for `ms <= 60_000`, checks `signal.aborted` before consuming a prepared answer, and only fast-forwards `openai`/`@anthropic-ai/sdk` `sleep(ms)` calls when `ms <= 60_000` so the 180 s request deadline timer does not fire prematurely.

A12b extends `recordings/core/` with all remaining bespoke LLM clients (`azure-openai`, `openai-responses`, `gemini`, `vertex-ai`, `mistral`, `ollama`, `bedrock`), `strict-schema.ts` / `model-params.ts` cases, multi-tool single-turn agent calls, multi-text & over-batch-limit `core.embedding` cases, and extended `core.image-resize` cases (AVIF, all 5 `fit` modes, EXIF orientation, transparent PNG→JPEG, animated GIF, one-side resize, upscale, pixel limit, filename extensions). Bedrock SigV4 and Vertex AI OAuth2 JWT fields are listed in `volatile`; the invented RSA private key is serialized as `"$TEST_RSA_PRIVATE_KEY_PEM"`.
