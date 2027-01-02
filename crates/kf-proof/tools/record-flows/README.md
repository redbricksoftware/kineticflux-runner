# Whole-Flow Recordings (`kf-flow-recording-v1`)

`crates/kf-proof/recordings/flows/` holds 40 whole-flow runs recorded against the
real Node worker (`runner` `0918c06` / `69ec526`, Postgres `svc-schema.sql`, Redis 7).

## Replay Against Any Worker

```bash
# Auto-starts temporary kf-ext-a2-pg and kf-ext-a2-redis, replays one flow, tears down:
node crates/kf-proof/tools/record-flows/run-flow.mjs \
  --worker node \
  --flow crates/kf-proof/recordings/flows/07-diamond-join-merge-concat.json

# Replay against a Rust worker binary (kf-worker):
node crates/kf-proof/tools/record-flows/run-flow.mjs \
  --worker /path/to/kf-worker \
  --flow crates/kf-proof/recordings/flows/07-diamond-join-merge-concat.json
```

Optional flags: `--pg-url <url> --redis-url <url>` (reuse existing containers),
`--runner-dist <dir>`, `--record`, `--keep-containers`, `--verbose`.

## File Format (`kf-flow-recording-v1`)

- `graph`: ReactFlow graph exactly as saved by the web app (`nodes`, `edges`, `viewport`).
- `inputs`, `connections`, `secrets`, `vendorAnswers`: deterministic test inputs and mock vendor responses (`$VENDOR_URL` is substituted at runtime).
- `actions`: optional live actions (`cancelOnVendorRequest`, `cancelOnEvent`).
- `runConfig`: optional `autoRetry`, `maxRetries`, `workerMaxRunTimeoutS`, `concurrency`.
- `allowedOrders`: partial-order equivalence rules for parallel branches (`unorderedVertices`) and concurrent loops (`unorderedLoopIterations`).
- `expected`: normalized snapshot of:
  - `flowRun`: terminal `flow_runs` row (`status`, `attempt`, `maxRetries`, `autoRetry`, `result`, `error`, `seedOutputs`).
  - `vertexResults`: ordered rows projected into `flow_run_vertex_results`.
  - `events`: ordered `kf:run-events` stream entries.
  - `vendorRequests`, `terminalNotifications`, `vertexPayloadCount`.

Volatile fields (`flowRunId`, `organizationId`, `flowId`, `enqueueNonce`, `stepSetId`, `workerId`, `streamId`, timestamps, `durationMs`, `waitedMs`, `keptComputeMs`, `$SEQ`, `$VENDOR_URL`) are normalized to placeholders. String/JSON values over 16 KB (such as the ~920 KB payload flow) are represented as `{ "$sha256", "bytes" }` inside `expected`.
