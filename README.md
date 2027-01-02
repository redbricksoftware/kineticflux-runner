# KineticFlux runner

The program that runs the flows of [KineticFlux](https://github.com/redbricksoftware), an integration platform. It takes runs from the database of `svc` (the KineticFlux API), executes their steps, and reports the results. It knows 920 steps: connectors for 190 vendors, databases, queues, files, mail, AI models, and JavaScript written by users.

It is written in Rust, and is one program without other software to install. It replaces the runner written for Node.js, which is now archived as [kineticflux-runner-node](https://github.com/redbricksoftware/kineticflux-runner-node).

**State: early, and not proven in production yet.** Please read [What was tested, and how](#what-was-tested-and-how) first.

## Quick start

You need a running `svc`, its PostgreSQL database, and Redis.

```bash
docker run --rm -p 127.0.0.1:9090:9090 \
  -e DATABASE_URL='postgres://kf_worker_login:<password>@<host>:5432/kineticflux' \
  -e REDIS_URL='rediss://<host>:6379' \
  -e SVC_INTERNAL_URL='https://<host of svc>' \
  -e SVC_INTERNAL_TOKEN='<the same value as in svc>' \
  ghcr.io/redbricksoftware/kineticflux-runner worker --with-reaper

curl http://127.0.0.1:9090/readyz
```

`DATABASE_URL` names a database user of its own, which can only call the functions that `svc` makes for it. Make it once, as a user that may create roles. With `--with-reaper` it needs both roles:

```sql
CREATE ROLE kf_worker_login LOGIN PASSWORD '…' IN ROLE kf_runner, kf_reaper;
```

Without Docker, take the archive for your system from the [releases](https://github.com/redbricksoftware/kineticflux-runner/releases), compare it with `SHA256SUMS`, unpack it anywhere and start `bin/kf-worker`. Keep the folder together: the program finds `lib` and `vendor` beside it. There are archives for

- Linux on x64 and arm64, with glibc 2.34 or later (Debian 12, Ubuntu 22.04, RHEL 9). Alpine does not work.
- macOS on Apple silicon. The programs are not signed by Apple. If macOS refuses to start them, run `xattr -dr com.apple.quarantine kineticflux-runner`.

## Modes

One program and one image for all modes. The mode is the first argument.

| Command | What it does | Needs |
|---|---|---|
| `kf-worker worker` (or nothing) | Executes runs. Start as many as you like | database, Redis, `svc` |
| `kf-worker reaper` | Repeats or ends the runs of workers that were lost. **Every installation needs one** | database, Redis |
| `kf-worker worker --with-reaper` | Both in one process, for a small installation. Same as `WORKER_WITH_REAPER=true`; off by default | as both |
| `kf-worker worker --with-reaper --with-probe --with-triggers` | Everything in one process, for one company on one machine | as all of them |
| `kf-worker probe` | Does the "Test connection" of an account for `svc` | the way out to the vendors only |
| `kf-worker triggers` | Listens to queues (SQS, Pub/Sub, Kafka) for `svc` | the way out to the vendors only |
| `kf-worker agent register`, `enrol`, `run` | On-Prem Agent: executes runs inside your own network | `svc`, over HTTPS |
| `kf-worker healthcheck` | Asks the mode in the same container whether it is well | |

`kf-worker <mode> --help` shows the options. `kf-worker --check-config` checks the settings of the worker and ends.

Started on their own, give `probe` and `triggers` no database, no Redis and no `SVC_INTERNAL_TOKEN`; they do not use them. Both speak plain HTTP, so put TLS in front of them: `svc` sends credentials only over `https://` and `wss://`, or to the same machine.

**In a container** the program runs as user 1000, without root. The worker answers on port 9090, `probe` on 8090, `triggers` on 8091. The health check of the image finds the mode by itself. `reaper` and `agent` open no port, so for them it only says that the process runs; the reaper reports its health in Redis, under `kf:health:reaper:*`, where `svc` reads it.

**Stopping a worker.** On `SIGTERM` a worker takes no more runs, lets its runs go on until 8 seconds before its time is over (`WORKER_SHUTDOWN_DRAIN_TIMEOUT_S`, 25 seconds), then gives back the runs that have written nothing and ends the others. Whatever stops it must wait longer than that: `docker stop -t 30`, `stop_grace_period: 30s` in Compose, `terminationGracePeriodSeconds: 30` in Kubernetes. Docker's own default of 10 seconds is too short.

## Settings

All settings are environment variables; `.env.example` has those for your own machine. They have the names and the defaults of the Node runner, unless the table says otherwise. A wrong value stops the program at its start, with a sentence that says what is wrong.

### Worker

| Variable | Default | What it is |
|---|---|---|
| `DATABASE_URL` | required | PostgreSQL of `svc`, with the user made above |
| `REDIS_URL` | required | Wake-ups, cancels, events of runs, rate limits. `rediss://` for TLS |
| `STREAM_REDIS_URL`, `HEALTH_REDIS_URL` | `REDIS_URL` | Other servers for the events of runs, and for the signs of life |
| `SVC_INTERNAL_URL` | required | Address of `svc`. `https://`, except on the same machine |
| `INTERNAL_HTTP_HOSTS` | none | Names of containers, such as `svc`, that may be called over plain `http://`. Only for a private network of containers on one machine |
| `SVC_INTERNAL_TOKEN` | required | Secret shared with `svc` |
| `WORKER_CONCURRENCY` | `4` | Runs at the same time, 1 to 256 (`--concurrency`) |
| `WORKER_TIERS` | all | Priorities whose runs it takes, such as `HIGH,DEFAULT` (`--tiers`) |
| `WORKER_WITH_REAPER` | `false` | Do the work of the reaper, too (`--with-reaper`) |
| `WORKER_WITH_PROBE`, `WORKER_WITH_TRIGGERS` | `false` | Also do what `probe` and `triggers` do, with their settings (`--with-probe`, `--with-triggers`) |
| `WORKER_HEALTH_PORT` | none; `9090` in the image | `/healthz` and `/readyz` |
| `WORKER_POLL_INTERVAL_MS` | `200` (Node: `2000`) | How often it looks for runs that no message announced |
| `WORKER_MAX_RUN_TIMEOUT_S` | `3600` | Longest time for one run |
| `WORKER_SHUTDOWN_DRAIN_TIMEOUT_S` | `25` | Time to stop. `GRACEFUL_SHUTDOWN_TIMEOUT_MS` is the same in milliseconds and goes first |
| `WORKER_HEARTBEAT_INTERVAL_S` | `15` | How often a run shows that it is alive |
| `WORKER_RETRY_JITTER_RATIO` | `0.1` | Random part of the wait before a repeat |
| `WORKER_DB_POOL_SIZE` | `10` | Connections to the database |
| `WORKER_DB_CONNECT_TIMEOUT_MS`, `WORKER_DB_STATEMENT_TIMEOUT_MS` | `10000`, `30000` | |
| `PGSSLMODE`, `PGSSLROOTCERT` | | TLS to the database, when the address does not say it |
| `REDIS_COMMAND_TIMEOUT_MS` | `5000` | |
| `RUN_EVENTS_STREAM_MAXLEN` | `100000` | Events kept in Redis |
| `NODE_EXTRA_CA_CERTS` | | A PEM file with more certificate authorities to trust |
| `LOG_LEVEL` | `info` | |
| `KF_ENV` (or `NODE_ENV`) | production | `development` or `test` relaxes checks that protect an installation |
| `TERMINAL_FALLBACK_DIR`, `ARTIFACT_FALLBACK_DIR` | `/tmp/kf-terminal-fallback`, `/tmp/kf-artifact-fallback` | Results that `svc` did not accept yet. Give them a lasting folder |

### Reaper

| Variable | Default | What it is |
|---|---|---|
| `DATABASE_URL` | required | A user with the role `kf_reaper` |
| `REDIS_URL`, `HEALTH_REDIS_URL` | | As for the worker |
| `WORKER_REAPER_INTERVAL_S` | `60` | How often it looks |
| `WORKER_REAPER_STALE_AFTER_S` | `60` | A run without a sign of life for so long counts as lost |
| `WORKER_REAPER_UNSERVICEABLE_AFTER_S` | `120` | A run that waits for so long and that no worker can start is reported |

### Limits

| Variable | Default | What it is |
|---|---|---|
| `KF_MEMORY_BUDGET_MB` | 55 % of the memory of the container; none outside one | Memory for the data of all runs together. Steps wait for their share |
| `RUN_KEPT_RESULTS_MAX_MB` | from the memory | Results that one run keeps |
| `RUNNER_MAX_LOOP_ITEMS` | `10000` | Turns of one loop |
| `RUNNER_MAX_VERTEX_TIMEOUT_MS` | `600000` | Longest time for one step |
| `DATA_MAPPER_MAX_RECORDS`, `MERGE_MAX_OUTPUT_ROWS` | `10000`, `1000000` | |
| `DB_QUERY_ROW_CAP`, `MONGODB_MAX_RESULT_BYTES`, `SMARTSHEET_MAX_RESPONSE_BYTES` | | Size of an answer |
| `RUNNER_IMAGE_MAX_PIXELS` | `64000000` | |
| `AZURE_BLOB_DOWNLOAD_MAX_BYTES`, `BOX_…`, `DROPBOX_…`, `GCS_…`, `GDRIVE_…` | | Largest file to download |
| `LLM_REQUEST_TIMEOUT_MS`, `LLM_MAX_RETRIES` | `180000`, `1` | Calls to AI models |
| `LLM_BREAKER_THRESHOLD`, `_WINDOW_SEC`, `_COOLDOWN_SEC` | `5`, `60`, `120` | After so many errors in this time, a model is left alone for a while |
| `IN_MEMORY_VECTOR_STORE_CAP`, `_MAX_BUCKETS_PER_ORG`, `_MAX_MB` | `10000`, `100`, `64` | |
| `SFTP_ALLOW_UNPINNED_HOST_KEY` | `false` | Allow SFTP accounts without the key of their server |

### `probe` and `triggers`

| Variable | Default | What it is |
|---|---|---|
| `PROBE_INTERNAL_TOKEN` | required | Secret shared with `svc`, another than `SVC_INTERNAL_TOKEN` |
| `PROBE_HOST`, `PROBE_PORT` | `127.0.0.1` (image: `0.0.0.0`), `8090` | Where it listens |
| `PROBE_MAX_CONCURRENCY`, `PROBE_MAX_PER_ORG` | `16`, `4` | Tests at the same time, in all and for one organization |
| `TRIGGERS_INTERNAL_TOKEN` | required | Secret shared with `svc`, another than the two above |
| `TRIGGERS_HOST`, `TRIGGERS_PORT` | `127.0.0.1` (image: `0.0.0.0`), `8091` | Where it listens |
| `TRIGGERS_MAX_CONNECTIONS`, `_MAX_STREAMS`, `_MAX_POLLS`, `_MAX_UNANSWERED` | `512`, `256`, from the memory, `64` | |
| `PROBE_INTERNAL_TOKEN_PREVIOUS`, `TRIGGERS_INTERNAL_TOKEN_PREVIOUS` | | The value before, while you change the secret |

### On-Prem Agent

| Variable | Default | What it is |
|---|---|---|
| `AGENT_REGISTRATION_TOKEN`, `AGENT_ENROLMENT_CODE` | | The one-time token for `agent register`, the code for `agent enrol`. Or put them into a file (`--registration-token-file`, `--code-file`). As an option on the command line, others on the same machine can read them |
| `AGENT_SESSION_TOKEN_FILE` | `~/.runner-agent/credentials` | Where the agent keeps its sign-in |
| `WORKER_AGENT_MAX_CONCURRENT` | `5` | Runs at the same time, when `svc` has set no number for this agent |
| `WORKER_AGENT_HEARTBEAT_INTERVAL_MS` | `15000` | How often it says that it is there |
| `WORKER_AGENT_DRAIN_TIMEOUT_S` | `60` | Time for its runs when it stops |
| `KINETICFLUX_ALLOW_PRIVATE_IPS`, `KINETICFLUX_ALLOW_INSECURE_HTTP` | `false` | Let steps reach private addresses of your network, or plain `http://` |

### Traces and metrics

`OTEL_ENABLED=true` sends traces and metrics over OTLP to `OTEL_EXPORTER_OTLP_ENDPOINT` (gRPC, default `http://localhost:4317`). The usual `OTEL_…` variables for sampling, batches and limits work, too.

Settings of Node itself (`NODE_OPTIONS`, `UV_THREADPOOL_SIZE`), `SCHEMA_VALIDATE_MAX_WORKERS` and `SSRF_GUARD_ENABLED` have no effect. The checks of outgoing addresses are always on.

## What was tested, and how

- **The engine and every step** were compared with the Node runner: the same input must give the same output, the same requests and the same error. This was done with recordings of the Node runner, and with many thousands of random inputs and random flows.
- **Against real servers in containers:** PostgreSQL with pgvector, MySQL, SQL Server, Redis Streams, RabbitMQ, MongoDB, LDAP, SFTP and Kafka.
- **All other connectors, those that talk to a vendor over the internet, were never tried with a real account.** They were only tested against recordings of the Node runner and stand-ins on the same machine. This is true for all vendors that are not in the list above, such as Salesforce, Slack, Google, Microsoft, AWS, Snowflake, Databricks and Stripe, and for the AI models. If one does not work with your account, please [open an issue](https://github.com/redbricksoftware/kineticflux-runner/issues).

## Known limits

- **Snowflake** signs in with a key pair only, not with a password.
- **Databricks** works with SQL warehouses only, not with clusters.
- **Kafka** must be version 3.9 or later, or Redpanda. The library for it is young.
- **Old servers:** TLS before 1.2, and very old ciphers and key types, are refused.
- **Self-signed certificates:** a server certificate that is also its own authority, as `openssl req -x509` makes by default, is refused even when it is trusted in `NODE_EXTRA_CA_CERTS`. Trust an authority, and sign the certificate of the server with it.
- **On-Prem Agent:** it is delivered as a program and a container, not by `npx`.
- **Windows** is not supported.

## Different from the Node runner

Flows need no change. These results differ, and we decided that they should:

- The text of a PDF has other spaces and line breaks.
- Half of a surrogate pair (a broken emoji) becomes `U+FFFD`. A number that is too large, such as `1e400`, becomes `null`.
- Times with AM or PM have an ordinary space before it. With Node.js 24 it was a narrow one (`U+202F`).
- In JavaScript, dates are always in UTC, syntax errors have other words, and returning a BigInt or an object that contains itself is an error.
- Damaged DOCX files are refused, not read in part.
- A mapping cannot use `length` of a list.
- A result that `svc` did not accept is sent again sooner.

## Build and test

You need Rust 1.101 or later, a C++ compiler, `curl` and `openssl`. On Windows, use WSL.

```bash
./tools/fetch-native.sh          # libvips and PDFium, checked, into vendor/
cargo build --release -p kf-worker -p kf-native-helper
./tools/package.sh linux-x64 target/release ./kineticflux-runner    # or linux-arm64, mac-arm64
docker build -t kineticflux-runner .                                # the image
```

```bash
./tools/test-lane.sh units       # needs nothing else
./tools/test-lane.sh list        # all lanes, and the tests that run in none
```

The other lanes compare with the Node runner. Clone it beside this repository (or set `KF_NODE_RUNNER_DIST` to its `dist`), and run `npm ci` in it with Node.js 26. Three lanes also need servers, which run in containers:

```bash
export $(./tools/test-servers.sh start postgres redis)
./tools/test-lane.sh worker
./tools/test-servers.sh stop
```

| Folder | What is in it |
|---|---|
| `catalog/` | The description of every step. `svc` and the editor read it; see [CONTRIBUTING](CONTRIBUTING.md#the-catalog) |
| `crates/kf-worker` | The program: modes, database, Redis, `svc` |
| `crates/kf-engine` | Flows, steps, connectors, the sandbox for JavaScript, outgoing requests |
| `crates/kf-native-helper` | A program of its own for images and PDFs, so that a broken file cannot harm the worker |
| `crates/kf-documents` | Text from DOCX and HTML |
| `crates/kf-wire` | The messages between worker and `svc` |
| `crates/kf-proof` | The comparison with the Node runner, and its recordings |

## License

[Elastic License 2.0](LICENSE). You may use, change and share it. You may not offer it to others as a hosted service, and not remove its notices; the licence has the exact words.

The program contains the work of others, listed in [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt). One part, libvips, is under the LGPL: it is a separate file in `lib` that you may replace, and its source is on the page of each release.
