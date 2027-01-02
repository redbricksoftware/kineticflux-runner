# Changelog

Changes of a single step are in its own `changelog` in `catalog/catalog.v1.json`, and the editor shows them.

## 0.1.0

The first release of the runner in Rust. It replaces the Node.js runner, now archived as [kineticflux-runner-node](https://github.com/redbricksoftware/kineticflux-runner-node).

- All 920 steps, and the modes worker, reaper, probe, triggers and agent.
- New: `worker --with-reaper --with-probe --with-triggers` does everything in one process, and one image serves all modes.
- One program without Node.js. Archives for Linux (x64, arm64) and macOS (Apple silicon), and a container image.
- Connectors for vendors on the internet were tested against recordings and stand-ins, not with real accounts.

**To move from the Node runner:** stop it, and start this one with the same settings. Flows need no change. Please read "Known limits" and "Different from the Node runner" in the README, above all when you use Snowflake with a password, Databricks clusters, or Kafka before 3.9.
