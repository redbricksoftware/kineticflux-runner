#!/usr/bin/env bash
set -euo pipefail

# Run one lane of the tests, as GitHub does on every pull request.
#
#   ./tools/test-lane.sh units                the crates themselves, nothing else needed
#   ./tools/test-lane.sh steps-1 (-2, -3)     every step against recordings and the Node runner
#   ./tools/test-lane.sh worker               needs: test-servers.sh start postgres redis
#   ./tools/test-lane.sh servers              needs: test-servers.sh start redis mongodb rabbitmq mysql mssql
#   ./tools/test-lane.sh kafka                needs: test-servers.sh start kafka (a new one for each run)
#   ./tools/test-lane.sh list                 show what runs where, and what runs nowhere
#
# All but `units` need the Node runner: see KF_NODE_RUNNER_DIST in .cargo/config.toml.

cd "$(dirname "${BASH_SOURCE[0]}")/.."
STEP_LANES=3

KAFKA="triggers_kafka"
SERVERS="r4_g17_redis r4_g17_mongodb r4_g17_rabbitmq job2_mysql job2_mssql"
# These compare runs that svc prepares, so they need a built clone of svc (KF_SVC_DIST).
NEEDS_SVC="d3_real_flows_e2e r3_node_beside_rust"
# Measurements and random input files, run by hand.
BY_HAND="job_f_bench r4_fuzz"

names() { # <crate>: its test files, without those of another lane
  for file in "crates/$1/tests/"*.rs; do
    name="$(basename "${file}" .rs)"
    [[ " ${SERVERS} ${KAFKA} ${NEEDS_SVC} ${BY_HAND} " == *" ${name} "* ]] || echo "${name}"
  done
}

tests_of() { # <lane>
  case "$1" in
    steps-*) names kf-proof | awk -v lanes="${STEP_LANES}" -v lane="${1#steps-}" 'NR % lanes == lane % lanes' ;;
    worker) names kf-worker ;;
    kafka) echo "${KAFKA}" ;;
    servers) tr ' ' '\n' <<<"${SERVERS}" ;;
  esac
}

run() { # <crate> <lane>
  local selected=() skipped=()
  # Two tests use the built client of svc.
  [[ -n "${KF_SVC_DIST:-}" ]] || skipped=(--skip the_client_of_svc)
  while read -r name; do selected+=(--test "${name}"); done < <(tests_of "$2")
  cargo build --locked -p kf-native-helper # the steps for images and PDFs start it
  # One test at a time: many set environment variables of the whole process.
  cargo test --locked --no-fail-fast -p "$1" "${selected[@]}" -- --test-threads=1 ${skipped[@]+"${skipped[@]}"}
}

case "${1:-}" in
  units)
    cargo test --locked --no-fail-fast -p kf-wire -p kf-documents -p kf-engine -p kf-native-helper -- --test-threads=1
    cargo test --locked --no-fail-fast -p kf-worker --lib --bins
    ;;
  steps-[1-3] | servers) run kf-proof "$1" ;;
  worker | kafka) run kf-worker "$1" ;;
  list)
    for lane in steps-1 steps-2 steps-3 worker servers kafka; do echo "${lane}:" && tests_of "${lane}" | sed 's/^/  /'; done
    echo "left out, needs svc: ${NEEDS_SVC}"
    echo "left out, by hand: ${BY_HAND}"
    echo "left out, single tests that need a prepared server:"
    grep -A3 -E '^#\[ignore' crates/*/tests/*.rs | sed -nE 's/^([^ ]*)\.rs-.*fn ([a-z0-9_]+).*/  \1: \2/p'
    ;;
  *)
    sed -n '4,14s/^# \{0,1\}//p' "$0" >&2
    exit 1
    ;;
esac
