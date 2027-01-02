#!/usr/bin/env bash
set -euo pipefail

# The servers that some tests need, in throwaway containers on this machine only.
#
#   ./tools/test-servers.sh start [postgres redis mongodb rabbitmq mysql mssql kafka]   default: all
#   ./tools/test-servers.sh stop
#
# `start` writes the settings for the tests, one NAME=value per line; to use them in a shell:
#   export $(./tools/test-servers.sh start postgres redis)

PREFIX="${KF_TEST_CONTAINERS:-kf-test}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ALL=(postgres redis mongodb rabbitmq mysql mssql kafka)

# Start a container with its port on a free port of this machine, and print that port.
run() { # <name> <port inside> <docker arguments ...>
  docker run -d --rm --name "${PREFIX}-$1" -p "127.0.0.1::$2" "${@:3}" >/dev/null
  docker port "${PREFIX}-$1" "$2/tcp" | sed 's/.*://'
}

wait_for() { # <name> <command in the container ...>
  wait_until "$1" docker exec "${PREFIX}-$1" "${@:2}"
}

wait_until() { # <name> <command on this machine ...>
  for _ in $(seq 90); do
    "${@:2}" >/dev/null 2>&1 && return
    sleep 1
  done
  echo "${PREFIX}-$1 did not start: docker logs ${PREFIX}-$1" >&2
  exit 1
}

start_postgres() {
  local port sql=(docker exec -i "${PREFIX}-postgres" psql -q -v ON_ERROR_STOP=1 -U kf_admin -d kf_d2_test)
  port="$(run postgres 5432 -e POSTGRES_USER=kf_admin -e POSTGRES_PASSWORD=kf_admin_pw -e POSTGRES_DB=kf_d2_test postgres:18-alpine)"
  # Over TCP: the server that only prepares the database does not listen there yet.
  wait_for postgres pg_isready -h 127.0.0.1 -U kf_admin -d kf_d2_test
  "${sql[@]}" >/dev/null <<<"
    CREATE ROLE kf_runner; CREATE ROLE kf_reaper;
    CREATE USER kf_worker_user PASSWORD 'kf_worker_pw' IN ROLE kf_runner;
    CREATE USER kf_no_priv PASSWORD 'kf_no_priv_pw';"
  "${sql[@]}" >/dev/null <"${ROOT}/crates/kf-worker/tests/fixtures/svc-schema.sql"
  local at="127.0.0.1:${port}/kf_d2_test?sslmode=disable"
  echo "KF_TEST_PG_ADMIN_URL=postgres://kf_admin:kf_admin_pw@${at}"
  echo "KF_TEST_PG_WORKER_URL=postgres://kf_worker_user:kf_worker_pw@${at}"
  echo "KF_TEST_PG_NO_PRIV_URL=postgres://kf_no_priv:kf_no_priv_pw@${at}"
}

start_redis() {
  # Two servers: the tests of the runner itself, and those of the Redis steps, with a password.
  echo "KF_TEST_REDIS_URL=redis://127.0.0.1:$(run redis 6379 redis:7-alpine)"
  echo "KF_TEST_G17_REDIS_PORT=$(run redis-steps 6379 redis:7-alpine redis-server --requirepass kf_redis_pass_1)"
  wait_for redis redis-cli ping
  wait_for redis-steps redis-cli ping
}

start_mongodb() {
  echo "KF_TEST_G17_MONGO_PORT=$(run mongodb 27017 -e MONGO_INITDB_ROOT_USERNAME=kfuser -e MONGO_INITDB_ROOT_PASSWORD=kf_mongo_pass_1 mongo:7)"
  wait_for mongodb mongosh --quiet --host 127.0.0.1 -u kfuser -p kf_mongo_pass_1 --eval 'db.adminCommand("ping")'
}

started_rabbitmq() { docker logs "${PREFIX}-rabbitmq" 2>&1 | grep 'Server startup complete'; }

start_rabbitmq() {
  echo "KF_TEST_G17_RMQ_PORT=$(run rabbitmq 5672 -e RABBITMQ_DEFAULT_USER=kfuser -e RABBITMQ_DEFAULT_PASS=kf_rmq_pass_1 rabbitmq:3-alpine)"
  echo "KF_TEST_G17_RMQ_CONTAINER=${PREFIX}-rabbitmq"
  # Not with its own tools: used too early, they write a file that stops the server.
  wait_until rabbitmq started_rabbitmq
}

start_mysql() {
  echo "KF_MYSQL_TEST_PORT=$(run mysql 3306 -e MYSQL_ROOT_PASSWORD=kfpass -e MYSQL_DATABASE=kftest mysql:8.4)"
  wait_for mysql mysql -h 127.0.0.1 -uroot -pkfpass kftest -e 'select 1'
}

start_mssql() {
  echo "KF_MSSQL_TEST_PORT=$(run mssql 1433 --platform linux/amd64 -e ACCEPT_EULA=Y -e 'MSSQL_SA_PASSWORD=KfTest!Pass123' mcr.microsoft.com/mssql/server:2022-latest)"
  wait_for mssql /opt/mssql-tools18/bin/sqlcmd -C -S 127.0.0.1 -U sa -P 'KfTest!Pass123' -Q 'select 1'
}

start_kafka() {
  # On a fixed port, because a broker tells its clients where to find it. It waits until the broker answers.
  "${ROOT}/crates/kf-worker/tests/tools/kafka.sh" "${PREFIX}-kafka" 59292
  echo "KF_TEST_KAFKA_PORT=59292"
  echo "KF_TEST_KAFKA_CONTAINER=${PREFIX}-kafka"
}

command="${1:-}"
[[ $# -gt 0 ]] && shift
case "${command}" in
  start)
    [[ $# -gt 0 ]] || set -- "${ALL[@]}"
    for server in "$@"; do "start_${server}"; done
    ;;
  stop)
    for server in "${ALL[@]}" redis-steps; do docker rm -fv "${PREFIX}-${server}" >/dev/null 2>&1 || true; done
    ;;
  *)
    sed -n '4,11s/^# \{0,1\}//p' "$0" >&2
    exit 1
    ;;
esac
