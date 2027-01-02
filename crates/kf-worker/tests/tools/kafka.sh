#!/bin/sh
# kafka.sh <container> <port>: a Kafka broker on 127.0.0.1:<port> for tests/triggers_kafka.rs. Remove it with `docker rm -f <container>`.
# Its users are app (PLAIN, password "plain-pw") and app (SCRAM-SHA-256 and -512, password "scram-pw").
set -e
docker run -d --name "$1" -p "127.0.0.1:$2:$2" \
  -e KAFKA_NODE_ID=1 -e KAFKA_PROCESS_ROLES=broker,controller -e KAFKA_CONTROLLER_QUORUM_VOTERS=1@localhost:9093 \
  -e KAFKA_LISTENERS="INTERNAL://localhost:19092,CONTROLLER://localhost:9093,CLIENT://0.0.0.0:$2" \
  -e KAFKA_ADVERTISED_LISTENERS="INTERNAL://localhost:19092,CLIENT://kafka.example.test:$2" \
  -e KAFKA_LISTENER_SECURITY_PROTOCOL_MAP=INTERNAL:PLAINTEXT,CONTROLLER:PLAINTEXT,CLIENT:SASL_PLAINTEXT \
  -e KAFKA_CONTROLLER_LISTENER_NAMES=CONTROLLER -e KAFKA_INTER_BROKER_LISTENER_NAME=INTERNAL \
  -e KAFKA_LISTENER_NAME_CLIENT_SASL_ENABLED_MECHANISMS=PLAIN,SCRAM-SHA-256,SCRAM-SHA-512 \
  -e KAFKA_LISTENER_NAME_CLIENT_PLAIN_SASL_JAAS_CONFIG='org.apache.kafka.common.security.plain.PlainLoginModule required user_app="plain-pw";' \
  -e KAFKA_LISTENER_NAME_CLIENT_SCRAM___SHA___256_SASL_JAAS_CONFIG='org.apache.kafka.common.security.scram.ScramLoginModule required;' \
  -e KAFKA_LISTENER_NAME_CLIENT_SCRAM___SHA___512_SASL_JAAS_CONFIG='org.apache.kafka.common.security.scram.ScramLoginModule required;' \
  -e KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR=1 -e KAFKA_TRANSACTION_STATE_LOG_REPLICATION_FACTOR=1 -e KAFKA_TRANSACTION_STATE_LOG_MIN_ISR=1 \
  -e KAFKA_GROUP_INITIAL_REBALANCE_DELAY_MS=0 -e KAFKA_OFFSETS_TOPIC_NUM_PARTITIONS=1 \
  -e KAFKA_MESSAGE_MAX_BYTES=20000000 -e KAFKA_REPLICA_FETCH_MAX_BYTES=20000000 -e KAFKA_AUTO_CREATE_TOPICS_ENABLE=false \
  -e KAFKA_HEAP_OPTS="-Xmx512m" apache/kafka:3.9.0 >/dev/null
for user in 256 512; do
  until docker exec "$1" /opt/kafka/bin/kafka-configs.sh --bootstrap-server localhost:19092 --alter --entity-type users --entity-name app \
    --add-config "SCRAM-SHA-$user=[password=scram-pw]" >/dev/null 2>&1; do sleep 1; done
done
