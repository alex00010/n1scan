#!/usr/bin/env bash
# Starts one database for the compatibility CI job, loads the demo schema and
# prints the environment the client matrix needs (KEY=value lines for
# $GITHUB_ENV). Usage: clients/compat-db.sh postgres-13|...|cockroachdb|yugabytedb
set -euo pipefail
db="$1"
here="$(cd "$(dirname "$0")" && pwd)"
schema="$here/../testdata/demo.sql"

wait_sql() { # dsn
  for _ in $(seq 1 90); do
    psql "$1" -Atc "select 1" >/dev/null 2>&1 && return 0
    sleep 2
  done
  echo "database did not start" >&2
  docker logs n1scan-compat >&2 || true
  return 1
}

case "$db" in
postgres-*)
  v="${db#postgres-}"
  docker run -d --name n1scan-compat -e POSTGRES_PASSWORD=postgres -p 5432:5432 "postgres:$v" >/dev/null
  base="postgres://postgres:postgres@127.0.0.1:5432"
  wait_sql "$base/postgres?sslmode=disable"
  psql "$base/postgres?sslmode=disable" -qc "CREATE DATABASE n1demo" >&2
  psql "$base/n1demo?sslmode=disable" -q -f "$schema" >&2
  psql "$base/n1demo?sslmode=disable" -q -f "$here/../testdata/explain.sql" >&2
  # Django 6.1 needs PostgreSQL 15+, Django 5.2 LTS 14+, Django 4.2 13+
  case "$v" in
  13) echo "N1SCAN_DJANGO=django>=4.2,<5" ;;
  14) echo "N1SCAN_DJANGO=django>=5.2,<6" ;;
  esac
  echo "N1SCAN_TEST_UPSTREAM=127.0.0.1:5432"
  echo "N1SCAN_TEST_PASSWORD=postgres"
  dsn="$base/n1demo?sslmode=disable"
  ;;
cockroachdb)
  docker run -d --name n1scan-compat -p 26257:26257 cockroachdb/cockroach:v26.4.1 start-single-node --insecure >/dev/null
  base="postgres://root@127.0.0.1:26257"
  wait_sql "$base/defaultdb?sslmode=disable"
  psql "$base/defaultdb?sslmode=disable" -qc "CREATE DATABASE n1demo" >&2
  # serial ids must be 1..n like on PostgreSQL; CockroachDB has no bare ANALYZE
  { echo "SET serial_normalization = 'sql_sequence';"; grep -v '^ANALYZE' "$schema"; } | psql "$base/n1demo?sslmode=disable" -q >&2
  echo "N1SCAN_SQLA_DIALECT=cockroachdb"
  dsn="$base/n1demo?sslmode=disable"
  ;;
yugabytedb)
  docker run -d --name n1scan-compat -p 5433:5433 yugabytedb/yugabyte:2026.1.3.2-b1 bin/yugabyted start --background=false >/dev/null
  base="postgres://yugabyte@127.0.0.1:5433"
  wait_sql "$base/yugabyte?sslmode=disable"
  psql "$base/yugabyte?sslmode=disable" -qc "CREATE DATABASE n1demo" >&2
  psql "$base/n1demo?sslmode=disable" -q -f "$schema" >&2
  dsn="$base/n1demo?sslmode=disable"
  ;;
*)
  echo "unknown database $db" >&2
  exit 2
  ;;
esac
echo "N1SCAN_TEST_DSN=$dsn"
