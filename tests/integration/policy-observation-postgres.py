#!/usr/bin/env python3
"""Compare policy-history SQL with SQLite in an isolated PostgreSQL single-user fixture.

No server port, production credentials, or existing data directory is used.
Pass the directory containing real initdb and postgres binaries.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "core/src/api/storage/postgres.rs"
spec = importlib.util.spec_from_file_location("sqlite_fixture", Path(__file__).with_name("policy-observation-query.py"))
sqlite_fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sqlite_fixture)


def current_query():
    body = SOURCE.read_text().split("async fn policy_observations(", 1)[1].split(".await?", 1)[0]
    include = re.search(r'include_str!\("([^"]+)"\)', body)
    if include:
        return (SOURCE.parent / include.group(1)).read_text()
    return re.search(r'\.query\(\s*"(.*?)",', body, re.S).group(1)


def flat(sql):
    return " ".join(line.strip() for line in sql.splitlines() if not line.strip().startswith("--"))


def literal(value):
    if value is None:
        return "NULL"
    if isinstance(value, int):
        return str(value)
    return "'" + value.replace("'", "''") + "'"


def seed(db):
    # Only synthetic data from the existing SQLite fixture. Explicit identity
    # values preserve event ordering across the engines.
    for table in ("groups", "devices", "batches", "tasks", "events"):
        columns = [row[1] for row in db.execute(f"PRAGMA table_info({table})")]
        values = ["("+",".join(map(literal, row))+")" for row in db.execute(f"SELECT * FROM {table}")]
        if values:
            override = " OVERRIDING SYSTEM VALUE" if table in {"batches", "tasks", "events"} else ""
            yield f"INSERT INTO {table} ({','.join(columns)}){override} VALUES " + ",".join(values) + ";"


def run(pg_bin, data, sql):
    result = subprocess.run([pg_bin / "postgres", "--single", "-D", data, "postgres"],
                            input="\n".join(flat(line) for line in sql) + "\n", text=True,
                            capture_output=True, timeout=60, check=True)
    assert not re.search(r"\b(?:ERROR|FATAL|PANIC):", result.stderr), result.stderr
    return result.stdout


def rows_sql(query, group):
    inner = flat(query).replace("$1", literal(group))
    return ("SELECT encode(convert_to(coalesce(json_agg(json_build_array(q.id,q.last_seen_at,q.at,q.detail) "
            "ORDER BY q.id),'[]'::json)::text,'UTF8'),'hex') AS exact_rows "
            f"FROM ({inner}) q(id,last_seen_at,at,detail);")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pg-bin", type=Path, required=True)
    args = parser.parse_args()
    pg_bin = args.pg_bin.resolve(strict=True)
    query = current_query()
    schema = flat((ROOT / "deploy/postgres/0001_server.sql").read_text())
    with tempfile.TemporaryDirectory(prefix="stratum-policy-pg-") as tmp:
        data = Path(tmp) / "data"
        subprocess.run([pg_bin/"initdb", "--no-instructions", "--auth-local=reject",
                        "--auth-host=reject", "--locale=C", "-D", data],
                       check=True, capture_output=True, timeout=60)
        with sqlite_fixture.fixture(50) as db:
            sqlite_fixture.add_semantic_cases(db)
            groups = ("lab", "other", "empty", "missing")
            expected = [db.execute(sqlite_fixture.current_query(), (group,)).fetchall() for group in groups]
            sql = [schema, *seed(db), "ANALYZE;", "BEGIN READ ONLY;",
                   *(rows_sql(query, group) for group in groups), "COMMIT;"]
            output = run(pg_bin, data, sql)
            matches = re.findall(r'exact_rows = "([0-9a-f]+)"', output)
            actual = [json.loads(bytes.fromhex(value)) for value in matches]
            assert actual == [[list(row) for row in group] for group in expected], (actual, expected)
            # Structural check for this 32-device, 50-history workload:
            # use actual shared buffer visits, not wall-clock timing.
            plan = run(pg_bin, data, [
                "BEGIN READ ONLY;",
                "PREPARE policy(text) AS " + flat(query) + ";",
                "EXPLAIN (ANALYZE,BUFFERS,TIMING OFF) EXECUTE policy('lab');",
                "COMMIT;",
            ])
            buffers = re.search(r'QUERY PLAN = "  Buffers: shared ((?:hit|read|dirtied|written)=\d+(?: \w+=\d+)*)', plan)
            assert buffers, plan
            visits = dict((name, int(count)) for name, count in re.findall(r"(\w+)=(\d+)", buffers[1]))
            total = visits.get("hit", 0) + visits.get("read", 0)
            print(f"{subprocess.check_output([pg_bin/'postgres', '--version'], text=True).strip()}: "
                  f"exact rows for four groups; shared buffer visits={total}")
            assert total <= 1500, f"policy history exceeds shared buffer budget: {total}"
    print("PASS: PostgreSQL policy observation parity and bounded history work")


if __name__ == "__main__":
    main()
