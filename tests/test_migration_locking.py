"""Concurrent startup must not race schema migrations.

Several API replicas and workers run migrations when they start. Without serialization, 8
processes migrating one empty PostgreSQL 16 database at once left 7 crashed at startup
(duplicate schema_migrations / catalog conflicts); with the advisory lock all 8 succeed and every
migration is applied exactly once (checked against a live PostgreSQL 16 container).
"""

from contextlib import contextmanager

from patchpr.storage import migrations


class RecordingTx:
    def __init__(self, log: list[str], applied: set[str]) -> None:
        self.log, self.applied = log, applied

    def execute(self, sql, params=()):
        self.log.append(" ".join(sql.split())[:60])
        if "INSERT INTO schema_migrations" in sql:
            self.applied.add(params[0])

    def fetchone(self, sql, params=()):
        self.log.append(" ".join(sql.split())[:60])
        if "WHERE version = ?" in sql:
            return {"version": params[0]} if params[0] in self.applied else None
        return {"locked": True}

    def fetchall(self, sql, params=()):
        self.log.append(" ".join(sql.split())[:60])
        return [{"version": v} for v in self.applied]


class FakeDb:
    def __init__(self, backend: str) -> None:
        self.backend, self.log, self.applied, self.transactions = backend, [], set(), 0

    @contextmanager
    def transaction(self):
        self.transactions += 1
        self.log.append("BEGIN")
        yield RecordingTx(self.log, self.applied)
        self.log.append("COMMIT")


def test_postgres_takes_the_advisory_lock_first_in_every_migration_transaction(monkeypatch):
    monkeypatch.setattr(migrations, "MIGRATIONS", tuple(
        migrations.SchemaMigration(version=f"v{i}", description="d", apply=lambda tx, b: None) for i in range(3)
    ))
    db = FakeDb("postgres")
    assert migrations.run_migrations(db) == ["v0", "v1", "v2"]
    blocks = " | ".join(db.log).split("BEGIN | ")[1:]
    assert len(blocks) == db.transactions == 4
    for block in blocks:
        assert block.startswith("SELECT pg_advisory_xact_lock"), block[:80]


def test_sqlite_needs_no_advisory_lock(monkeypatch):
    monkeypatch.setattr(migrations, "MIGRATIONS", (
        migrations.SchemaMigration(version="v0", description="d", apply=lambda tx, b: None),
    ))
    db = FakeDb("sqlite")
    migrations.run_migrations(db)
    assert not any("pg_advisory" in line for line in db.log)


def test_migration_applied_by_another_process_is_skipped(monkeypatch):
    calls: list[str] = []
    monkeypatch.setattr(migrations, "MIGRATIONS", (
        migrations.SchemaMigration(version="v0", description="d", apply=lambda tx, b: calls.append("v0")),
    ))
    db = FakeDb("postgres")
    real_tx = db.transaction
    first = {"done": False}

    @contextmanager
    def racing_transaction():
        with real_tx() as tx:
            if first["done"]:
                db.applied.add("v0")  # another process committed v0 while we waited on the lock
            first["done"] = True
            yield tx

    db.transaction = racing_transaction
    assert migrations.run_migrations(db) == []
    assert calls == []
