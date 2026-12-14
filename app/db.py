import json
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS kv (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS watches (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK(kind IN ('vacancies','resumes')),
    name TEXT NOT NULL,
    query_json TEXT NOT NULL,
    interval_minutes INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    last_run_at TEXT,
    last_success_at TEXT,
    next_run_at TEXT,
    last_error TEXT
);
CREATE TABLE IF NOT EXISTS vacancies (
    id TEXT PRIMARY KEY,
    employer_id TEXT,
    employer_name TEXT,
    manager_id TEXT,
    department_id TEXT,
    department_name TEXT,
    name TEXT NOT NULL,
    area_id TEXT,
    area_name TEXT,
    professional_roles_json TEXT NOT NULL DEFAULT '[]',
    key_skills_json TEXT NOT NULL DEFAULT '[]',
    salary_json TEXT,
    published_at TEXT,
    created_at TEXT,
    initial_created_at TEXT,
    expires_at TEXT,
    archived INTEGER NOT NULL DEFAULT 0,
    alternate_url TEXT,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    lifecycle_status TEXT NOT NULL DEFAULT 'active_observed',
    lifecycle_changed_at TEXT,
    last_checked_at TEXT,
    content_hash TEXT NOT NULL,
    raw_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vacancies_employer ON vacancies(employer_id);
CREATE INDEX IF NOT EXISTS idx_vacancies_manager ON vacancies(manager_id);
CREATE INDEX IF NOT EXISTS idx_vacancies_published ON vacancies(published_at);
CREATE INDEX IF NOT EXISTS idx_vacancies_first_seen ON vacancies(first_seen_at);
CREATE TABLE IF NOT EXISTS vacancy_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    vacancy_id TEXT NOT NULL,
    captured_at TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    snapshot_json TEXT NOT NULL,
    changes_json TEXT NOT NULL DEFAULT '[]',
    FOREIGN KEY(vacancy_id) REFERENCES vacancies(id)
);
CREATE INDEX IF NOT EXISTS idx_snapshots_vacancy ON vacancy_snapshots(vacancy_id, captured_at);
CREATE TABLE IF NOT EXISTS watch_vacancies (
    watch_id TEXT NOT NULL,
    vacancy_id TEXT NOT NULL,
    first_matched_at TEXT NOT NULL,
    last_matched_at TEXT NOT NULL,
    PRIMARY KEY(watch_id, vacancy_id),
    FOREIGN KEY(watch_id) REFERENCES watches(id) ON DELETE CASCADE,
    FOREIGN KEY(vacancy_id) REFERENCES vacancies(id)
);
CREATE TABLE IF NOT EXISTS managers (
    employer_id TEXT NOT NULL,
    id TEXT NOT NULL,
    full_name TEXT,
    position TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY(employer_id, id)
);
CREATE TABLE IF NOT EXISTS resumes (
    id TEXT PRIMARY KEY,
    title TEXT,
    area_id TEXT,
    area_name TEXT,
    salary_amount REAL,
    salary_currency TEXT,
    total_experience_months INTEGER,
    professional_roles_json TEXT NOT NULL DEFAULT '[]',
    skills_json TEXT NOT NULL DEFAULT '[]',
    experience_companies_json TEXT NOT NULL DEFAULT '[]',
    hh_updated_at TEXT,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    projection_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_resumes_area ON resumes(area_id);
CREATE INDEX IF NOT EXISTS idx_resumes_hh_updated ON resumes(hh_updated_at);
CREATE TABLE IF NOT EXISTS watch_resumes (
    watch_id TEXT NOT NULL,
    resume_id TEXT NOT NULL,
    first_matched_at TEXT NOT NULL,
    last_matched_at TEXT NOT NULL,
    PRIMARY KEY(watch_id, resume_id),
    FOREIGN KEY(watch_id) REFERENCES watches(id) ON DELETE CASCADE,
    FOREIGN KEY(resume_id) REFERENCES resumes(id)
);
CREATE TABLE IF NOT EXISTS competitors (
    employer_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    priority_areas_json TEXT NOT NULL DEFAULT '[]',
    role_aliases_json TEXT NOT NULL DEFAULT '{}',
    enabled INTEGER NOT NULL DEFAULT 1,
    baseline_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS salary_references (
    role TEXT NOT NULL,
    area_id TEXT NOT NULL DEFAULT '',
    currency TEXT NOT NULL DEFAULT 'RUR',
    salary_from REAL,
    salary_to REAL,
    threshold_pct REAL NOT NULL DEFAULT 10,
    review_days INTEGER NOT NULL DEFAULT 14,
    updated_at TEXT NOT NULL,
    PRIMARY KEY(role, area_id, currency)
);
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    event_type TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    vacancy_id TEXT,
    employer_id TEXT,
    manager_id TEXT,
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_occurred ON events(occurred_at);
CREATE TABLE IF NOT EXISTS hh_tokens (
    id TEXT PRIMARY KEY,
    access_token_enc TEXT NOT NULL,
    refresh_token_enc TEXT,
    expires_at REAL,
    profile_json TEXT,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS oauth_clients (
    client_id TEXT PRIMARY KEY,
    client_json_enc TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS oauth_states (
    state TEXT PRIMARY KEY,
    data_json TEXT NOT NULL,
    expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS oauth_codes (
    code_hash TEXT PRIMARY KEY,
    data_json TEXT NOT NULL,
    expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS oauth_tokens (
    token_hash TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    data_json TEXT NOT NULL,
    expires_at REAL NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0
);
"""


def utcnow() -> str:
    return datetime.now(UTC).isoformat()


class Database:
    def __init__(self, path: str):
        self.path = path
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.init()

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            conn = sqlite3.connect(self.path, timeout=30)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA busy_timeout=30000")
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def init(self) -> None:
        with self.connection() as conn:
            conn.executescript(SCHEMA)
            # Миграции для баз, созданных версией 1.0.0.
            columns = {row["name"] for row in conn.execute("PRAGMA table_info(vacancies)")}
            if "lifecycle_status" not in columns:
                conn.execute("ALTER TABLE vacancies ADD COLUMN lifecycle_status TEXT NOT NULL DEFAULT 'active_observed'")
            if "lifecycle_changed_at" not in columns:
                conn.execute("ALTER TABLE vacancies ADD COLUMN lifecycle_changed_at TEXT")
            if "last_checked_at" not in columns:
                conn.execute("ALTER TABLE vacancies ADD COLUMN last_checked_at TEXT")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_vacancies_lifecycle ON vacancies(archived, last_checked_at)"
            )

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> int:
        with self.connection() as conn:
            cur = conn.execute(sql, params)
            return cur.rowcount

    def query(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        with self.connection() as conn:
            return [dict(row) for row in conn.execute(sql, params).fetchall()]

    def one(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def get_json(self, table: str, key_column: str, key: str, value_column: str) -> Any | None:
        allowed = {
            ("kv", "key", "value"),
            ("oauth_states", "state", "data_json"),
            ("oauth_codes", "code_hash", "data_json"),
            ("oauth_tokens", "token_hash", "data_json"),
        }
        if (table, key_column, value_column) not in allowed:
            raise ValueError("Недопустимый источник JSON")
        row = self.one(f"SELECT {value_column} FROM {table} WHERE {key_column}=?", (key,))  # noqa: S608 - идентификаторы из белого списка
        return json.loads(row[value_column]) if row else None

    def cleanup_oauth(self, now_ts: float) -> None:
        with self.connection() as conn:
            conn.execute("DELETE FROM oauth_states WHERE expires_at<?", (now_ts,))
            conn.execute("DELETE FROM oauth_codes WHERE expires_at<?", (now_ts,))
            conn.execute(
                "DELETE FROM oauth_tokens WHERE revoked=1 OR expires_at<?", (now_ts - 30 * 86400,)
            )
