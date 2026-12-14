"""Local SQLite history and diff (SPEC G4)."""

from __future__ import annotations

import os
import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from triage_bridge.models import Finding, Status

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  started_at TEXT NOT NULL,
  config_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
  run_id INTEGER NOT NULL,
  finding_id TEXT NOT NULL,
  data_json TEXT NOT NULL,
  status TEXT NOT NULL,
  PRIMARY KEY (run_id, finding_id),
  FOREIGN KEY (run_id) REFERENCES runs(id)
);
"""


@dataclass(frozen=True)
class DiffResult:
    new: list[Finding]
    fixed: list[Finding]
    unchanged: list[Finding]


def _connect(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)
    # Best-effort restrictive permissions.
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return conn


def _now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def record_run(
    findings: list[Finding],
    *,
    db_path: Path,
    config_hash: str = "default",
) -> tuple[int, DiffResult]:
    """Store a run and return (run_id, diff vs previous run)."""
    conn = _connect(db_path)
    try:
        cur = conn.execute(
            "INSERT INTO runs(started_at, config_hash) VALUES (?, ?)",
            (_now_iso(), config_hash),
        )
        if cur.lastrowid is None:
            raise RuntimeError("failed to create run row")
        run_id = int(cur.lastrowid)
        prev = _load_latest_findings(conn, exclude_run_id=run_id)

        prev_ids = set(prev.keys())
        curr_ids = {f.id for f in findings}

        new: list[Finding] = []
        unchanged: list[Finding] = []
        for f in findings:
            if f.id in prev_ids:
                old = prev[f.id]
                merged = f.model_copy(
                    update={
                        "first_seen": old.first_seen,
                        "last_seen": f.last_seen,
                        "status": Status.UNCHANGED,
                    }
                )
                unchanged.append(merged)
            else:
                new.append(f.model_copy(update={"status": Status.NEW}))

        fixed: list[Finding] = []
        for fid, old in prev.items():
            if fid not in curr_ids:
                fixed.append(old.model_copy(update={"status": Status.FIXED}))

        # Persist current run findings (store new+unchanged as seen this run).
        for f in [*new, *unchanged]:
            conn.execute(
                """
                INSERT OR REPLACE INTO findings(run_id, finding_id, data_json, status)
                VALUES (?,?,?,?)
                """,
                (run_id, f.id, f.model_dump_json(), f.status.value),
            )
        conn.commit()
        return run_id, DiffResult(new=new, fixed=fixed, unchanged=unchanged)
    finally:
        conn.close()


def _load_latest_findings(conn: sqlite3.Connection, *, exclude_run_id: int) -> dict[str, Finding]:
    row = conn.execute(
        "SELECT id FROM runs WHERE id != ? ORDER BY id DESC LIMIT 1",
        (exclude_run_id,),
    ).fetchone()
    if row is None:
        return {}
    run_id = int(row[0])
    rows = conn.execute(
        "SELECT data_json FROM findings WHERE run_id = ?",
        (run_id,),
    ).fetchall()
    out: dict[str, Finding] = {}
    for (data_json,) in rows:
        finding = Finding.model_validate_json(str(data_json))
        out[finding.id] = finding
    return out


def load_latest_diff(db_path: Path) -> DiffResult | None:
    """Return diff-like view of the latest run vs previous, if any."""
    if not db_path.exists():
        return None
    conn = _connect(db_path)
    try:
        rows = conn.execute("SELECT id FROM runs ORDER BY id DESC LIMIT 2").fetchall()
        if not rows:
            return None
        latest = int(rows[0][0])
        latest_findings = _load_findings_for_run(conn, latest)
        prev_findings = _load_findings_for_run(conn, int(rows[1][0])) if len(rows) > 1 else {}
        prev_ids = set(prev_findings)
        curr_ids = set(latest_findings)
        new = [
            f.model_copy(update={"status": Status.NEW})
            for i, f in latest_findings.items()
            if i not in prev_ids
        ]
        unchanged = [
            f.model_copy(update={"status": Status.UNCHANGED})
            for i, f in latest_findings.items()
            if i in prev_ids
        ]
        fixed = [
            f.model_copy(update={"status": Status.FIXED})
            for i, f in prev_findings.items()
            if i not in curr_ids
        ]
        return DiffResult(new=new, fixed=fixed, unchanged=unchanged)
    finally:
        conn.close()


def _load_findings_for_run(conn: sqlite3.Connection, run_id: int) -> dict[str, Finding]:
    rows = conn.execute("SELECT data_json FROM findings WHERE run_id = ?", (run_id,)).fetchall()
    out: dict[str, Finding] = {}
    for (data_json,) in rows:
        f = Finding.model_validate_json(str(data_json))
        out[f.id] = f
    return out
