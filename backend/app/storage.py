"""SQLite storage for metadata only; raw packet payloads are not stored."""

import json
import sqlite3
from pathlib import Path

from app.config import DB_PATH


def _connect():
    path = Path(DB_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(str(path), timeout=30)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def _json(value) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def initialize_database() -> None:
    connection = _connect()
    try:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS captures (
                capture_id TEXT PRIMARY KEY,
                filename TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                created_at TEXT NOT NULL,
                summary_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS flows (
                capture_id TEXT NOT NULL,
                flow_id TEXT NOT NULL,
                first_seen REAL NOT NULL,
                flow_json TEXT NOT NULL,
                PRIMARY KEY (capture_id, flow_id),
                FOREIGN KEY (capture_id)
                    REFERENCES captures(capture_id)
                    ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_flows_capture_time
                ON flows(capture_id, first_seen);
            """
        )
        connection.commit()
    finally:
        connection.close()


def save_analysis(
    capture_id: str,
    filename: str,
    sha256: str,
    created_at: str,
    analysis: dict,
) -> None:
    connection = _connect()

    try:
        with connection:
            connection.execute(
                """
                INSERT INTO captures
                    (capture_id, filename, sha256, created_at, summary_json)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    capture_id,
                    filename,
                    sha256,
                    created_at,
                    _json(analysis["summary"]),
                ),
            )

            connection.executemany(
                """
                INSERT INTO flows
                    (capture_id, flow_id, first_seen, flow_json)
                VALUES (?, ?, ?, ?)
                """,
                [
                    (
                        capture_id,
                        flow["flow_id"],
                        float(flow["first_seen"]),
                        _json(flow),
                    )
                    for flow in analysis["flows"]
                ],
            )
    finally:
        connection.close()


def get_capture(capture_id: str):
    connection = _connect()

    try:
        row = connection.execute(
            """
            SELECT capture_id, filename, sha256, created_at, summary_json
            FROM captures
            WHERE capture_id = ?
            """,
            (capture_id,),
        ).fetchone()

        if row is None:
            return None

        result = dict(row)
        result["summary"] = json.loads(result.pop("summary_json"))
        return result
    finally:
        connection.close()


def list_captures(limit: int = 50) -> list:
    connection = _connect()

    try:
        rows = connection.execute(
            """
            SELECT capture_id, filename, sha256, created_at, summary_json
            FROM captures
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()

        results = []

        for row in rows:
            item = dict(row)
            item["summary"] = json.loads(item.pop("summary_json"))
            results.append(item)

        return results
    finally:
        connection.close()


def get_flow_page(capture_id: str, limit: int, offset: int) -> dict:
    connection = _connect()

    try:
        total = connection.execute(
            "SELECT COUNT(*) FROM flows WHERE capture_id = ?",
            (capture_id,),
        ).fetchone()[0]

        rows = connection.execute(
            """
            SELECT flow_json
            FROM flows
            WHERE capture_id = ?
            ORDER BY first_seen, flow_id
            LIMIT ? OFFSET ?
            """,
            (capture_id, limit, offset),
        ).fetchall()

        return {
            "total": int(total),
            "items": [
                json.loads(row["flow_json"])
                for row in rows
            ],
        }
    finally:
        connection.close()


def get_all_flows(capture_id: str) -> list:
    connection = _connect()

    try:
        rows = connection.execute(
            """
            SELECT flow_json
            FROM flows
            WHERE capture_id = ?
            ORDER BY first_seen, flow_id
            """,
            (capture_id,),
        ).fetchall()

        return [
            json.loads(row["flow_json"])
            for row in rows
        ]
    finally:
        connection.close()


def delete_capture(capture_id: str) -> bool:
    connection = _connect()

    try:
        with connection:
            cursor = connection.execute(
                "DELETE FROM captures WHERE capture_id = ?",
                (capture_id,),
            )
            return cursor.rowcount > 0
    finally:
        connection.close()