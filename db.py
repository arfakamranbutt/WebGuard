"""Neon Postgres persistence, scan history, diff engine, rate limiting, and monitoring."""
import json
import os
import secrets
import time
from urllib.parse import urlparse

import psycopg
from psycopg.rows import dict_row

_initialized = False

# Higher number = worse status (used by the diff engine)
_STATUS_RANK = {"Pass": 0, "Warning": 1, "Missing": 2}

SCHEMA_STATEMENTS = [
    """
    CREATE TABLE IF NOT EXISTS scans (
        id BIGSERIAL PRIMARY KEY,
        share_slug TEXT UNIQUE NOT NULL,
        domain TEXT NOT NULL,
        url TEXT NOT NULL,
        score INTEGER NOT NULL,
        grade TEXT NOT NULL,
        tls_days_left INTEGER,
        report_json JSONB NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_scans_domain_created
        ON scans (domain, created_at DESC)
    """,
    """
    CREATE TABLE IF NOT EXISTS findings (
        id BIGSERIAL PRIMARY KEY,
        scan_id BIGINT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
        check_key TEXT NOT NULL,
        status TEXT NOT NULL,
        severity TEXT NOT NULL,
        evidence TEXT
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_findings_scan_id
        ON findings (scan_id)
    """,
    """
    CREATE TABLE IF NOT EXISTS watched_domains (
        id BIGSERIAL PRIMARY KEY,
        domain TEXT UNIQUE NOT NULL,
        webhook_url TEXT,
        last_score INTEGER,
        last_checked_at TIMESTAMPTZ,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS rate_limits (
        ip_key TEXT NOT NULL,
        bucket BIGINT NOT NULL,
        hits INTEGER NOT NULL DEFAULT 1,
        PRIMARY KEY (ip_key, bucket)
    )
    """,
]


def get_database_url() -> str:
    return (os.environ.get("DATABASE_URL") or "").strip()


def is_db_configured() -> bool:
    return bool(get_database_url())


def _connect():
    # prepare_threshold=None avoids prepared-statement conflicts on pooled serverless connections
    return psycopg.connect(
        get_database_url(),
        row_factory=dict_row,
        connect_timeout=6,
        prepare_threshold=None,
    )


def init_db() -> None:
    """Create tables once per running instance if they do not exist yet."""
    global _initialized
    if _initialized or not is_db_configured():
        return
    with _connect() as conn:
        with conn.cursor() as cur:
            for statement in SCHEMA_STATEMENTS:
                cur.execute(statement)
        conn.commit()
    _initialized = True


def ping_db() -> bool:
    """Verify real Neon connectivity and ensure tables exist."""
    init_db()
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT 1 AS ok")
            row = cur.fetchone()
    return bool(row and row["ok"] == 1)


def _extract_domain(url: str) -> str:
    host = (urlparse(url).hostname or url).lower().rstrip(".")
    return host[4:] if host.startswith("www.") else host


def compute_diff(prev_scan: dict | None, prev_findings: list[dict], current_report: dict) -> dict:
    """Compare the current scan against the domain's previous saved scan."""
    if not prev_scan:
        return {"has_previous": False}

    prev_map = {f["check_key"]: f["status"] for f in prev_findings}
    fixed = []
    regressed = []

    for f in current_report.get("findings", []):
        key = f["check_key"]
        old_status = prev_map.get(key)
        new_status = f["status"]
        if old_status not in _STATUS_RANK or new_status not in _STATUS_RANK:
            continue

        old_rank = _STATUS_RANK[old_status]
        new_rank = _STATUS_RANK[new_status]
        label = f.get("friendly_title") or f.get("check_name") or key

        if new_rank < old_rank:
            fixed.append({"title": label, "from": old_status, "to": new_status})
        elif new_rank > old_rank:
            regressed.append({"title": label, "from": old_status, "to": new_status})

    return {
        "has_previous": True,
        "previous_slug": prev_scan["share_slug"],
        "previous_score": prev_scan["score"],
        "previous_grade": prev_scan["grade"],
        "score_delta": current_report["score"] - prev_scan["score"],
        "previous_at": prev_scan["created_at"].isoformat(),
        "fixed": fixed,
        "regressed": regressed,
    }


def _fetch_history(cur, domain: str, limit: int = 10) -> list[dict]:
    cur.execute(
        """
        SELECT share_slug, score, grade, created_at
        FROM scans
        WHERE domain = %s
        ORDER BY created_at DESC
        LIMIT %s
        """,
        (domain, limit),
    )
    rows = cur.fetchall()
    return [
        {
            "share_slug": r["share_slug"],
            "score": r["score"],
            "grade": r["grade"],
            "created_at": r["created_at"].isoformat(),
        }
        for r in reversed(rows)
    ]


def save_scan(report: dict) -> dict:
    """Save scan + findings, compute diff vs previous scan, and return history metadata."""
    init_db()
    domain = _extract_domain(report.get("final_url") or report["scanned_url"])
    share_slug = secrets.token_urlsafe(7)

    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, share_slug, score, grade, created_at
                FROM scans
                WHERE domain = %s
                ORDER BY created_at DESC
                LIMIT 1
                """,
                (domain,),
            )
            prev_scan = cur.fetchone()
            prev_findings = []
            if prev_scan:
                cur.execute(
                    "SELECT check_key, status FROM findings WHERE scan_id = %s",
                    (prev_scan["id"],),
                )
                prev_findings = cur.fetchall()

            diff = compute_diff(prev_scan, prev_findings, report)

            cur.execute(
                """
                INSERT INTO scans (share_slug, domain, url, score, grade, tls_days_left, report_json)
                VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb)
                RETURNING id, created_at
                """,
                (
                    share_slug,
                    domain,
                    report["final_url"],
                    report["score"],
                    report["grade"],
                    report.get("tls_days_left"),
                    json.dumps(report),
                ),
            )
            inserted = cur.fetchone()
            scan_id = inserted["id"]

            finding_rows = [
                (
                    scan_id,
                    f["check_key"],
                    f["status"],
                    f["severity"],
                    (f.get("evidence") or "")[:500],
                )
                for f in report.get("findings", [])
            ]
            if finding_rows:
                cur.executemany(
                    """
                    INSERT INTO findings (scan_id, check_key, status, severity, evidence)
                    VALUES (%s, %s, %s, %s, %s)
                    """,
                    finding_rows,
                )

            history = _fetch_history(cur, domain, limit=10)
        conn.commit()

    return {
        "domain": domain,
        "share_slug": share_slug,
        "scanned_at": inserted["created_at"].isoformat(),
        "diff": diff,
        "history": history,
    }


def get_report_by_slug(share_slug: str) -> dict | None:
    """Load a permanent read-only report + its domain's scan history."""
    init_db()
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT domain, share_slug, report_json, created_at
                FROM scans
                WHERE share_slug = %s
                """,
                (share_slug,),
            )
            row = cur.fetchone()
            if not row:
                return None

            report = row["report_json"]
            if isinstance(report, str):
                report = json.loads(report)

            report["domain"] = row["domain"]
            report["share_slug"] = row["share_slug"]
            report["scanned_at"] = row["created_at"].isoformat()
            report["history"] = _fetch_history(cur, row["domain"], limit=10)
            report["db_saved"] = True
            return report


def get_domain_history(domain: str, limit: int = 15) -> list[dict]:
    init_db()
    clean = _extract_domain(domain if "://" in domain else f"https://{domain}")
    with _connect() as conn:
        with conn.cursor() as cur:
            return _fetch_history(cur, clean, limit=limit)


def check_rate_limit(client_ip: str, limit: int = 10, window_seconds: int = 60) -> tuple[bool, int, int]:
    """Fixed-window rate limiter stored in Postgres so it works across serverless instances."""
    init_db()
    now = int(time.time())
    bucket = now // window_seconds
    reset_at = (bucket + 1) * window_seconds
    ip_key = (client_ip or "unknown")[:64]

    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO rate_limits (ip_key, bucket, hits)
                VALUES (%s, %s, 1)
                ON CONFLICT (ip_key, bucket)
                DO UPDATE SET hits = rate_limits.hits + 1
                RETURNING hits
                """,
                (ip_key, bucket),
            )
            hits = cur.fetchone()["hits"]
            if hits == 1:
                cur.execute("DELETE FROM rate_limits WHERE bucket < %s", (bucket - 60,))
        conn.commit()

    allowed = hits <= limit
    remaining = max(0, limit - hits)
    return allowed, remaining, reset_at


def upsert_watch(domain: str, webhook_url: str | None, last_score: int | None = None) -> dict:
    """Save or update a domain for daily automated re-scans."""
    init_db()
    clean = _extract_domain(domain if "://" in domain else f"https://{domain}")
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO watched_domains (domain, webhook_url, last_score, last_checked_at)
                VALUES (%s, %s, %s, NOW())
                ON CONFLICT (domain)
                DO UPDATE SET
                    webhook_url = EXCLUDED.webhook_url,
                    last_score = COALESCE(EXCLUDED.last_score, watched_domains.last_score)
                RETURNING id, domain, webhook_url, last_score, last_checked_at
                """,
                (clean, webhook_url, last_score),
            )
            row = cur.fetchone()
        conn.commit()
    return row


def get_watched_domains(limit: int = 20) -> list[dict]:
    init_db()
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, domain, webhook_url, last_score, last_checked_at
                FROM watched_domains
                ORDER BY last_checked_at ASC NULLS FIRST
                LIMIT %s
                """,
                (limit,),
            )
            return cur.fetchall()


def update_watch_result(domain: str, new_score: int) -> None:
    init_db()
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE watched_domains
                SET last_score = %s, last_checked_at = NOW()
                WHERE domain = %s
                """,
                (new_score, domain),
            )
        conn.commit()