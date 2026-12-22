import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

DB_PATH = "triagelab.db"


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn


def init_db() -> None:
    with _connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS emails (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                gmail_id TEXT UNIQUE,
                thread_id TEXT,
                draft_id TEXT,
                rfc_msg_id TEXT,
                gmail_url TEXT,
                sender TEXT,
                reply_to TEXT,
                subject TEXT,
                category TEXT,
                risk_score INTEGER DEFAULT 0,
                summary TEXT,
                extracted_iocs TEXT DEFAULT '[]',
                draft_reply TEXT,
                provider TEXT,
                latency_sec REAL DEFAULT 0.0,
                label_applied TEXT,
                quarantined INTEGER DEFAULT 0,
                has_attachments INTEGER DEFAULT 0,
                status TEXT,
                created_at TEXT,
                sent_at TEXT,
                sla_nudged INTEGER DEFAULT 0
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS decisions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                email_id INTEGER,
                gmail_id TEXT,
                sender TEXT,
                subject TEXT,
                category TEXT,
                risk_score INTEGER,
                action TEXT,
                final_reply TEXT
            )
            """
        )


def _row_to_dict(row: sqlite3.Row) -> Dict[str, Any]:
    d = dict(row)
    try:
        d["extracted_iocs"] = json.loads(d.get("extracted_iocs") or "[]")
    except Exception:
        d["extracted_iocs"] = []
    d["quarantined"] = bool(d.get("quarantined"))
    d["has_attachments"] = bool(d.get("has_attachments"))
    d["sla_nudged"] = bool(d.get("sla_nudged"))
    return d


def upsert_email(record: Dict[str, Any]) -> int:
    init_db()
    now_iso = datetime.now(timezone.utc).isoformat()
    iocs_json = json.dumps(record.get("extracted_iocs") or [], ensure_ascii=False)

    with _connect() as conn:
        if record.get("gmail_id"):
            conn.execute(
                """
                INSERT INTO emails (
                    gmail_id, thread_id, draft_id, rfc_msg_id, gmail_url,
                    sender, reply_to, subject, category, risk_score,
                    summary, extracted_iocs, draft_reply, provider, latency_sec,
                    label_applied, quarantined, has_attachments, status, created_at, sla_nudged
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                ON CONFLICT(gmail_id) DO UPDATE SET
                    thread_id=excluded.thread_id,
                    draft_id=excluded.draft_id,
                    rfc_msg_id=excluded.rfc_msg_id,
                    gmail_url=excluded.gmail_url,
                    reply_to=excluded.reply_to,
                    category=excluded.category,
                    risk_score=excluded.risk_score,
                    summary=excluded.summary,
                    extracted_iocs=excluded.extracted_iocs,
                    draft_reply=excluded.draft_reply,
                    provider=excluded.provider,
                    latency_sec=excluded.latency_sec,
                    label_applied=excluded.label_applied,
                    quarantined=excluded.quarantined,
                    has_attachments=excluded.has_attachments,
                    status=NULL,
                    created_at=excluded.created_at,
                    sla_nudged=0
                """,
                (
                    record.get("gmail_id"),
                    record.get("thread_id"),
                    record.get("draft_id"),
                    record.get("rfc_msg_id"),
                    record.get("gmail_url"),
                    record.get("sender"),
                    record.get("reply_to"),
                    record.get("subject"),
                    record.get("category"),
                    int(record.get("risk_score", 0) or 0),
                    record.get("summary"),
                    iocs_json,
                    record.get("draft_reply"),
                    record.get("provider"),
                    float(record.get("latency_sec", 0.0) or 0.0),
                    record.get("label_applied"),
                    1 if record.get("quarantined_from_inbox") else 0,
                    1 if record.get("has_attachments") else 0,
                    record.get("status"),
                    record.get("created_at") or now_iso,
                ),
            )
            row = conn.execute(
                "SELECT id FROM emails WHERE gmail_id = ?", (record["gmail_id"],)
            ).fetchone()
            return int(row["id"])

        cur = conn.execute(
            """
            INSERT INTO emails (
                sender, reply_to, subject, category, risk_score,
                summary, extracted_iocs, draft_reply, provider, latency_sec,
                label_applied, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.get("sender"),
                record.get("reply_to") or record.get("sender"),
                record.get("subject"),
                record.get("category"),
                int(record.get("risk_score", 0) or 0),
                record.get("summary"),
                iocs_json,
                record.get("draft_reply"),
                record.get("provider"),
                float(record.get("latency_sec", 0.0) or 0.0),
                record.get("label_applied"),
                now_iso,
            ),
        )
        return int(cur.lastrowid)


def get_recent_emails(limit: int = 50) -> List[Dict[str, Any]]:
    init_db()
    with _connect() as conn:
        rows = conn.execute(
            "SELECT * FROM emails ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [_row_to_dict(r) for r in rows]


def get_draft_by_sender_subject(sender: str, subject: str) -> Optional[Dict[str, Any]]:
    init_db()
    with _connect() as conn:
        row = conn.execute(
            """
            SELECT * FROM emails
            WHERE LOWER(TRIM(sender)) = LOWER(TRIM(?))
              AND LOWER(TRIM(subject)) = LOWER(TRIM(?))
              AND draft_id IS NOT NULL
            ORDER BY id DESC LIMIT 1
            """,
            (sender, subject),
        ).fetchone()
    if not row:
        return None
    d = _row_to_dict(row)
    d["sent"] = bool(d.get("sent_at") or (d.get("status") and "Sent" in d["status"]))
    return d


def get_email_by_draft_id(draft_id: str) -> Optional[Dict[str, Any]]:
    init_db()
    with _connect() as conn:
        row = conn.execute(
            "SELECT * FROM emails WHERE draft_id = ? ORDER BY id DESC LIMIT 1",
            (draft_id,),
        ).fetchone()
    return _row_to_dict(row) if row else None


def mark_email_sent(sender: str, subject: str, draft_id: Optional[str] = None) -> None:
    init_db()
    now_iso = datetime.now(timezone.utc).isoformat()
    with _connect() as conn:
        if draft_id:
            conn.execute(
                "UPDATE emails SET status = 'Sent via Gmail', sent_at = ? WHERE draft_id = ?",
                (now_iso, draft_id),
            )
        else:
            conn.execute(
                """
                UPDATE emails SET status = 'Sent via Gmail', sent_at = ?
                WHERE id = (
                    SELECT id FROM emails
                    WHERE LOWER(TRIM(sender)) = LOWER(TRIM(?))
                      AND LOWER(TRIM(subject)) = LOWER(TRIM(?))
                    ORDER BY id DESC LIMIT 1
                )
                """,
                (now_iso, sender, subject),
            )


def record_decision(
    email_id: Optional[int],
    item: Dict[str, Any],
    action: str,
    final_reply: Optional[str] = None,
) -> None:
    init_db()
    now_iso = datetime.now(timezone.utc).isoformat()
    with _connect() as conn:
        conn.execute(
            """
            INSERT INTO decisions (
                timestamp, email_id, gmail_id, sender, subject,
                category, risk_score, action, final_reply
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now_iso,
                email_id,
                item.get("gmail_id"),
                item.get("sender"),
                item.get("subject"),
                item.get("category"),
                int(item.get("risk_score", 0) or 0),
                action,
                final_reply,
            ),
        )
        if email_id is not None:
            sent_ts = now_iso if "Sent via Gmail" in action else None
            conn.execute(
                "UPDATE emails SET status = ?, sent_at = COALESCE(?, sent_at) WHERE id = ?",
                (action, sent_ts, email_id),
            )


def get_decisions(limit: int = 100) -> List[Dict[str, Any]]:
    init_db()
    with _connect() as conn:
        rows = conn.execute(
            "SELECT * FROM decisions ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(r) for r in rows]


def get_stale_leads(minutes: int = 30) -> List[Dict[str, Any]]:
    """Return unsent AI-Lead-Ready emails older than `minutes` that haven't been nudged yet."""
    init_db()
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat()
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT * FROM emails
            WHERE category = 'routine_inquiry'
              AND draft_id IS NOT NULL
              AND status IS NULL
              AND sent_at IS NULL
              AND sla_nudged = 0
              AND created_at <= ?
            ORDER BY id ASC
            """,
            (cutoff,),
        ).fetchall()
    return [_row_to_dict(r) for r in rows]


def mark_sla_nudged(email_id: int) -> None:
    init_db()
    with _connect() as conn:
        conn.execute("UPDATE emails SET sla_nudged = 1 WHERE id = ?", (email_id,))


def clear_all_data() -> None:
    init_db()
    with _connect() as conn:
        conn.execute("DELETE FROM emails")
        conn.execute("DELETE FROM decisions")


def get_roi_stats(days: int = 7) -> Dict[str, Any]:
    """Compute weekly ROI and security metrics for the clinic owner report."""
    init_db()
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    with _connect() as conn:
        rows = conn.execute(
            "SELECT * FROM emails WHERE created_at >= ?", (cutoff,)
        ).fetchall()

    emails = [_row_to_dict(r) for r in rows]
    leads = [e for e in emails if e["category"] == "routine_inquiry"]
    sent_leads = [e for e in leads if e.get("sent_at")]
    phi_blocked = [e for e in emails if e["category"] == "phi_escalate"]
    threats = [e for e in emails if e["category"] in ("phishing", "suspicious")]

    response_mins = []
    for e in sent_leads:
        try:
            t0 = datetime.fromisoformat(e["created_at"])
            t1 = datetime.fromisoformat(e["sent_at"])
            diff = (t1 - t0).total_seconds() / 60.0
            if diff >= 0:
                response_mins.append(diff)
        except Exception:
            pass

    avg_resp_min = round(sum(response_mins) / len(response_mins), 1) if response_mins else None

    return {
        "days": days,
        "total_triaged": len(emails),
        "leads_captured": len(leads),
        "leads_sent": len(sent_leads),
        "phi_shielded": len(phi_blocked),
        "attachments_blocked": sum(1 for e in phi_blocked if e.get("has_attachments")),
        "threats_quarantined": len(threats),
        "avg_response_min": avg_resp_min,
    }