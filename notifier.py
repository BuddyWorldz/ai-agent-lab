import os
from datetime import datetime
from typing import Any, Dict, Tuple
import requests
from dotenv import load_dotenv

load_dotenv()

NTFY_TOPIC = os.getenv("NTFY_TOPIC", "").strip()
TWILIO_SID = os.getenv("TWILIO_ACCOUNT_SID", "").strip()
TWILIO_TOKEN = os.getenv("TWILIO_AUTH_TOKEN", "").strip()
TWILIO_FROM = os.getenv("TWILIO_FROM_NUMBER", "").strip()
ALERT_PHONE = os.getenv("ALERT_TO_NUMBER", "").strip()

QUIET_HOURS_ENABLED = os.getenv("QUIET_HOURS_ENABLED", "false").lower() == "true"
QUIET_START_HOUR = int(os.getenv("QUIET_START_HOUR", "18"))
QUIET_END_HOUR = int(os.getenv("QUIET_END_HOUR", "8"))


def _ascii_safe(text: str) -> str:
    return text.encode("ascii", "ignore").decode("ascii").strip()


def in_quiet_hours() -> bool:
    if not QUIET_HOURS_ENABLED:
        return False
    hour = datetime.now().hour
    if QUIET_START_HOUR > QUIET_END_HOUR:
        return hour >= QUIET_START_HOUR or hour < QUIET_END_HOUR
    return QUIET_START_HOUR <= hour < QUIET_END_HOUR


def _dispatch(title: str, body: str, priority: str, tags: str, gmail_url: str = "") -> Dict[str, bool]:
    safe_title = _ascii_safe(title)
    status = {"ntfy": False, "sms": False}

    if NTFY_TOPIC:
        headers = {
            "Title": safe_title,
            "Priority": priority,
            "Tags": tags,
        }
        if gmail_url:
            headers["Click"] = gmail_url
            headers["Actions"] = f"view, Open in Gmail, {gmail_url}"

        try:
            resp = requests.post(
                f"https://ntfy.sh/{NTFY_TOPIC}",
                data=body.encode("utf-8"),
                headers=headers,
                timeout=10,
            )
            status["ntfy"] = resp.ok
        except Exception as e:
            print(f"[Notifier] ntfy error: {e}")

    if all([TWILIO_SID, TWILIO_TOKEN, TWILIO_FROM, ALERT_PHONE]):
        sms_text = f"{safe_title}\n{body}"
        if gmail_url:
            sms_text += f"\nOpen: {gmail_url}"
        try:
            resp = requests.post(
                f"https://api.twilio.com/2010-04-01/Accounts/{TWILIO_SID}/Messages.json",
                auth=(TWILIO_SID, TWILIO_TOKEN),
                data={"From": TWILIO_FROM, "To": ALERT_PHONE, "Body": sms_text},
                timeout=10,
            )
            status["sms"] = resp.ok
        except Exception as e:
            print(f"[Notifier] Twilio SMS error: {e}")

    return status


def build_safe_alert(item: Dict[str, Any]) -> Tuple[str, str, str, str]:
    """Build strictly ZERO-PHI alert: (title, body, priority, ntfy_tags)."""
    cat = item.get("category", "suspicious")
    risk = int(item.get("risk_score", 0) or 0)
    label = item.get("label_applied", "AI-Triage")
    quarantined = item.get("quarantined_from_inbox", False)
    draft_created = item.get("draft_created", False)
    has_attachments = item.get("has_attachments", False)

    if cat == "routine_inquiry":
        subj = item.get("subject", "(No Subject)")[:65]
        if item.get("auto_sent"):
            title = "Auto-Replied to Clinic Lead"
            body = f"[{label}] {subj}\nGuardrailed Autopilot sent a grounded reply. Tap to inspect."
            priority = "low"
            tags = "robot,white_check_mark"
        else:
            title = "New Clinic Lead - Draft Ready" if draft_created else "New Clinic Lead"
            action_note = (
                "Tap to open the threaded Gmail draft for 1-click send."
                if draft_created
                else "Tap to review in Gmail (no auto-draft created)."
            )
            body = f"[{label}] {subj}\n{action_note}"
            priority = "low" if in_quiet_hours() else "default"
            tags = "white_check_mark,incoming_envelope"

    elif cat == "phi_escalate":
        title = "PHI Escalation - Attachment Blocked" if has_attachments else "PHI Escalation - Clinical Review"
        detail = (
            "Email with attachment(s) detected & kept off cloud AI (0B sent)."
            if has_attachments
            else "Protected clinical email detected & blocked from cloud AI (0B sent)."
        )
        body = f"[{label}] {detail}\nTap to open securely in Gmail."
        priority = "high"
        tags = "warning,hospital"

    else:
        status_note = (
            "Removed from Primary Inbox and moved to AI-Threat-Quarantine."
            if quarantined
            else "Flagged as suspicious with drafting blocked."
        )
        title = f"Security Threat Blocked (Risk {risk}/10)"
        body = f"[{label}] {status_note}\nTap to inspect in Quarantine."
        priority = "urgent" if risk >= 8 else ("low" if in_quiet_hours() else "default")
        tags = "rotating_light,shield"

    return title, body, priority, tags


def send_notification(item: Dict[str, Any]) -> Dict[str, bool]:
    title, body, priority, tags = build_safe_alert(item)
    gmail_url = item.get("gmail_url") or (
        f"https://mail.google.com/mail/u/0/#all/{item['thread_id']}"
        if item.get("thread_id")
        else ""
    )
    return _dispatch(title, body, priority, tags, gmail_url)


def send_sla_nudge(item: Dict[str, Any], wait_minutes: int = 30) -> Dict[str, bool]:
    """Send a reminder ping if an AI-Lead-Ready draft has been sitting unsent."""
    subj = item.get("subject", "(No Subject)")[:65]
    title = f"Lead Waiting {wait_minutes}+ Min - Draft Ready"
    body = f"[SLA Nudge] {subj}\nDraft is still waiting in Gmail. Tap to review & send now."
    gmail_url = item.get("gmail_url") or (
        f"https://mail.google.com/mail/u/0/#all/{item['thread_id']}"
        if item.get("thread_id")
        else ""
    )
    return _dispatch(title, body, priority="high", tags="alarm_clock,warning", gmail_url=gmail_url)