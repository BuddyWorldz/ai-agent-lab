import base64
import json
import os
import re
from email.message import EmailMessage
from email.utils import parseaddr
from typing import Any, Dict, List, Optional, Tuple

from dotenv import load_dotenv
from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build

import db
from router import triage_message

load_dotenv()

# Least-privilege scope: read, label, archive, create & send drafts (cannot permanently delete)
SCOPES = ["https://www.googleapis.com/auth/gmail.modify"]

LABEL_MAP = {
    "routine_inquiry": "AI-Lead-Ready",
    "phishing": "AI-Threat-Quarantine",
    "suspicious": "AI-Threat-Quarantine",
    "phi_escalate": "AI-PHI-Escalate",
}

REPLIED_LABEL = "AI-Replied"
LOG_FILE = "triage_log.jsonl"
CLINIC_CONFIG_FILE = "clinic_config.json"
PLACEHOLDER_RE = re.compile(r"\[[A-Z0-9_\s-]{3,}\]")
NOREPLY_PATTERNS = (
    "noreply@",
    "no-reply@",
    "donotreply@",
    "do-not-reply@",
    "mailer-daemon@",
    "postmaster@",
)


def load_gmail_credentials() -> Optional[Credentials]:
    b64_token = os.getenv("GOOGLE_TOKEN_B64")
    if b64_token:
        token_info = json.loads(base64.b64decode(b64_token).decode("utf-8"))
        return Credentials.from_authorized_user_info(token_info, SCOPES)
    if os.path.exists("token.json"):
        return Credentials.from_authorized_user_file("token.json", SCOPES)
    return None


def get_gmail_service():
    """Authenticate via env token or local OAuth and return an authorized Gmail API service."""
    creds = load_gmail_credentials()

    if not creds or not creds.valid:
        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())
        else:
            if not os.path.exists("credentials.json"):
                raise FileNotFoundError(
                    "Missing credentials.json. Download your Desktop OAuth client JSON into this folder."
                )
            flow = InstalledAppFlow.from_client_secrets_file("credentials.json", SCOPES)
            creds = flow.run_local_server(port=0)
        if not os.getenv("GOOGLE_TOKEN_B64"):
            with open("token.json", "w", encoding="utf-8") as token_file:
                token_file.write(creds.to_json())

    return build("gmail", "v1", credentials=creds)
def ensure_labels(service) -> Dict[str, str]:
    """Ensure the AI triage & replied labels exist in Gmail and return ONLY those label IDs."""
    existing = service.users().labels().list(userId="me").execute().get("labels", [])
    name_to_id = {lbl["name"]: lbl["id"] for lbl in existing}

    needed_names = set(LABEL_MAP.values()) | {REPLIED_LABEL}
    for name in needed_names:
        if name not in name_to_id:
            created = (
                service.users()
                .labels()
                .create(
                    userId="me",
                    body={
                        "name": name,
                        "labelListVisibility": "labelShow",
                        "messageListVisibility": "show",
                    },
                )
                .execute()
            )
            name_to_id[name] = created["id"]

    return {name: name_to_id[name] for name in needed_names}


def _decode_b64(data: str) -> str:
    return base64.urlsafe_b64decode(data.encode("utf-8")).decode("utf-8", errors="replace")


MAX_BODY_CHARS = 4000


def _clean_html(raw_html: str) -> str:
    """Remove <style>/<script> contents and HTML tags so bloated newsletters don't blow token limits."""
    text = re.sub(r"(?is)<(script|style|head).*?>.*?</\1>", " ", raw_html)
    text = re.sub(r"(?is)<!--.*?-->", " ", text)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text


def extract_body(payload: Dict[str, Any]) -> str:
    """Recursively extract plain text (or cleaned HTML fallback) and cap length safely."""
    mime_type = payload.get("mimeType", "")
    body_data = payload.get("body", {}).get("data")

    if mime_type == "text/plain" and body_data:
        return _decode_b64(body_data).strip()[:MAX_BODY_CHARS]

    parts = payload.get("parts", [])
    html_fallback = ""
    for part in parts:
        part_mime = part.get("mimeType", "")
        if part_mime == "text/plain" and part.get("body", {}).get("data"):
            return _decode_b64(part["body"]["data"]).strip()[:MAX_BODY_CHARS]
        if part_mime.startswith("multipart/"):
            nested = extract_body(part)
            if nested:
                return nested[:MAX_BODY_CHARS]
        if part_mime == "text/html" and part.get("body", {}).get("data") and not html_fallback:
            html_fallback = _clean_html(_decode_b64(part["body"]["data"]))

    if body_data and not html_fallback:
        raw = _decode_b64(body_data)
        return (_clean_html(raw) if mime_type == "text/html" else raw.strip())[:MAX_BODY_CHARS]

    return html_fallback[:MAX_BODY_CHARS]


def get_attachment_names(payload: Dict[str, Any]) -> List[str]:
    """Recursively detect any attached files (PDFs, insurance card photos, X-rays, etc.)."""
    names: List[str] = []
    filename = (payload.get("filename") or "").strip()
    if filename:
        names.append(filename)
    for part in payload.get("parts", []):
        names.extend(get_attachment_names(part))
    return names


def get_header(headers: List[Dict[str, str]], name: str) -> str:
    for h in headers:
        if h.get("name", "").lower() == name.lower():
            return h.get("value", "")
    return ""


def is_noreply_address(addr_header: str) -> bool:
    _, email_addr = parseaddr(addr_header)
    email_lower = email_addr.lower()
    return not email_lower or any(p in email_lower for p in NOREPLY_PATTERNS)
def load_clinic_settings() -> Dict[str, Any]:
    """Read clinic_config.json fresh on every poll so UI edits apply without restarting."""
    if not os.path.exists(CLINIC_CONFIG_FILE):
        return {}
    try:
        with open(CLINIC_CONFIG_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def can_auto_send(
    category: str,
    risk_score: int,
    draft_reply: Optional[str],
    has_attachments: bool,
    has_thread_context: bool,
    reply_target: str,
    settings: Dict[str, Any],
    
) -> bool:
    """Deterministic 6-gate check before allowing unattended auto-send."""
    if os.getenv("PILOT_DRAFT_ONLY", "true").lower() == "true":
        return False
    if not settings.get("auto_send_enabled", False):
        return False
    if category != "routine_inquiry":
        return False
    max_risk = int(settings.get("auto_send_max_risk", 2))
    if risk_score > max_risk:
        return False
    if has_attachments:
        return False
    if settings.get("auto_send_first_turn_only", True) and has_thread_context:
        return False
    if not draft_reply or not draft_reply.strip() or PLACEHOLDER_RE.search(draft_reply):
        return False
    if is_noreply_address(reply_target):
        return False
    return True
WEBFORM_SENDERS = (
    "wix",
    "wixsite",
    "squarespace",
    "wordpress",
    "wpforms",
    "jotform",
    "typeform",
    "webflow",
    "gravityforms",
    "formspree",
    "hubspot",
    "godaddy",
    "secureserver",
    "contactform",
    "forms@",
    "mailer@",
    "website@",
)


def is_webform_sender(addr_header: str) -> bool:
    """Return whether an address appears to be a website form notification."""
    _, email_addr = parseaddr(addr_header)
    email_lower = email_addr.lower()
    return bool(email_lower) and any(pattern in email_lower for pattern in WEBFORM_SENDERS)


LABELED_EMAIL_RE = re.compile(
    r"(?i)(?:e-?mail(?:\s*address)?|contact\s*email|reply\s*to)\s*[:\-]\s*<?([A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,})>?"
)


def extract_webform_email(body: str, own_email: str = "") -> Optional[str]:
    """Extract a visitor's email address from a website form notification."""
    text = body or ""
    own_lower = (own_email or "").strip().lower()

    def _valid(addr: str) -> Optional[str]:
        cleaned = addr.strip().lower().rstrip(".,;:>")
        if (
            not cleaned
            or cleaned == own_lower
            or is_noreply_address(cleaned)
            or is_webform_sender(cleaned)
        ):
            return None
        return cleaned

    for match in LABELED_EMAIL_RE.finditer(text):
        found = _valid(match.group(1))
        if found:
            return found

    for candidate in re.findall(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", text):
        found = _valid(candidate)
        if found:
            return found

    return None


def get_thread_context(
    service,
    thread_id: str,
    current_msg_id: str,
    phi_label_id: str,
) -> Tuple[str, bool]:
    """
    Inspect earlier messages in the same thread.
    Returns (context_text, thread_has_phi_or_attachments).
    """
    thread = service.users().threads().get(userId="me", id=thread_id, format="full").execute()
    prior_msgs = [m for m in thread.get("messages", []) if m["id"] != current_msg_id]
    if not prior_msgs:
        return "", False

    for m in prior_msgs:
        lbls = set(m.get("labelIds", []))
        if phi_label_id in lbls or get_attachment_names(m.get("payload", {})):
            return "", True

    snippets: List[str] = []
    for m in prior_msgs[-2:]:
        hdrs = m.get("payload", {}).get("headers", [])
        who = get_header(hdrs, "From") or "Unknown"
        text = extract_body(m.get("payload", {})) or m.get("snippet", "")
        text = text.strip()[:400]
        if text:
            snippets.append(f"From: {who}\n{text}")

    return "\n---\n".join(snippets), False


def _append_safe_jsonl(entry: Dict[str, Any]) -> None:
    """Keep legacy triage_log.jsonl in sync for locally blocked attachment/thread PHI."""
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def create_threaded_draft(
    service,
    thread_id: str,
    to_addr: str,
    subject: str,
    body_text: str,
    in_reply_to: Optional[str] = None,
) -> str:
    """Create a real Gmail Draft attached to the original email thread (never auto-sends)."""
    msg = EmailMessage()
    msg["To"] = to_addr
    msg["Subject"] = subject if subject.lower().startswith("re:") else f"Re: {subject}"
    if in_reply_to:
        msg["In-Reply-To"] = in_reply_to
        msg["References"] = in_reply_to
    msg.set_content(body_text)

    raw_bytes = base64.urlsafe_b64encode(msg.as_bytes()).decode("utf-8")
    draft = (
        service.users()
        .drafts()
        .create(userId="me", body={"message": {"raw": raw_bytes, "threadId": thread_id}})
        .execute()
    )
    return draft["id"]


# --- Compatibility helpers backed by SQLite (db.py) ---
def get_draft_record(sender: str, subject: str) -> Optional[Dict[str, Any]]:
    return db.get_draft_by_sender_subject(sender, subject)


def mark_draft_sent(sender: str, subject: str, draft_id: Optional[str] = None) -> None:
    db.mark_email_sent(sender, subject, draft_id=draft_id)


def update_and_send_gmail_draft(
    draft_id: str,
    thread_id: str,
    to_addr: str,
    subject: str,
    body_text: str,
    in_reply_to: Optional[str] = None,
    gmail_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Update an existing Gmail draft with human-edited text, send it in-thread,
    swap AI-Lead-Ready -> AI-Replied, and mark the original message read.
    """
    service = get_gmail_service()

    msg = EmailMessage()
    msg["To"] = to_addr
    msg["Subject"] = subject if subject.lower().startswith("re:") else f"Re: {subject}"
    if in_reply_to:
        msg["In-Reply-To"] = in_reply_to
        msg["References"] = in_reply_to
    msg.set_content(body_text)

    raw_bytes = base64.urlsafe_b64encode(msg.as_bytes()).decode("utf-8")

    # 1. Update draft with human-edited text
    service.users().drafts().update(
        userId="me",
        id=draft_id,
        body={"id": draft_id, "message": {"raw": raw_bytes, "threadId": thread_id}},
    ).execute()

    # 2. Send the draft
    sent_resp = service.users().drafts().send(userId="me", body={"id": draft_id}).execute()

    # 3. Post-send label lifecycle: AI-Lead-Ready -> AI-Replied + mark read
    target_msg_id = gmail_id
    if not target_msg_id:
        rec = db.get_email_by_draft_id(draft_id)
        if rec:
            target_msg_id = rec.get("gmail_id")

    if target_msg_id:
        try:
            label_ids = ensure_labels(service)
            service.users().messages().modify(
                userId="me",
                id=target_msg_id,
                body={
                    "addLabelIds": [label_ids[REPLIED_LABEL]],
                    "removeLabelIds": [label_ids["AI-Lead-Ready"], "UNREAD"],
                },
            ).execute()
        except Exception as e:
            print(f"[Gmail] Post-send label update warning: {e}")

    return sent_resp


def sync_unread_inbox(
    max_results: int = 5,
    query: str = "in:inbox category:primary is:unread",
    auto_quarantine: bool = True,
) -> List[Dict[str, Any]]:
    """
    Poll unread Gmail messages, apply zero-cloud attachment/thread PHI guards,
    include multi-turn context for clean follow-ups, label/quarantine, draft, and store in SQLite.
    """
    db.init_db()
    service = get_gmail_service()
    my_email = service.users().getProfile(userId="me").execute().get("emailAddress", "").lower()
    label_ids = ensure_labels(service)
    ai_label_id_set = set(label_ids.values())
    phi_label_id = label_ids["AI-PHI-Escalate"]
    settings = load_clinic_settings()
    response = (
        service.users()
        .messages()
        .list(userId="me", q=query, maxResults=max_results)
        .execute()
    )
    messages = response.get("messages", [])
    results: List[Dict[str, Any]] = []

    for m in messages:
        msg_id = m["id"]
        full_msg = service.users().messages().get(userId="me", id=msg_id, format="full").execute()
        existing_labels = set(full_msg.get("labelIds", []))

        if existing_labels.intersection(ai_label_id_set) or "DRAFT" in existing_labels:
            continue

        headers = full_msg.get("payload", {}).get("headers", [])
        sender = get_header(headers, "From")
        reply_to = get_header(headers, "Reply-To")
        subject = get_header(headers, "Subject") or "(No Subject)"
        rfc_msg_id = get_header(headers, "Message-ID")

        _, sender_email = parseaddr(sender)
        if my_email and sender_email.lower() == my_email:
            continue

        body = extract_body(full_msg.get("payload", {})) or full_msg.get("snippet", "")
        reply_target = reply_to if reply_to else sender
        if is_noreply_address(reply_target) or is_webform_sender(reply_target):
            extracted_lead = extract_webform_email(body, own_email=my_email)
            if extracted_lead:
                reply_target = extracted_lead
        thread_id = full_msg["threadId"]
        gmail_url = f"https://mail.google.com/mail/u/0/#all/{thread_id}"

        # 1. Deterministic Zero-Cloud Attachment & Thread-Level PHI Guard
        attachments = get_attachment_names(full_msg.get("payload", {}))
        thread_context, thread_is_phi = get_thread_context(
            service, thread_id, msg_id, phi_label_id
        )

        if attachments or thread_is_phi:
            reason = (
                f"Email includes {len(attachments)} attachment(s); blocked from cloud AI by local HIPAA attachment guardrail."
                if attachments
                else "Follow-up inside a previously escalated PHI thread; blocked from cloud AI locally."
            )
            result = {
                "sender": sender,
                "subject": subject,
                "category": "phi_escalate",
                "risk_score": 6,
                "summary": reason,
                "extracted_iocs": [],
                "draft_reply": None,
                "_provider_used": "LOCAL_PHI_BLOCK",
                "_latency_sec": 0.0,
            }
            _append_safe_jsonl(result)
        else:
            # Attach sanitized multi-turn context if this is a follow-up reply
            enriched_body = (
                f"[Previous Thread Context]\n{thread_context}\n\n[Latest Message]\n{body}"
                if thread_context
                else body
            )
            result = triage_message({"sender": sender, "subject": subject, "body": enriched_body})

        category = result.get("category", "suspicious")
        risk_score = int(result.get("risk_score", 0) or 0)
        target_label_name = LABEL_MAP.get(category, "AI-Threat-Quarantine")
        target_label_id = label_ids[target_label_name]

        modify_body: Dict[str, Any] = {"addLabelIds": [target_label_id]}
        quarantined = False
        if auto_quarantine and category in ("phishing", "suspicious") and risk_score >= 7:
            modify_body["removeLabelIds"] = ["INBOX"]
            quarantined = True

        service.users().messages().modify(
            userId="me",
            id=msg_id,
            body=modify_body,
        ).execute()

        draft_id = None
        auto_sent = False
        if (
            category == "routine_inquiry"
            and result.get("draft_reply")
            and not is_noreply_address(reply_target)
        ):
            draft_id = create_threaded_draft(
                service=service,
                thread_id=thread_id,
                to_addr=reply_target,
                subject=subject,
                body_text=result["draft_reply"],
                in_reply_to=rfc_msg_id,
            )

            # Guardrailed Autopilot: send immediately only if all 6 safety gates pass
            if can_auto_send(
                category=category,
                risk_score=risk_score,
                draft_reply=result.get("draft_reply"),
                has_attachments=bool(attachments),
                has_thread_context=bool(thread_context),
                reply_target=reply_target,
                settings=settings,
            ):
                service.users().drafts().send(userId="me", body={"id": draft_id}).execute()
                service.users().messages().modify(
                    userId="me",
                    id=msg_id,
                    body={
                        "addLabelIds": [label_ids[REPLIED_LABEL]],
                        "removeLabelIds": [label_ids["AI-Lead-Ready"], "UNREAD"],
                    },
                ).execute()
                target_label_name = REPLIED_LABEL
                auto_sent = True

        record = {
            "gmail_id": msg_id,
            "thread_id": thread_id,
            "draft_id": draft_id,
            "rfc_msg_id": rfc_msg_id,
            "gmail_url": gmail_url,
            "sender": sender,
            "reply_to": reply_target,
            "subject": subject,
            "category": category,
            "risk_score": risk_score,
            "summary": result.get("summary", ""),
            "extracted_iocs": result.get("extracted_iocs", []),
            "draft_reply": result.get("draft_reply"),
            "provider": result.get("_provider_used", "unknown"),
            "latency_sec": result.get("_latency_sec", 0.0),
            "label_applied": target_label_name,
            "quarantined_from_inbox": quarantined,
            "has_attachments": bool(attachments),
            "draft_created": bool(draft_id),
            "auto_sent": auto_sent,
        }
        record["email_id"] = db.upsert_email(record)
        if auto_sent:
            db.record_decision(
                record["email_id"],
                record,
                "Auto-Sent via Gmail (Autopilot)",
                result.get("draft_reply"),
            )
        results.append(record)

    return results


if __name__ == "__main__":
    print("Syncing unread Primary inbox (max 5 messages)...")
    processed = sync_unread_inbox(
        max_results=5,
        query="in:inbox category:primary is:unread",
    )
    if not processed:
        print("No new untriaged unread messages found.")
    for item in processed:
        print(
            f"[{item['label_applied']}] Risk {item['risk_score']}/10 | "
            f"Draft={item['draft_created']} | Attach={item['has_attachments']} | "
            f"Quarantined={item['quarantined_from_inbox']} | "
            f"{item['provider']} | {item['subject']} ({item['sender']})"
        )