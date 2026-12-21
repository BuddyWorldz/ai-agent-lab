import base64
import os
import re
from email.message import EmailMessage
from typing import Dict, Any, List, Optional

from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build

from router import triage_message

# Least-privilege scope: read, label, and create drafts (cannot permanently delete mail)
SCOPES = ["https://www.googleapis.com/auth/gmail.modify"]

LABEL_MAP = {
    "routine_inquiry": "AI-Lead-Ready",
    "phishing": "AI-Threat-Quarantine",
    "suspicious": "AI-Threat-Quarantine",
    "phi_escalate": "AI-PHI-Escalate",
}


def get_gmail_service():
    """Authenticate locally via OAuth and return an authorized Gmail API service."""
    creds = None
    if os.path.exists("token.json"):
        creds = Credentials.from_authorized_user_file("token.json", SCOPES)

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
        with open("token.json", "w", encoding="utf-8") as token_file:
            token_file.write(creds.to_json())

    return build("gmail", "v1", credentials=creds)


def ensure_labels(service) -> Dict[str, str]:
    """Ensure the 3 AI triage labels exist in Gmail and return {label_name: label_id}."""
    existing = service.users().labels().list(userId="me").execute().get("labels", [])
    name_to_id = {lbl["name"]: lbl["id"] for lbl in existing}

    needed_names = set(LABEL_MAP.values())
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


def extract_body(payload: Dict[str, Any]) -> str:
    """Recursively extract plain text (or stripped HTML fallback) from a Gmail MIME payload."""
    mime_type = payload.get("mimeType", "")
    body_data = payload.get("body", {}).get("data")

    if mime_type == "text/plain" and body_data:
        return _decode_b64(body_data).strip()

    parts = payload.get("parts", [])
    html_fallback = ""
    for part in parts:
        part_mime = part.get("mimeType", "")
        if part_mime == "text/plain" and part.get("body", {}).get("data"):
            return _decode_b64(part["body"]["data"]).strip()
        if part_mime.startswith("multipart/"):
            nested = extract_body(part)
            if nested:
                return nested
        if part_mime == "text/html" and part.get("body", {}).get("data") and not html_fallback:
            raw_html = _decode_b64(part["body"]["data"])
            html_fallback = re.sub(r"<[^>]+>", " ", raw_html)
            html_fallback = re.sub(r"\s+", " ", html_fallback).strip()

    if body_data and not html_fallback:
        return _decode_b64(body_data).strip()

    return html_fallback


def get_header(headers: List[Dict[str, str]], name: str) -> str:
    for h in headers:
        if h.get("name", "").lower() == name.lower():
            return h.get("value", "")
    return ""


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


def sync_unread_inbox(max_results: int = 5, query: str = "in:inbox is:unread") -> List[Dict[str, Any]]:
    """
    Poll unread Gmail messages, skip already-labeled ones, run triage_message(),
    apply the corresponding Gmail label, and create a threaded draft for routine leads.
    """
    service = get_gmail_service()
    label_ids = ensure_labels(service)
    ai_label_id_set = set(label_ids.values())

    response = (
        service.users()
        .messages()
        .list(userId="me", q=query, maxResults=max_results)
        .execute()
    )
    messages = response.get("messages", [])
    results = []

    for m in messages:
        msg_id = m["id"]
        full_msg = service.users().messages().get(userId="me", id=msg_id, format="full").execute()
        existing_labels = set(full_msg.get("labelIds", []))

        # Skip if already processed by our agent
        if existing_labels.intersection(ai_label_id_set):
            continue

        headers = full_msg.get("payload", {}).get("headers", [])
        sender = get_header(headers, "From")
        subject = get_header(headers, "Subject") or "(No Subject)"
        rfc_msg_id = get_header(headers, "Message-ID")
        body = extract_body(full_msg.get("payload", {})) or full_msg.get("snippet", "")
        thread_id = full_msg["threadId"]

        triage_payload = {"sender": sender, "subject": subject, "body": body}
        result = triage_message(triage_payload)

        category = result.get("category", "suspicious")
        target_label_name = LABEL_MAP.get(category, "AI-Threat-Quarantine")
        target_label_id = label_ids[target_label_name]

        # Apply the AI label in Gmail
        service.users().messages().modify(
            userId="me",
            id=msg_id,
            body={"addLabelIds": [target_label_id]},
        ).execute()

        # Only create a Gmail draft for verified routine leads with a non-null draft
        draft_id = None
        if category == "routine_inquiry" and result.get("draft_reply"):
            draft_id = create_threaded_draft(
                service=service,
                thread_id=thread_id,
                to_addr=sender,
                subject=subject,
                body_text=result["draft_reply"],
                in_reply_to=rfc_msg_id,
            )

        results.append(
            {
                "gmail_id": msg_id,
                "sender": sender,
                "subject": subject,
                "body": "[REDACTED - LOCAL PHI BLOCK]" if category == "phi_escalate" else body,
                "category": category,
                "risk_score": result.get("risk_score", 0),
                "summary": result.get("summary", ""),
                "extracted_iocs": result.get("extracted_iocs", []),
                "draft_reply": result.get("draft_reply"),
                "provider": result.get("_provider_used", "unknown"),
                "latency_sec": result.get("_latency_sec", 0.0),
                "label_applied": target_label_name,
                "draft_created": bool(draft_id),
            }
        )

    return results


if __name__ == "__main__":
    print("Syncing unread inbox (max 5 messages)...")
    processed = sync_unread_inbox(
    max_results=5,
    query="in:inbox category:primary is:unread",
    )
    if not processed:
        print("No new untriaged unread messages found.")
    for item in processed:
        print(
            f"[{item['label_applied']}] Risk {item['risk_score']}/10 | "
            f"Draft={item['draft_created']} | {item['provider']} | "
            f"{item['subject']} ({item['sender']})"
        )