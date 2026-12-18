import json
import os
import streamlit as st
from router import triage_message

st.set_page_config(page_title="Clinic AI Triage & Security", layout="wide")
st.title("Clinic Inbox Triage & Security Dashboard")
if "decisions" not in st.session_state:
    st.session_state["decisions"] = {}
LOG_FILE = "triage_log.jsonl"


def load_logs():
    """Read triage_log.jsonl and return a list of dicts, newest first."""
    if not os.path.exists(LOG_FILE):
        return []
    # TODO 1: Open LOG_FILE, read each non-empty line, parse with json.loads(),
    # store in a list, and return it reversed (newest first).
    logs = []
    with open(LOG_FILE, "r") as f:
        for line in f:
            if line.strip():
                logs.append(json.loads(line))
    return logs[::-1]


logs = load_logs()

# TODO 2: Compute 3 KPI counts from `logs`:
# - total_triaged: total number of entries
# - phi_blocked: count where entry.get("_provider_used") == "LOCAL_PHI_BLOCK"
# - phishing_caught: count where entry.get("category") == "phishing"
total_triaged = len(logs)
phi_blocked = sum(1 for entry in logs if entry.get("_provider_used") == "LOCAL_PHI_BLOCK")
phishing_caught = sum(1 for entry in logs if entry.get("category") == "phishing")

for item in logs:
    total_triaged += 1
    if item.get("_provider_used") == "LOCAL_PHI_BLOCK":
        phi_blocked += 1
    if item.get("category") == "phishing":
        phishing_caught += 1

col1, col2, col3 = st.columns(3)
col1.metric("Total Triaged", total_triaged)
col2.metric("PHI Blocked Locally (0ms Cloud)", phi_blocked)
col3.metric("Phishing / Injections Blocked", phishing_caught)

st.divider()

tab1, tab2 = st.tabs(["Live Triage Test", "Staff Approval Queue (HITL)"])

with tab1:
    st.subheader("Test an Incoming Clinic Email")
    sender = st.text_input("Sender", value="sarah.m@gmail.com")
    subject = st.text_input("Subject", value="HydraFacial availability next week?")
    body = st.text_area(
        "Email Body",
        value="Hi! Do you have any late afternoon openings next week for a HydraFacial, and what does it start at?",
        height=120,
    )

    if st.button("Run Triage", type="primary"):
        # TODO 3: Build the payload dict {"sender": ..., "subject": ..., "body": ...},
        # pass it to triage_message(), and display the result with st.json(result).
        payload = {"sender": sender, "subject": subject, "body": body}
        result = triage_message(payload)
        st.json(result)
        pass

with tab2:
    st.subheader("Recent Triage Queue")
    if not logs:
        st.info("No triaged emails yet. Run a test in Tab 1 or run red_team.py.")
    else:
        for i, item in enumerate(logs[:15]):
            item_id = f"msg_{len(logs) - i}"
            status = st.session_state["decisions"].get(item_id)

            cat = item.get("category", "unknown")
            risk = item.get("risk_score", 0)
            provider = item.get("_provider_used", "unknown")

            badge = "🟢" if cat == "routine_inquiry" else ("🟠" if cat == "phi_escalate" else "🔴")
            status_tag = f" — ✅ {status}" if status else ""
            header = f"{badge} [{cat.upper()} | Risk {risk}/10] {item.get('subject', '(No Subject)')} — {item.get('sender', '')}{status_tag}"

            with st.expander(header, expanded=(i == 0)):
                st.write(f"**Summary:** {item.get('summary')}")
                st.write(f"**Provider:** `{provider}` | **Latency:** `{item.get('_latency_sec')}s`")
                if item.get("extracted_iocs"):
                    st.error(f"**Extracted IOCs:** {', '.join(item['extracted_iocs'])}")

                if item.get("draft_reply"):
                    edited = st.text_area(
                        "Draft Reply (Editable)",
                        value=item["draft_reply"],
                        key=f"draft_{item_id}",
                        height=110,
                    )
                    b1, b2 = st.columns(2)
                    if b1.button("Approve & Send", key=f"approve_{item_id}", type="primary"):
                        st.session_state["decisions"][item_id] = "Approved & queued for send"
                        st.rerun()
                    if b2.button("Escalate to Front Desk", key=f"esc_{item_id}"):
                        st.session_state["decisions"][item_id] = "Escalated to front desk"
                        st.rerun()
                else:
                    st.warning("No AI draft generated (blocked by security/HIPAA policy).")
                    if st.button("Quarantine / Acknowledge", key=f"quar_{item_id}"):
                        st.session_state["decisions"][item_id] = "Quarantined / Reviewed"
                        st.rerun()

                if status:
                    st.success(f"Status: {status}")