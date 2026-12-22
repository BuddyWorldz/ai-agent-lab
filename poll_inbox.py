import time
from datetime import datetime
import db
import os
from gmail_connector import sync_unread_inbox
from notifier import in_quiet_hours, send_notification, send_sla_nudge

POLL_INTERVAL_SECONDS = 60
SLA_NUDGE_MINUTES = 30
GMAIL_QUERY = os.getenv(
    "GMAIL_QUERY",
    "in:inbox category:primary is:unread newer_than:1d",
)
# Switch to "in:inbox category:primary is:unread" for a dedicated clinic inbox.


def run_poller():
    db.init_db()
    print(
        f"TriageLab Poller started (every {POLL_INTERVAL_SECONDS}s | "
        f"SLA nudge after {SLA_NUDGE_MINUTES}m). Press Ctrl+C to stop."
    )
    while True:
        stamp = datetime.now().strftime("%H:%M:%S")
        try:
            synced = sync_unread_inbox(max_results=5, query=GMAIL_QUERY)
            if synced:
                print(f"[{stamp}] Processed {len(synced)} new email(s):")
                for item in synced:
                    notif = send_notification(item)
                    print(
                        f"  -> [{item['label_applied']}] Risk {item['risk_score']}/10 | "
                        f"Draft={item['draft_created']} | Attach={item['has_attachments']} | "
                        f"Alert={notif}"
                    )
            else:
                print(f"[{stamp}] Inbox clear (no new untriaged mail).")

            # Check for unsent leads sitting past the SLA threshold (outside quiet hours)
            if not in_quiet_hours():
                stale_leads = db.get_stale_leads(minutes=SLA_NUDGE_MINUTES)
                for lead in stale_leads:
                    nudge_res = send_sla_nudge(lead, wait_minutes=SLA_NUDGE_MINUTES)
                    if nudge_res.get("ntfy") or nudge_res.get("sms"):
                        db.mark_sla_nudged(lead["id"])
                        print(f"[{stamp}] SLA Nudge sent for: {lead.get('subject')} | {nudge_res}")

        except Exception as e:
            print(f"[{stamp}] Poll error (will retry next cycle): {e}")

        time.sleep(POLL_INTERVAL_SECONDS)


if __name__ == "__main__":
    run_poller()