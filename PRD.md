# PRD: Front-End Secure Inbox & Lead Triage Agent (v1.0)

## 1. Target Buyer & Problem
- **Buyer:** Independent Elk Grove Med-Spas & Dental Clinics (1–2 locations, 30–300 reviews).
- **Initial Dec 12 Elk Grove audit (5 med-spas):** 1 replied in 1 min, 1 had a broken website, 3 went unanswered after hours, and 1 had no web form at all. (Will update with full 20-clinic dataset on Dec 21)
- **Scope Boundary (Non-PHI):** Strictly handles pre-visit pricing, hours, and scheduling inquiries. Any message containing medical symptoms, diagnoses, or insurance IDs is flagged and routed directly to a human without cloud LLM processing.

## 2. System Architecture (80% Deterministic / 20% Scoped AI)
1. **Ingest:** Raw email / web-form payload (`sender`, `subject`, `body`, `timestamp`).
2. **Deterministic Pre-Processor (Zero AI):**
   - Extract URLs, domains, IPs, and sender metadata via regex/parsers.
   - Run lightweight PHI keyword check (flags medical/insurance terms for human-only routing).
   - Wrap untrusted message body in strict delimiters to neutralize prompt injections.
   **PHI blocklist triggers:** 
   - insurance, member ID, policy #, DOB, date of birth, SSN, prescription, medication, diagnosis, symptom, infection, pain, rash, pregnant,   allergy, surgery.
3. **Scoped LLM Triage (Free-Tier Failover Router):**
   - Route: `Groq` -> `Google AI Studio (Gemini Flash)` -> `OpenRouter (:free)` on HTTP 429.
   - Output **strict JSON only**:
     - `category`: `"phishing" | "suspicious" | "urgent_lead" | "routine_inquiry" | "phi_escalate"`
     - `risk_score`: `1–10`
     - `extracted_iocs`: `list[str]`
     - `summary`: `1-sentence brief`
     - `draft_reply`: `non-PHI pricing/booking draft (null if phishing/phi_escalate)`
4. **Human-in-the-Loop Approval Gate:**
   - Never auto-send external replies or quarantine blindly.
   - Push a summary card to Discord Webhook with **Approve / Edit / Reject**.

## 3. Success Metrics & Hard Freeze (Dec 27, 2026)
- **Adversarial Catch Rate:** >= 90% detection on 10+ local Ollama red-team phishing/injection test emails.
- **False-Positive Rate:** < 10% on legitimate patient pricing/booking inquiries.
- **Cost & Latency:** < $0.50 per 1,000 messages ($0 on free tiers); < 3s average triage latency.
- **Freeze Date:** Dec 27, 11:59 PM PST (no model/prompt changes after freeze; Dec 28–Jan 3 is demo + deck only).
## 4. Currently out of scope
- No EHR/booking-software integrations (Mindbody, Dentrix, etc.)
- No storing or processing PHI / HIPAA-covered data
- No fully autonomous sending of external replies (human approval required)
- No live Instagram API scraping in v1 (ingest simulated/forwarded JSON payloads first)