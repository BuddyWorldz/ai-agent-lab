# Clinic Inbox Triage & Security Agent

A HIPAA-aware, human-in-the-loop (HITL) email triage and security agent built for independent dental clinics and medical spas. It blocks Protected Health Information (PHI) locally before any cloud call, neutralizes prompt injections and phishing attempts deterministically, drafts grounded lead replies from clinic facts, and automatically fails over to a local LLM during cloud outages.

---

## Local Market Validation (Elk Grove, CA — 20 Clinics)
> **TODO:** Insert final calculated metrics from the 20-clinic Elk Grove dental & med-spa secret-shopper study:
> - **Clinics tested:** 20 independent local clinics
> - **No-reply / slow-response rate:** `[XX%]`
> - **Median response time:** `[X hours]`
> - **Key gap:** Front desks miss revenue from routine pricing/availability inquiries while remaining exposed to vendor invoice phishing and accidental patient PHI in general inboxes.

---

## System Architecture

```text
Incoming Email (Sender, Subject, Body)
        │
        ▼
┌──────────────────────────────────────────────────────────┐
│ 1. Deterministic Preprocessor (preprocessor.py — 0ms AI) │
│  • Word-boundary PHI & SSN/DOB regex detection           │
│  • Prompt injection & hidden HTML-comment detection      │
│  • Raw IP-URL & IOC extraction + delimiter escaping      │
└──────────────────────────┬───────────────────────────────┘
                           │
             ┌─────────────┴─────────────┐
             │ PHI Detected?             │ Clean (No PHI)
             ▼                           ▼
┌─────────────────────────┐  ┌─────────────────────────────┐
│ LOCAL_PHI_BLOCK (0ms)   │  │ 2. Multi-Provider Failover  │
│ • Zero bytes sent to    │  │    Router (router.py)       │
│   cloud APIs            │  │  Groq ──▶ Gemini ──▶       │
│ • Draft permanently     │  │  OpenRouter ──▶             │
│   blocked (None)        │  │  Local Ollama (llama3.2:3b) │
└────────────┬────────────┘  └──────────────┬──────────────┘
             │                              │
             └──────────────┬───────────────┘
                            ▼
┌──────────────────────────────────────────────────────────┐
│ 3. Deterministic Post-Guardrails (router.py)             │
│  • Injection / raw-IP URL hard override -> phishing (9+) │
│  • Category risk floors (phishing >= 8, suspicious >= 6) │
│  • Draft blocked on all non-routine categories           │
│  • Grounded strictly in clinic_config.json               │
└──────────────────────────┬───────────────────────────────┘
                           ▼
┌──────────────────────────────────────────────────────────┐
│ 4. Staff Approval Portal & Audit Trail (app.py)          │
│  • Live Triage Test + Cloud Outage Failover Toggle       │
│  • HITL Queue Filters (Pending / Threats & PHI / Leads)  │
│  • Persistent Audit Log (decisions_log.jsonl + Export)   │
│  • Live Red-Team Benchmark Tab                           │
└──────────────────────────────────────────────────────────┘
