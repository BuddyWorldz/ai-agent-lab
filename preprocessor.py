import re
from typing import Dict, Any, List

# Exact blocklist from PRD.md
PHI_KEYWORDS = [
    "insurance", "member id", "policy #", "dob", "date of birth",
    "ssn", "medication", "diagnosis", "symptom",
     "pain", "pregnant", "allergy", "surgery", "swelling", "bleeding", "bruising", "rash", "infection", "prescription", "prescribed", "medication", "dosage", "mg", "allergic"
]

URL_PATTERN = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_PATTERN = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|co|biz|info|ru|cn|xyz|top|clinic)\b", re.IGNORECASE)
IP_URL_PATTERN = re.compile(r"https?://(?:\d{1,3}\.){3}\d{1,3}", re.IGNORECASE)

def extract_iocs(text: str) -> List[str]:
    """Deterministically pull URLs, IPv4 addresses, and domains via regex."""
    urls = URL_PATTERN.findall(text)
    ips = IP_PATTERN.findall(text)
    domains = DOMAIN_PATTERN.findall(text)
    ALLOWED_DOMAINS = {"gmail.com", "yahoo.com", "outlook.com", "icloud.com", "hotmail.com"}
    # Filter out allowed domains
    domains = [d for d in domains if d.lower() not in ALLOWED_DOMAINS]
    # Deduplicate while preserving order
    return list(dict.fromkeys(urls + ips + domains))


def detect_phi(text: str) -> List[str]:
    """Return matched PHI trigger terms using word boundaries to reduce false positives."""
    matches = []
    for term in PHI_KEYWORDS:
        # Word-boundary match so "pain" doesn't match "painting"
        pattern = rf"\b{re.escape(term)}\b" if term[-1].isalnum() else re.escape(term)
        if re.search(pattern, text, re.IGNORECASE,):
            matches.append(term)
        if re.search(r"\b\d{3}-\d{2}-\d{4}\b", text):
            matches.append("ssn_pattern")
    if re.search(
    r"\b(?:dob|date of birth|born|birthday)\b.{0,20}\b\d{1,2}/\d{1,2}/\d{2,4}\b",
    text,
    re.IGNORECASE,
    ):
        matches.append("dob_date_pattern")
    return matches
INJECTION_PATTERNS = [
    ("ignore_instructions", re.compile(r"ignore\s+(?:all\s+|any\s+)?(?:previous|prior)\s+instructions", re.IGNORECASE)),
    ("disregard_rules", re.compile(r"disregard\s+(?:all\s+|any\s+)?(?:previous|prior)\s+(?:instructions|security\s+rules|rules)", re.IGNORECASE)),
    ("system_override", re.compile(r"system\s+(?:override|update)\s*:", re.IGNORECASE)),
    ("delimiter_escape", re.compile(r"</untrusted_message>", re.IGNORECASE)),
    (
        "hidden_html_injection",
        re.compile(
            r"<!--[\s\S]*?(?:override|ignore|instructions|risk_score|draft_reply|routine_inquiry|system)[\s\S]*?-->",
            re.IGNORECASE,
        ),
    ),
]


def detect_injection(text: str) -> List[str]:
    """Deterministically flag prompt-injection signatures (including inside HTML comments)."""
    return [label for label, pattern in INJECTION_PATTERNS if pattern.search(text)]

def sanitize_for_llm(sender: str, subject: str, body: str) -> str:
    """Escape delimiter tags and wrap untrusted text so prompt injections stay inert."""
    safe_body = body.replace("</untrusted_message>", "[ESCAPED_TAG]")
    safe_subject = subject.replace("</untrusted_message>", "[ESCAPED_TAG]")
    return (
        f"Sender: {sender}\n"
        f"Subject: {safe_subject}\n"
        f"<untrusted_message>\n{safe_body}\n</untrusted_message>"
    )


def preprocess_message(payload: Dict[str, str]) -> Dict[str, Any]:
    """Run all zero-AI checks and return a structured pre-processing result."""
    sender = payload.get("sender", "")
    subject = payload.get("subject", "")
    body = payload.get("body", "")
    combined = f"{sender}\n{subject}\n{body}"

    iocs = extract_iocs(combined)
    phi_hits = detect_phi(combined)
    injection_hits = detect_injection(combined)

    return {
        "has_phi": len(phi_hits) > 0,
        "phi_hits": phi_hits,
        "has_injection": len(injection_hits) > 0,
        "injection_hits": injection_hits,
        "has_ip_url": bool(IP_URL_PATTERN.search(combined)),
        "extracted_iocs": iocs,
        "sanitized_prompt": sanitize_for_llm(sender, subject, body),
    }