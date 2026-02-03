from typing import Dict, Any

def analyze_headers(headers: Dict[str, Any]) -> Dict[str, Any]:
    """
    Analyzes email headers for spoofing signs.
    """
    results = {
        "score": 0,
        "flags": [],
        "details": {}
    }
    
    sender = headers.get("From", "")
    reply_to = headers.get("Reply-To", "")
    
    # Check 1: Reply-To Mismatch
    if reply_to and sender:
        # Very basic check: are they different domains?
        # In a real app, we'd parse email addresses rigorously
        if reply_to.strip() not in sender:
            results["score"] += 20
            results["flags"].append("Reply-To Mismatch")
            results["details"]["reply_to_mismatch"] = f"From: {sender}, Reply-To: {reply_to}"

    # Check 2: Missing Standard Headers (Basic Spam Check)
    if "Message-ID" not in headers:
         results["score"] += 10
         results["flags"].append("Missing Message-ID")

    # Check 3: SPF/DKIM (Mock check based on headers presence)
    # Real implementation would verify DNS
    auth_results = headers.get("Authentication-Results", "").lower()
    if "spf=fail" in auth_results:
        results["score"] += 30
        results["flags"].append("SPF Failed")
    if "dkim=fail" in auth_results:
        results["score"] += 30
        results["flags"].append("DKIM Failed")

    return results
