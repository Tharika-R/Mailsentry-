from typing import Dict, Any, List
import re

def analyze_urls(body_text: str, body_html: str) -> Dict[str, Any]:
    """
    Extracts and analyzes URLs for risk.
    """
    results = {
        "score": 0,
        "flags": [],
        "suspicious_urls": []
    }
    
    # Simple regex for URL extraction
    url_pattern = r'https?://[^\s<>"]+|www\.[^\s<>"]+'
    urls = re.findall(url_pattern, body_text + body_html)
    
    unique_urls = list(set(urls))
    
    for url in unique_urls:
        url_score = 0
        
        # Check 1: IP Address Usage
        if re.search(r'://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url):
            url_score += 40
            results["flags"].append("IP-based URL")
        
        # Check 2: Suspicious Extensions
        if url.endswith(".exe") or url.endswith(".zip") or url.endswith(".scr"):
             url_score += 30
             results["flags"].append("Suspicious File Extension")
             
        # Check 3: Excessive Length (often used to hide obfuscation)
        if len(url) > 100:
            url_score += 10
            # Don't flag just for length, but increase score
            
        if url_score > 0:
            results["score"] += url_score
            results["suspicious_urls"].append(url)
            
    return results
