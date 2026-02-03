from bs4 import BeautifulSoup
from typing import Dict, Any, List

def analyze_html(html_content: str) -> Dict[str, Any]:
    """
    Analyzes HTML content for obfuscation and hidden elements.
    """
    results = {
        "score": 0,
        "flags": [],
        "hidden_elements": [],
        "link_issues": []
    }
    
    if not html_content:
        return results
        
    soup = BeautifulSoup(html_content, 'html.parser')
    
    # Check 1: Hidden Elements via Inline Styles
    for tag in soup.find_all(style=True):
        style = tag['style'].lower().replace(" ", "")
        if 'display:none' in style or 'visibility:hidden' in style or 'opacity:0' in style:
            results["score"] += 15
            results["flags"].append("Hidden Content Found")
            results["hidden_elements"].append(str(tag)[:100])

    # Check 2: Link Mismatches (Text vs Href)
    for a in soup.find_all('a', href=True):
        href = a['href']
        text = a.get_text().strip()
        
        if not text:
            continue
            
        # If the text looks like a URL but doesn't match the href
        if "http" in text or "www." in text:
            # Simple heuristic
            if text not in href and href not in text:
                 results["score"] += 25
                 results["flags"].append("Deceptive Link")
                 results["link_issues"].append(f"Text: {text} -> Href: {href}")

    return results
