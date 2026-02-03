from typing import Dict, Any

def analyze_semantics(text: str) -> Dict[str, Any]:
    """
    Analyzes text for semantic intent (Urgency, Fear, etc.).
    """
    results = {
        "score": 0,
        "flags": [],
        "intents": []
    }
    
    text_lower = text.lower()
    
    # Keyword-based Intent Detection (Simple but effective for prototype)
    urgency_words = ["immediately", "urgent", "24 hours", "suspend", "lock", "warning", "action required"]
    fear_words = ["arrest", "warrant", "police", "legal action", "compromised", "breach"]
    reward_words = ["lottery", "winner", "prize", "million", "inheritance", "claim now"]
    
    urgency_count = sum(1 for w in urgency_words if w in text_lower)
    fear_count = sum(1 for w in fear_words if w in text_lower)
    reward_count = sum(1 for w in reward_words if w in text_lower)
    
    if urgency_count > 0:
        results["score"] += 15 * urgency_count
        results["intents"].append("Urgency")
        results["flags"].append(f"Urgency detected ({urgency_count} keywords)")
        
    if fear_count > 0:
        results["score"] += 20 * fear_count
        results["intents"].append("Fear/Coercion")
        results["flags"].append("Fear tactics detected")

    if reward_count > 0:
        results["score"] += 15 * reward_count
        results["intents"].append("Too Good To Be True")
        results["flags"].append("Suspicious Reward Promise")

    return results
