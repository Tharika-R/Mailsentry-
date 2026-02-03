import email
from email import policy
from email.parser import BytesParser
from typing import Dict, Any, List, Optional
import os

def parse_email(file_content: bytes) -> Dict[str, Any]:
    """
    Parses raw email bytes into a structured dictionary.
    """
    try:
        msg = BytesParser(policy=policy.default).parsebytes(file_content)
    except Exception as e:
        return {"error": f"Failed to parse email: {str(e)}"}

    headers = {k: v for k, v in msg.items()}
    
    body_text = ""
    body_html = ""
    attachments = []
    
    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            content_disposition = str(part.get("Content-Disposition"))
            
            try:
                payload = part.get_payload(decode=True)
                if not payload:
                    continue
                    
                if "attachment" in content_disposition:
                    attachments.append({
                        "filename": part.get_filename(),
                        "size": len(payload),
                        "content_type": content_type
                    })
                elif content_type == "text/plain":
                    body_text += payload.decode(part.get_content_charset() or 'utf-8', errors='replace')
                elif content_type == "text/html":
                    body_html += payload.decode(part.get_content_charset() or 'utf-8', errors='replace')
            except Exception:
                continue
    else:
        # Single part email
        payload = msg.get_payload(decode=True)
        if payload:
            text = payload.decode(msg.get_content_charset() or 'utf-8', errors='replace')
            if msg.get_content_type() == "text/html":
                body_html = text
            else:
                body_text = text

    return {
        "headers": headers,
        "body_text": body_text,
        "body_html": body_html,
        "attachments": attachments,
        "subject": headers.get("Subject", ""),
        "from": headers.get("From", ""),
        "to": headers.get("To", ""),
        "date": headers.get("Date", "")
    }
