import sys
import os

# Add src to python path
sys.path.append(os.path.join(os.getcwd(), 'mail_sentry', 'src'))

from analysis.parser import parse_email
from analysis.header import analyze_headers
from analysis.html_scan import analyze_html
from analysis.url_scan import analyze_urls
from analysis.nlp import analyze_semantics

def create_malicious_email():
    return b"""From: service@paypal-security-alert.com
To: user@example.com
Subject: URGENT: Your account will be suspended
Date: Mon, 2 Feb 2026 12:00:00 -0000
Message-ID: <12345@malicious.com>
Content-Type: text/html

<html>
  <body>
    <p>Dear User,</p>
    <p>We suspect unauthorized activity.</p>
    <p style="display:none">Ignore this text used to bypass filters.</p>
    <a href="http://192.168.1.1/login.exe">Click here to verify</a>
  </body>
</html>
"""

def create_benign_email():
    return b"""From: newsletter@tech-daily.com
To: user@example.com
Subject: Weekly Tech Round-up: AI Advances
Date: Mon, 2 Feb 2026 09:00:00 -0000
Message-ID: <98765@tech-daily.com>
Reply-To: newsletter@tech-daily.com
Content-Type: text/plain

Hi there,

Here is your weekly update on technology. 
AI is growing fast! Read more at our website: https://www.tech-daily.com/blog

Best,
The Team
"""

def run_analysis(name, email_bytes):
    print(f"\n--- Testing {name} Email ---")
    parsed = parse_email(email_bytes)
    
    if "error" in parsed:
        print(f"FAILED: Parser error - {parsed['error']}")
        return

    headers = analyze_headers(parsed['headers'])
    html = analyze_html(parsed['body_html'])
    urls = analyze_urls(parsed['body_text'], parsed['body_html'])
    nlp = analyze_semantics(parsed['body_text'] + " " + parsed['subject'])
    
    total_score = headers['score'] + html['score'] + urls['score'] + nlp['score']
    print(f"Risk Score: {total_score}/100")
    print(f"Flags Triggered: {headers['flags'] + html['flags'] + urls['flags'] + nlp['flags']}")
    
    return total_score

def test_pipeline():
    print("Running MAILSENTRY+ Comprehensive Test...")
    
    # Test 1: Malicious
    mal_score = run_analysis("MALICIOUS", create_malicious_email())
    if mal_score > 50:
        print("✅ PASS: Malicious email correctly flagged from high risk.")
    else:
        print("❌ FAIL: Malicious email was NOT flagged enough.")

    # Test 2: Benign
    ben_score = run_analysis("BENIGN", create_benign_email())
    if ben_score < 30:
        print("✅ PASS: Benign email correctly identified as low risk.")
    else:
        print("❌ FAIL: Benign email was flagged as risky (False Positive).")

if __name__ == "__main__":
    test_pipeline()
