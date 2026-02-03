# MAILSENTRY+ 🛡️

**Intelligent Malicious Email Detection System**

MAILSENTRY+ analyzes emails using multiple layers of detection:
1.  **Header Analysis**: Checks for spoofing and missing authentication.
2.  **HTML Inspection**: Finds hidden sections (`display:none`) and deceptive links.
3.  **URL Scanning**: Detects IP-based links and dangerous file extensions.
4.  **Semantic Analysis**: Uses NLP to detect Urgency, Fear, and Coercion.

## Setup

1.  Install dependencies:
    ```bash
    pip install -r mail_sentry/requirements.txt
    ```

2.  Run the application:
    ```bash
    streamlit run mail_sentry/app.py
    ```

## Usage

1.  Open the dashboard in your browser.
2.  Upload a `.eml` file.
3.  View the **Risk Score** and detailed analysis report.
