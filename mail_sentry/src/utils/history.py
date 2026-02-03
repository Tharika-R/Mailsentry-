import pandas as pd
import os
from datetime import datetime

LOG_DIR = os.path.join(os.getcwd(), 'mail_sentry', 'logs')
LOG_FILE = os.path.join(LOG_DIR, 'scan_history.csv')

def ensure_log_dir():
    if not os.path.exists(LOG_DIR):
        os.makedirs(LOG_DIR)

def save_scan(filename, sender, subject, score, verdict):
    ensure_log_dir()
    
    new_entry = {
        'Timestamp': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        'Filename': filename,
        'Sender': sender,
        'Subject': subject,
        'Risk Score': score,
        'Verdict': verdict
    }
    
    df = pd.DataFrame([new_entry])
    
    if not os.path.exists(LOG_FILE):
        df.to_csv(LOG_FILE, index=False)
    else:
        df.to_csv(LOG_FILE, mode='a', header=False, index=False)

def load_history():
    if not os.path.exists(LOG_FILE):
        return pd.DataFrame()
    
    try:
        df = pd.read_csv(LOG_FILE)
        # Sort by Timestamp descending
        df = df.sort_values(by='Timestamp', ascending=False)
        return df
    except Exception as e:
        print(f"Error loading history: {e}")
        return pd.DataFrame()
