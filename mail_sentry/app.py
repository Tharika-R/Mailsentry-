import streamlit as st
import plotly.graph_objects as go
import pandas as pd
import os
import sys

# Add src to python path so we can import modules
sys.path.append(os.path.join(os.path.dirname(__file__), 'src'))

from analysis.parser import parse_email
from analysis.header import analyze_headers
from analysis.html_scan import analyze_html
from analysis.url_scan import analyze_urls
from analysis.nlp import analyze_semantics
from utils.history import save_scan, load_history

# Set page configuration
st.set_page_config(
    page_title="MAILSENTRY+ | Advanced Threat Detection",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# --- CUSTOM CSS ---
def local_css():
    st.markdown("""
    <style>
        @import url('https://fonts.googleapis.com/css2?family=Orbitron:wght@400;500;700&family=Roboto+Mono:wght@400;700&display=swap');

        /* Global Theme */
        .stApp {
            background-color: #050a14;
            color: #e0e0e0;
            font-family: 'Roboto Mono', monospace;
        }

        /* Headers */
        h1, h2, h3 {
            font-family: 'Orbitron', sans-serif !important;
            letter-spacing: 2px;
            color: #00f2ff !important;
            text-shadow: 0 0 10px rgba(0, 242, 255, 0.3);
        }

        /* Metric Cards */
        div[data-testid="stMetricValue"] {
            font-family: 'Orbitron', sans-serif;
            color: #00f2ff;
            text-shadow: 0 0 15px rgba(0, 242, 255, 0.5);
        }

        /* Custom Cards */
        .scan-card {
            background: rgba(14, 22, 33, 0.8);
            border: 1px solid #1e3a5f;
            border-radius: 8px;
            padding: 20px;
            margin-bottom: 20px;
            box-shadow: 0 4px 6px rgba(0, 0, 0, 0.3);
            border-left: 4px solid #00f2ff;
        }
        .scan-card h4 {
            color: #ffffff;
            font-family: 'Orbitron', sans-serif;
            margin-top: 0;
            border-bottom: 1px solid #1e3a5f;
            padding-bottom: 10px;
            margin-bottom: 15px;
        }

        /* Buttons */
        .stButton>button {
            background: linear-gradient(90deg, #00c6ff 0%, #0072ff 100%);
            color: white;
            border: none;
            border-radius: 4px;
            font-family: 'Orbitron', sans-serif;
            letter-spacing: 1px;
            transition: all 0.3s ease;
        }
        .stButton>button:hover {
            box-shadow: 0 0 20px rgba(0, 114, 255, 0.6);
            transform: translateY(-2px);
        }

        /* Risk Levels */
        .risk-high { border-left-color: #ff0055 !important; }
        .risk-med { border-left-color: #ffaa00 !important; }
        .risk-low { border-left-color: #00ff99 !important; }

        /* Expander */
        .streamlit-expanderHeader {
            background-color: #0e1621;
            border: 1px solid #1e3a5f;
            font-family: 'Roboto Mono', monospace;
        }
        
        /* Sidebar */
        section[data-testid="stSidebar"] {
            background-color: #02040a;
            border-right: 1px solid #1e3a5f;
        }
    </style>
    """, unsafe_allow_html=True)

local_css()

def create_gauge(score):
    color = "#00ff99" if score < 30 else "#ffaa00" if score < 70 else "#ff0055"
    
    fig = go.Figure(go.Indicator(
        mode = "gauge+number",
        value = score,
        domain = {'x': [0, 1], 'y': [0, 1]},
        title = {'text': "THREAT LEVEL", 'font': {'size': 24, 'color': "#e0e0e0", 'family': "Orbitron"}},
        number = {'font': {'color': color, 'family': "Orbitron"}},
        gauge = {
            'axis': {'range': [None, 100], 'tickwidth': 1, 'tickcolor': "#1e3a5f"},
            'bar': {'color': color},
            'bgcolor': "#0e1621",
            'borderwidth': 2,
            'bordercolor': "#1e3a5f",
            'steps': [
                {'range': [0, 30], 'color': 'rgba(0, 255, 153, 0.1)'},
                {'range': [30, 70], 'color': 'rgba(255, 170, 0, 0.1)'},
                {'range': [70, 100], 'color': 'rgba(255, 0, 85, 0.1)'}],
            'threshold': {
                'line': {'color': "white", 'width': 4},
                'thickness': 0.75,
                'value': score}}))
    
    fig.update_layout(
        paper_bgcolor = "rgba(0,0,0,0)",
        font = {'color': "#e0e0e0", 'family': "Roboto Mono"},
        margin=dict(l=20, r=20, t=50, b=20),
        height=300
    )
    return fig

def main():
    st.sidebar.title("🛡️ MAILSENTRY+")
    st.sidebar.markdown("---")
    
    menu = st.sidebar.radio(
        "SYSTEM MODULES",
        ["LIVE SCANNER", "THREAT LOGS", "SYSTEM STATUS"]
    )
    
    st.sidebar.markdown("---")
    st.sidebar.info("v2.1.0 | SECURE CONNECTION ESTABLISHED")

    if menu == "LIVE SCANNER":
        render_dashboard()
    elif menu == "THREAT LOGS":
        st.title("📜 ARCHIVED THREAT LOGS")
        
        df = load_history()
        
        if df.empty:
            st.info("No historical data found in current session.")
        else:
            # Styled Dataframe
            st.markdown(f"### TOTAL SCANS: {len(df)}")
            
            # Custom styling for dataframe
            st.dataframe(
                df,
                use_container_width=True,
                column_config={
                    "Timestamp": st.column_config.TextColumn("Time"),
                    "Risk Score": st.column_config.ProgressColumn(
                        "Risk Score",
                        help="The calculated risk score 0-100",
                        format="%d",
                        min_value=0,
                        max_value=100,
                    ),
                    "Verdict": st.column_config.TextColumn("Verdict"),
                }
            )
            
            csv = df.to_csv(index=False).encode('utf-8')
            st.download_button(
                "📥 DOWNLOAD REPORT (CSV)",
                csv,
                "threat_report.csv",
                "text/csv",
                key='download-csv'
            )
    elif menu == "SYSTEM STATUS":
        st.title("ℹ️ SYSTEM DIAGNOSTICS")
        col1, col2 = st.columns(2)
        with col1:
             st.markdown("""
             <div class="scan-card">
                <h4>CORE MODULES</h4>
                <p>✅ Header Analysis Engine: ONLINE</p>
                <p>✅ HTML Obfuscation Detector: ONLINE</p>
                <p>✅ Malicious URL Scanner: ONLINE</p>
                <p>✅ NLP Semantic Analyzer: ONLINE</p>
             </div>
             """, unsafe_allow_html=True)

def render_dashboard():
    st.title("🚀 ACTIVE EMAIL THREAT SCANNER")
    
    # File Uploader Section
    with st.container():
        uploaded_file = st.file_uploader("DROP EMAIL ARTIFACT (.eml)", type=['eml'])

    if uploaded_file is not None:
        # Layout: 3 Columns (Gauge | Meta Info | Verdict)
        
        # 1. Parsing
        bytes_data = uploaded_file.getvalue()
        email_data = parse_email(bytes_data)
        
        if "error" in email_data:
            st.error(f"❌ PARSING ERROR: {email_data['error']}")
            return

        # 2. Analysis
        header_res = analyze_headers(email_data["headers"])
        html_res = analyze_html(email_data["body_html"])
        url_res = analyze_urls(email_data["body_text"], email_data["body_html"])
        nlp_res = analyze_semantics(email_data["body_text"] + " " + email_data["subject"])
        
        # Score Calculation
        total_score = header_res["score"] + html_res["score"] + url_res["score"] + nlp_res["score"]
        risk_score = min(total_score, 100)
        
        # Classify
        if risk_score > 70:
            classification = "MALICIOUS"
            risk_class = "risk-high"
            status_color = "#ff0055"
        elif risk_score > 30:
            classification = "SUSPICIOUS"
            risk_class = "risk-med"
            status_color = "#ffaa00"
        else:
            classification = "SAFE"
            risk_class = "risk-low"
            status_color = "#00ff99"

        # SAVE TO HISTORY
        save_scan(
            filename=uploaded_file.name,
            sender=email_data['headers'].get('From', 'Unknown'),
            subject=email_data.get('subject', 'Unknown'),
            score=risk_score,
            verdict=classification
        )

        st.markdown("---")

        # --- TOP SECTION: VITAL STATS ---
        col_gauge, col_info = st.columns([1, 2])
        
        with col_gauge:
            st.plotly_chart(create_gauge(risk_score), use_container_width=True)
            
        with col_info:
            st.markdown(f"""
            <div class="scan-card {risk_class}" style="height: 280px; display: flex; flex-direction: column; justify-content: center;">
                <h4 style="font-size: 1.5rem;">SCAN VERDICT: <span style="color: {status_color}">{classification}</span></h4>
                <p><strong>SUBJECT:</strong> {email_data.get('subject', 'Unknown')}</p>
                <p><strong>FROM:</strong> {email_data['headers'].get('From', 'Unknown')}</p>
                <p><strong>TO:</strong> {email_data['headers'].get('To', 'Unknown')}</p>
                <p><strong>DATE:</strong> {email_data['headers'].get('Date', 'Unknown')}</p>
                <p style="margin-top: 10px; font-size: 0.9rem; color: #888;">ANALYSIS ID: {id(email_data)} | TIMESTAMP: {pd.Timestamp.now()}</p>
            </div>
            """, unsafe_allow_html=True)
            
        # --- MIDDLE SECTION: DETAILED METRICS ---
        st.subheader("🔍 DEEP DIVE ANALYSIS")
        
        c1, c2, c3, c4 = st.columns(4)
        
        with c1:
            st.markdown(f"""
            <div class="scan-card">
                <h4>HEADER</h4>
                <h2 style="color: {'#ff0055' if header_res['score'] > 20 else '#00ff99'}">{header_res['score']}</h2>
                <p>{len(header_res['flags'])} Flags</p>
            </div>
            """, unsafe_allow_html=True)
            
        with c2:
             st.markdown(f"""
            <div class="scan-card">
                <h4>HTML</h4>
                <h2 style="color: {'#ff0055' if html_res['score'] > 20 else '#00ff99'}">{html_res['score']}</h2>
                <p>{len(html_res['flags'])} Flags</p>
            </div>
            """, unsafe_allow_html=True)
            
        with c3:
             st.markdown(f"""
            <div class="scan-card">
                <h4>URLS</h4>
                <h2 style="color: {'#ff0055' if url_res['score'] > 20 else '#00ff99'}">{url_res['score']}</h2>
                <p>{len(url_res['flags'])} Flags</p>
            </div>
            """, unsafe_allow_html=True)

        with c4:
             st.markdown(f"""
            <div class="scan-card">
                <h4>NLP</h4>
                <h2 style="color: {'#ff0055' if nlp_res['score'] > 20 else '#00ff99'}">{nlp_res['score']}</h2>
                <p>{len(nlp_res['intents'])} Intents</p>
            </div>
            """, unsafe_allow_html=True)

        # --- BOTTOM SECTION: FLAGS & EVIDENCE ---
        
        row3_1, row3_2 = st.columns([1, 1])
        
        with row3_1:
            st.markdown("### 🚩 DETECTED ANOMALIES")
            all_flags = header_res["flags"] + html_res["flags"] + url_res["flags"] + nlp_res["flags"]
            
            if all_flags:
                for flag in all_flags:
                    st.warning(f"⚠️ {flag}")
            else:
                st.success("No anomalies detected in this layer.")

        with row3_2:
            st.markdown("### 🧠 SEMANTIC ANALYSIS")
            if nlp_res["intents"]:
                for intent in nlp_res["intents"]:
                    st.empty() # Spacer
                    st.info(f"DETECTED INTENT: {intent.upper()}")
            else:
                st.text("Content appears neutral.")

        # --- RAW DATA EXPANDER ---
        with st.expander("📂 VIEW RAW COMPONENT DATA"):
            st.json({
                "headers": header_res,
                "html": html_res,
                "urls": url_res,
                "nlp": nlp_res
            })

if __name__ == "__main__":
    main()
