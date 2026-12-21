import os
import sqlite3
from collections import Counter
from datetime import datetime
from zoneinfo import ZoneInfo

import numpy as np
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st


# --------------------------------------------------
# PAGE CONFIGURATION
# --------------------------------------------------

st.set_page_config(
    page_title="Mini SIEM | SOC Center",
    page_icon="🛡️",
    layout="wide"
)

TZ = ZoneInfo("Asia/Kolkata")

TEXT = "#F4F7FC"
MUTED = "#9FB4D3"
BLUE = "#2F9BFF"
BORDER = "#1D3A63"

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

SEV_COLORS = {
    "CRITICAL": "#EF4452",
    "HIGH": "#F97316",
    "MEDIUM": "#F5B82E",
    "LOW": "#16B981",
}

# card tint (background start, background end, glow)
SEV_TINTS = {
    "CRITICAL": ("#3a1224", "#1d0e1f", "rgba(239,68,82,.22)"),
    "HIGH": ("#3b1f12", "#1e1214", "rgba(249,115,22,.22)"),
    "MEDIUM": ("#3a2f10", "#1d1a12", "rgba(245,184,46,.20)"),
    "LOW": ("#0c3a33", "#0b1f27", "rgba(22,185,129,.20)"),
}

RISK_POINTS = {"CRITICAL": 50, "HIGH": 20, "MEDIUM": 10, "LOW": 5}


# --------------------------------------------------
# THEME (CSS)
# --------------------------------------------------

st.markdown("""
<style>
:root { color-scheme: dark; }
.stApp { background: radial-gradient(ellipse at 15% 0%, #10305d 0%, #081b36 42%, #050f21 100%); color: #F4F7FC; }
[data-testid="stHeader"] { background: transparent; }
.block-container { max-width: 1750px; padding: 1.2rem 2.2rem 3rem; }
p, label, li { color: #DCE7F5; }

/* ---------- sidebar ---------- */
[data-testid="stSidebar"] { background: linear-gradient(180deg,#0b2349 0%,#071632 100%); border-right: 1px solid #16345e; }
[data-testid="stSidebar"] > div:first-child { padding-top: .5rem; }
[data-testid="stSidebar"] * { color: #DCE9FA; }
.brand-side { text-align: center; padding: 6px 0 18px; }
.brand-side .name { font-size: 26px; font-weight: 800; color: #fff; margin-top: 6px; line-height: 1.1; }
.brand-side .sub { font-size: 15px; color: #9FB4D3; }
[data-testid="stSidebar"] [role="radiogroup"] { gap: 6px; }
[data-testid="stSidebar"] [role="radiogroup"] label { width: 100%; padding: 12px 16px; border-radius: 10px; cursor: pointer; transition: background .15s; }
[data-testid="stSidebar"] [role="radiogroup"] label > div:first-child { display: none; }
[data-testid="stSidebar"] [role="radiogroup"] label > div > div:first-child:not([data-testid]) { display: none; }
[data-testid="stSidebar"] [role="radiogroup"] label:hover { background: rgba(47,155,255,.14); }
[data-testid="stSidebar"] [role="radiogroup"] label:has(input:checked) { background: linear-gradient(135deg,#1a73f0,#1d5fd1); box-shadow: 0 4px 14px rgba(26,115,240,.35); }
[data-testid="stSidebar"] [role="radiogroup"] label p { font-size: 17px; font-weight: 600; color: #fff; }
.side-h { font-size: 12px; letter-spacing: 1.4px; font-weight: 700; color: #6f8bb3; margin: 22px 0 6px; text-transform: uppercase; }
.side-tag { text-align: center; margin-top: 34px; font-size: 16px; color: #E6F0FF; line-height: 1.35; }

/* ---------- header ---------- */
.top { display: flex; justify-content: space-between; align-items: center; gap: 20px; flex-wrap: wrap; margin-bottom: 4px; }
.brand { display: flex; align-items: center; gap: 18px; }
.brand-title { font-size: 40px; font-weight: 800; letter-spacing: .5px; color: #fff; line-height: 1.1; }
.brand-title .bar { color: #fff; font-weight: 300; margin: 0 6px; }
.brand-title .blue { color: #2F9BFF; }
.brand-sub { font-size: 18px; color: #B7C8E2; margin-top: 4px; }
.top-right { display: flex; align-items: center; gap: 28px; }
.live { display: flex; align-items: center; gap: 9px; color: #E6F0FF; font-size: 17px; }
.live-dot { width: 13px; height: 13px; border-radius: 50%; background: #22C55E; box-shadow: 0 0 10px #22C55E; display: inline-block; }
.clock { display: flex; align-items: center; gap: 10px; color: #E6F0FF; font-size: 17px; border-left: 1px solid #28446e; padding-left: 26px; }
.page-h { font-size: 22px; font-weight: 700; color: #EAF3FF; margin: 18px 0 2px; }

/* ---------- severity cards ---------- */
.sev-grid { display: grid; grid-template-columns: repeat(4, minmax(0,1fr)); gap: 18px; margin: 20px 0 22px; }
.sev-card { position: relative; overflow: hidden; border-radius: 14px; padding: 20px 22px; min-height: 122px; border: 1px solid var(--c); background: linear-gradient(135deg, var(--b1), var(--b2)); box-shadow: 0 0 20px var(--glow); display: flex; align-items: center; gap: 18px; }
.sev-card .txt { z-index: 2; }
.sev-card .lbl { font-size: 19px; color: #F1F5FB; font-weight: 600; }
.sev-card .val { font-size: 46px; font-weight: 800; color: #fff; line-height: 1.05; }
.sev-card svg.spark { position: absolute; right: 12px; bottom: 10px; width: 46%; height: 52px; }

/* ---------- panels ---------- */
[class*="st-key-panel_"] { background: linear-gradient(160deg, rgba(16,40,76,.92), rgba(9,27,54,.92)); border: 1px solid #1D3A63; border-radius: 14px; padding: 18px 22px 20px; box-shadow: 0 8px 24px rgba(0,0,0,.25); }
/* Dashboard row 1: make Security Overview and Risk Score exactly equal. */
.st-key-panel_overview,
.st-key-panel_risk {
    height: 370px !important;
    min-height: 370px !important;
    box-sizing: border-box !important;
    overflow: hidden;
}
/* Dashboard row 2: keep all three analysis panels equal as well. */
.st-key-panel_latest,
.st-key-panel_types,
.st-key-panel_mitre {
    height: 440px !important;
    min-height: 440px !important;
    box-sizing: border-box !important;
    overflow: hidden;
    display: flex;
    flex-direction: column;
}
/* Match the chart footprints inside the two top panels. */
.st-key-panel_overview [data-testid="stPlotlyChart"],
.st-key-panel_risk [data-testid="stPlotlyChart"] {
    width: 100%;
}
.feed-h { font-size: 13px; letter-spacing: 1.2px; text-transform: uppercase; color: #6f8bb3; font-weight: 700; margin: 22px 0 6px; }
.lg-t .tmu { flex-shrink: 0; font-weight: 500; color: #9FB4D3; font-size: 14px; }
.cap2 { color: #9FB4D3; font-size: 14px; margin-top: 10px; }
.ptitle { display: flex; align-items: center; gap: 11px; font-size: 20px; font-weight: 700; color: #EAF3FF; padding-bottom: 12px; margin-bottom: 8px; border-bottom: 1px solid #17335a; }
.ptitle-s { font-size: 17px; border-bottom: none; padding-bottom: 0; margin-bottom: 4px; min-width: 0; }
.ptitle-s span { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; }
.ptitle-s svg { flex-shrink: 0; }
[class*="st-key-btn_"] { position: absolute; top: 15px; right: 22px; width: auto !important; z-index: 5; }
[class*="st-key-panel_"] { position: relative; }
.ptitle-link { padding-right: 125px; }
[class*="st-key-btn_"] button { background: none !important; border: none !important; box-shadow: none !important; color: #3DA2FF !important; font-weight: 600; padding: 2px 0 !important; min-height: 0 !important; }
[class*="st-key-btn_"] button, [class*="st-key-btn_"] button p { white-space: nowrap !important; overflow: visible !important; text-overflow: clip !important; width: auto; }
[class*="st-key-btn_"] button:hover { color: #8BC5FF !important; }

/* legend rows */
.lg-row { display: grid; grid-template-columns: 18px 1fr auto auto; align-items: center; gap: 14px; margin: 15px 0; font-size: 17px; color: #E6F0FF; }
.lg-row .dot { width: 18px; height: 18px; border-radius: 50%; display: inline-block; }
.lg-row .n { font-weight: 600; min-width: 34px; text-align: right; }
.lg-row .p { color: #fff; min-width: 70px; }
.lg-s { margin: 9px 0; font-size: 16px; grid-template-columns: 14px 1fr auto; }
.lg-s .dot { width: 14px; height: 14px; }

/* latest alert */
.badge { display: inline-block; padding: 7px 14px; border-radius: 7px; font-weight: 800; font-size: 14px; letter-spacing: .6px; color: #fff; }
.la { margin-top: 14px; }
.la .top2 { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; }
.la .t { font-size: 18px; font-weight: 700; color: #fff; line-height: 1.35; overflow-wrap: anywhere; }
.la .s { font-size: 16px; color: #9FB4D3; margin-top: 8px; }
.la .tm { color: #B7C8E2; font-size: 15px; }
/* attack-type legend: one line per row, long names get an ellipsis */
.lg-t { display: flex; align-items: center; gap: 10px; padding: 7px 0; font-size: 15px; color: #E6F0FF; min-width: 0; border-top: 1px solid #17335a; }
.lg-t:first-child { border-top: none; }
.lg-t .dot { width: 13px; height: 13px; border-radius: 50%; flex-shrink: 0; }
.lg-t .nm { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.lg-t .pc { flex-shrink: 0; font-weight: 700; color: #fff; }

/* mitre */
.mi { display: flex; gap: 22px; align-items: center; margin-top: 14px; }
.mi .tx { flex: 1; }
.mi .tx .a { font-size: 17px; color: #fff; margin-bottom: 8px; }
.mi .tx .a b { font-weight: 700; }
.track { height: 8px; border-radius: 6px; background: #1d3359; overflow: hidden; margin-top: 18px; }
.fill { height: 100%; border-radius: 6px; background: linear-gradient(90deg,#6D4DF2,#8B6BFF); }

/* misc widgets */
div[data-baseweb="select"] > div { background: #0f2547; border: 1px solid #2d4d7c; color: white; }
.stButton > button { background: linear-gradient(135deg,#1677E8,#2454C6); color: white; border: 1px solid #4D9BFF; border-radius: 9px; font-weight: 700; }
[data-testid="stExpander"], [data-testid="stAlert"] { background: #0f2547; border: 1px solid #2B496E; border-radius: 11px; }
[data-testid="stDataFrame"] { border: 1px solid #2B496E; border-radius: 11px; }
h2, h3 { color: #EAF3FF !important; }
hr { border-color: #1D3A63; }

/* dark tables (high specificity + !important so Streamlit's own table styles can't turn them white) */
.dt-wrap { overflow: auto; border: 1px solid #155E6B !important; border-radius: 12px; background: #0a1f2b !important; margin: 6px 0 14px; }
.dt-wrap table.dt { width: 100%; border-collapse: collapse; font-size: 15px; background: transparent !important; color: #E6F0FF !important; border: none !important; }
.dt-wrap table.dt thead, .dt-wrap table.dt tbody, .dt-wrap table.dt tr { background: transparent !important; }
.dt-wrap table.dt th { position: sticky; top: 0; background: #0f4c5c !important; color: #99F6E4 !important; text-align: left; padding: 12px 16px; font-weight: 700; white-space: nowrap; z-index: 1; border: none !important; border-bottom: 1px solid #155E6B !important; }
.dt-wrap table.dt td { background: #0a1f2b !important; padding: 11px 16px; color: #E6F0FF !important; border: none !important; border-top: 1px solid #14424f !important; vertical-align: top; }
.dt-wrap table.dt tbody tr:nth-child(even) td { background: #0c2735 !important; }
.dt-wrap table.dt tbody tr:hover td { background: #12414f !important; }
.sev-pill { display: inline-block; padding: 3px 11px; border-radius: 6px; font-weight: 800; font-size: 13px; letter-spacing: .5px; color: #fff !important; }
/* dropdown lists / popups */
div[data-baseweb="popover"] ul, div[data-baseweb="popover"] li, div[data-baseweb="menu"] { background: #0f2547 !important; color: #F4F7FC !important; }
div[data-baseweb="popover"] li:hover { background: #1d4a82 !important; }
/* about page */
.chip { display: inline-block; padding: 6px 15px; margin: 4px 8px 4px 0; border-radius: 20px; background: #0f4c5c; border: 1px solid #1E7F8F; color: #CCFBF1; font-size: 14px; font-weight: 600; }
.flow { display: flex; align-items: stretch; gap: 10px; flex-wrap: wrap; margin-top: 8px; }
.flow .step { flex: 1; min-width: 150px; background: #0a1f2b; border: 1px solid #155E6B; border-radius: 12px; padding: 14px 16px; }
.flow .step b { color: #fff; display: block; font-size: 16px; margin-bottom: 4px; }
.flow .step span { color: #9FB4D3; font-size: 14px; line-height: 1.4; display: block; }
.flow .arr { align-self: center; color: #2DD4BF; font-size: 24px; font-weight: 700; }
.stat { text-align: center; padding: 6px 0; }
.stat .v { font-size: 34px; font-weight: 800; color: #fff; line-height: 1.1; }
.stat .l { font-size: 14px; color: #9FB4D3; margin-top: 4px; }
.ab-p { color: #DCE7F5; font-size: 16px; line-height: 1.65; margin: 8px 0 0; }
.ab-ul { color: #DCE7F5; font-size: 16px; line-height: 1.75; margin: 8px 0 0; padding-left: 22px; }
/* filter bar + widgets */
.fbar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin: 12px 0 0; font-size: 14px; color: #9FB4D3; }
.fchip { background: #12305a; border: 1px solid #2d4d7c; border-radius: 16px; padding: 3px 12px; color: #cfe6ff; }
.fchip.main { background: #1a73f0; border-color: #4D9BFF; color: #fff; font-weight: 700; }
span[data-baseweb="tag"] { background: #1d5fd1 !important; color: #fff !important; }
[data-testid="stSidebar"] [data-testid="stWidgetLabel"] p { font-size: 14px; font-weight: 600; color: #BFD3F0; }
[data-testid="stSidebar"] input { background: #0f2547 !important; color: #F4F7FC !important; }
@media (max-width: 900px) { .sev-grid { grid-template-columns: repeat(2,minmax(0,1fr)); } .brand-title { font-size: 26px; } }
</style>
""", unsafe_allow_html=True)


# --------------------------------------------------
# SMALL SVG ICONS
# --------------------------------------------------

def warn_icon(color, size=50):
    return (
        f'<svg width="{size}" height="{size}" viewBox="0 0 48 48">'
        f'<path d="M24 5 L45 41 H3 Z" fill="{color}" stroke="{color}" stroke-width="3" stroke-linejoin="round"/>'
        '<rect x="22" y="17" width="4" height="13" rx="1.5" fill="#fff"/>'
        '<circle cx="24" cy="35" r="2.4" fill="#fff"/></svg>'
    )


def shield_check_icon(color, size=50):
    return (
        f'<svg width="{size}" height="{size}" viewBox="0 0 48 48">'
        f'<path d="M24 4 L41 10 V23 C41 33 34 41 24 45 C14 41 7 33 7 23 V10 Z" fill="{color}"/>'
        '<path d="M15 24 L22 31 L34 17" fill="none" stroke="#0b1d38" stroke-width="4" '
        'stroke-linecap="round" stroke-linejoin="round"/></svg>'
    )


ICON_BARS = (
    '<svg width="26" height="26" viewBox="0 0 24 24" fill="#3B8BFF">'
    '<rect x="3" y="12" width="4" height="9" rx="1"/><rect x="10" y="6" width="4" height="15" rx="1"/>'
    '<rect x="17" y="3" width="4" height="18" rx="1"/></svg>'
)
ICON_SHIELD = (
    '<svg width="26" height="26" viewBox="0 0 24 24"><path d="M12 2 L21 5 V12 C21 17 17 21 12 22 '
    'C7 21 3 17 3 12 V5 Z" fill="#3B8BFF"/><path d="M8 12 L11 15 L16.5 9" fill="none" stroke="#0b1d38" '
    'stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>'
)
ICON_BELL = (
    '<svg width="26" height="26" viewBox="0 0 24 24" fill="#EF4452"><path d="M12 2a6 6 0 0 0-6 6v4l-2 3v1h16v-1l-2-3V8a6 6 0 0 0-6-6z"/>'
    '<path d="M10 19a2 2 0 0 0 4 0z"/></svg>'
)
ICON_NODES = (
    '<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="#3B8BFF" stroke-width="1.8">'
    '<circle cx="12" cy="5" r="2.6"/><circle cx="5" cy="18" r="2.6"/><circle cx="19" cy="18" r="2.6"/>'
    '<path d="M12 8 L6 16 M12 8 L18 16 M8 18 H16"/></svg>'
)
ICON_CLOCK = (
    '<svg width="30" height="30" viewBox="0 0 24 24" fill="none" stroke="#9FB4D3" stroke-width="1.8">'
    '<circle cx="12" cy="12" r="9"/><path d="M12 7 V12 L15.5 14" stroke-linecap="round"/></svg>'
)
LOGO_BIG = (
    '<svg width="64" height="72" viewBox="0 0 48 54"><path d="M24 2 L44 9 V27 C44 39 35 48 24 52 '
    'C13 48 4 39 4 27 V9 Z" fill="#0f2f63" stroke="#2F9BFF" stroke-width="3"/>'
    '<polygon points="24,14 27.5,22 36,22.8 29.7,28.4 31.6,36.8 24,32.4 16.4,36.8 18.3,28.4 12,22.8 20.5,22" '
    'fill="#2F9BFF"/></svg>'
)
LOGO_SMALL = LOGO_BIG.replace('width="64" height="72"', 'width="58" height="64"')
LOCK_SHIELD = (
    '<svg width="84" height="94" viewBox="0 0 48 54"><path d="M24 2 L44 9 V27 C44 39 35 48 24 52 '
    'C13 48 4 39 4 27 V9 Z" fill="#241a5c" stroke="#7C5CFF" stroke-width="3"/>'
    '<rect x="16" y="23" width="16" height="13" rx="2.5" fill="#8B6BFF"/>'
    '<path d="M19 23 V19 a5 5 0 0 1 10 0 V23" fill="none" stroke="#8B6BFF" stroke-width="3"/></svg>'
)


def sparkline(values, color, uid):
    vals = [float(v) for v in values]
    if len(vals) < 2:
        vals = [0.0, 0.0]
    w, h = 200, 50
    mx = max(vals) or 1.0
    n = len(vals)
    pts = [
        (i / (n - 1) * w, h - 5 - (v / mx) * (h - 12))
        for i, v in enumerate(vals)
    ]
    line = " ".join(f"{x:.1f},{y:.1f}" for x, y in pts)
    area = f"0,{h} {line} {w},{h}"
    return (
        f'<svg class="spark" viewBox="0 0 {w} {h}" preserveAspectRatio="none">'
        f'<defs><linearGradient id="g{uid}" x1="0" y1="0" x2="0" y2="1">'
        f'<stop offset="0%" stop-color="{color}" stop-opacity=".35"/>'
        f'<stop offset="100%" stop-color="{color}" stop-opacity="0"/></linearGradient></defs>'
        f'<polygon points="{area}" fill="url(#g{uid})"/>'
        f'<polyline points="{line}" fill="none" stroke="{color}" stroke-width="2.5" '
        'stroke-linejoin="round" stroke-linecap="round" vector-effect="non-scaling-stroke"/></svg>'
    )


# --------------------------------------------------
# REFERENCE DATA (explanations + MITRE ATT&CK)
# --------------------------------------------------

HELP = {
    "Brute force": {
        "what": "Multiple incorrect password attempts were detected from the same IP address.",
        "impact": "An attacker may gain unauthorized access to a user account.",
        "action": "Investigate the source IP, review authentication logs and check for suspicious login activity.",
        "prevention": "Enable multi-factor authentication (MFA), strong passwords and account lockout policies.",
    },
    "Login after failures": {
        "what": "A successful login occurred after repeated failed login attempts.",
        "impact": "The user account may have been compromised.",
        "action": "Verify the login with the account owner and investigate the source IP.",
        "prevention": "Enable MFA, monitor unusual login activity and reset compromised credentials.",
    },
    "SQL injection": {
        "what": "Suspicious SQL injection patterns were detected in web requests.",
        "impact": "Sensitive database information may be exposed, modified or deleted.",
        "action": "Inspect web server logs, investigate suspicious requests and check database activity.",
        "prevention": "Use parameterized SQL queries, validate user inputs and apply secure database permissions.",
    },
}

MITRE_MAPPING = {
    "Brute force": {
        "id": "T1110", "technique": "Brute Force", "tactic": "Credential Access",
        "description": "Repeated password attempts to gain unauthorized access to an account.",
    },
    "Login after failures": {
        "id": "T1078", "technique": "Valid Accounts", "tactic": "Initial Access",
        "description": "A successful login after repeated failures may indicate misuse of valid credentials.",
    },
    "Multiple failed login attempts": {
        "id": "T1110", "technique": "Brute Force", "tactic": "Credential Access",
        "description": "Repeated failed authentication attempts may indicate password guessing or brute force activity.",
    },
    "SQL injection": {
        "id": "T1190", "technique": "Exploit Public-Facing Application", "tactic": "Initial Access",
        "description": "Suspicious SQL input may exploit a vulnerable web application to access a database.",
    },
    "Port scan": {
        "id": "T1046", "technique": "Network Service Discovery", "tactic": "Discovery",
        "description": "Probing hosts for open ports and services to map the attack surface.",
    },
    "Suspicious login": {
        "id": "T1078", "technique": "Valid Accounts", "tactic": "Initial Access",
        "description": "Use of valid credentials from an unusual source to gain access.",
    },
    # Additional mappings are counted only when matching alerts exist in the database.
    "ICMP Echo": {
        "id": "T1018", "technique": "Remote System Discovery", "tactic": "Discovery",
        "description": "ICMP echo activity can indicate host discovery or network probing.",
    },
    "DNS query": {
        "id": "T1071.004", "technique": "DNS", "tactic": "Command and Control",
        "description": "DNS traffic can be used as an application-layer communication channel.",
    },
    "Web scan": {
        "id": "T1595", "technique": "Active Scanning", "tactic": "Reconnaissance",
        "description": "Repeated probing of web-facing services can indicate active scanning.",
    },
}


def mitre_for(rule):
    text = str(rule).lower()
    # Match the actual rule names present in this SIEM database.
    if "suricata" in text and "icmp echo request" in text:
        return "ICMP Echo", MITRE_MAPPING["ICMP Echo"]
    for name, details in MITRE_MAPPING.items():
        if text.startswith(name.lower()):
            return name, details
    return None, None


# --------------------------------------------------
# DATA
# --------------------------------------------------

def load_data():
    selected_db = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "siem.db"
    )

    if not os.path.exists(selected_db):
        st.error(f"Database not found: {selected_db}")
        return None, selected_db

    try:
        with sqlite3.connect(f"file:{selected_db}?mode=ro", uri=True) as db:
            data = pd.read_sql("SELECT * FROM alerts ORDER BY time DESC", db)
    except Exception as e:
        st.error(f"Database error: {e}")
        return None, selected_db

    if data.empty:
        st.info("No alerts found in siem.db.")
        return None, selected_db

    data["ip"] = data["ip"].fillna("").astype(str).str.strip()
    data["severity"] = data["severity"].fillna("").astype(str).str.strip().str.upper()
    data["rule"] = data["rule"].fillna("").astype(str).str.strip()

    data["time_parsed"] = pd.to_datetime(
        data["time"], format="mixed", errors="coerce", utc=True
    ).dt.tz_convert("Asia/Kolkata")

    # newest first, by the parsed time (not the raw text)
    data = data.sort_values("time_parsed", ascending=False, na_position="last")
    data = data.reset_index(drop=True)

    return data, selected_db


def severity_series(df, sev, bins=12):
    t = df["time_parsed"].dropna()
    if t.empty:
        return [0] * bins
    lo, hi = t.min(), t.max()
    span = (hi - lo).total_seconds()
    sub = df.loc[df["severity"] == sev, "time_parsed"].dropna()
    if span <= 0:
        return [0] * (bins - 1) + [len(sub)]
    secs = (sub - lo).dt.total_seconds().to_numpy()
    counts, _ = np.histogram(secs, bins=bins, range=(0, span))
    return counts.tolist()


def risk_scores(df):
    with_ip = df[df["ip"] != ""].copy()
    with_ip["risk_points"] = with_ip["severity"].map(RISK_POINTS).fillna(0)
    return (
        with_ip.groupby("ip")["risk_points"]
        .sum()
        .clip(upper=100)
        .sort_values(ascending=False)
        .rename("Risk Score")
    )


def go_to(page):
    st.session_state["nav"] = page


TIME_OPTIONS = ["All time", "Last 1 hour", "Last 6 hours", "Last 24 hours", "Last 7 days", "Custom range"]
TIME_DELTAS = {
    "Last 1 hour": pd.Timedelta(hours=1),
    "Last 6 hours": pd.Timedelta(hours=6),
    "Last 24 hours": pd.Timedelta(hours=24),
    "Last 7 days": pd.Timedelta(days=7),
}


def reset_filters():
    st.session_state["severity_filter"] = []
    st.session_state["type_filter"] = []
    st.session_state["ip_filter"] = []
    st.session_state["time_filter"] = "All time"
    st.session_state["search_filter"] = ""
    st.session_state.pop("date_filter", None)


def apply_filters(data, sev, types, ips, time_choice, dates, query):
    df = data
    if sev:
        df = df[df["severity"].isin(sev)]
    if types:
        df = df[df["rule"].isin(types)]
    if ips:
        df = df[df["ip"].isin(ips)]

    if time_choice in TIME_DELTAS:
        newest = data["time_parsed"].max()
        if pd.notna(newest):
            df = df[df["time_parsed"] >= newest - TIME_DELTAS[time_choice]]
    elif time_choice == "Custom range" and dates and len(dates) == 2:
        start = pd.Timestamp(dates[0]).tz_localize("Asia/Kolkata")
        end = pd.Timestamp(dates[1]).tz_localize("Asia/Kolkata") + pd.Timedelta(days=1)
        df = df[(df["time_parsed"] >= start) & (df["time_parsed"] < end)]

    q = query.strip().lower()
    if q:
        text = df[["time", "ip", "severity", "rule"]].astype(str)
        mask = text.apply(lambda c: c.str.lower().str.contains(q, regex=False)).any(axis=1)
        df = df[mask]
    return df


# --------------------------------------------------
# CHART HELPERS
# --------------------------------------------------

def style_chart(fig, height=400):
    fig.update_layout(
        template="plotly_dark", height=height,
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="Arial", color=TEXT, size=12),
        title_font=dict(color="#5EEAD4", size=18),
        legend=dict(font=dict(color=TEXT)),
        margin=dict(l=35, r=25, t=65, b=45),
    )
    fig.update_xaxes(color=TEXT, gridcolor="#14424f", zerolinecolor="#14424f")
    fig.update_yaxes(color=TEXT, gridcolor="#14424f", zerolinecolor="#14424f")
    return fig


def donut(labels, values, colors, height, center_value=None, center_label=None):
    fig = go.Figure(go.Pie(
        labels=labels, values=values, hole=0.68, sort=False,
        direction="clockwise", textinfo="none",
        marker=dict(colors=colors, line=dict(color="#0b1d38", width=3)),
        hovertemplate="%{label}: %{value} (%{percent})<extra></extra>",
    ))
    annotations = []
    if center_value is not None:
        annotations.append(dict(
            text=(
                f"<span style='font-size:34px'><b>{center_value}</b></span>"
                f"<br><span style='font-size:15px'>{center_label}</span>"
            ),
            x=0.5, y=0.5, showarrow=False, font=dict(color="#fff"),
        ))
    fig.update_layout(
        showlegend=False, height=height,
        margin=dict(l=0, r=0, t=0, b=0),
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        annotations=annotations,
    )
    return fig



def dark_table(df, height=460, sev_col=None, max_rows=1000):
    """Dark HTML table (st.dataframe draws on a canvas and ignores our CSS)."""
    from html import escape

    shown = df.head(max_rows)
    head = "".join(f"<th>{escape(str(c))}</th>" for c in shown.columns)
    body = ""
    for _, row in shown.iterrows():
        cells = ""
        for col in shown.columns:
            v = row[col]
            text = "" if pd.isna(v) else escape(str(v))
            if col == sev_col and text:
                color = SEV_COLORS.get(text.upper(), "#64748B")
                text = f'<span class="sev-pill" style="background:{color}">{text}</span>'
            cells += f"<td>{text}</td>"
        body += f"<tr>{cells}</tr>"
    st.markdown(
        f'<div class="dt-wrap" style="max-height:{height}px"><table class="dt">'
        f"<thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>",
        unsafe_allow_html=True,
    )
    if len(df) > max_rows:
        st.caption(f"Showing first {max_rows} of {len(df)} rows.")


def panel_title(icon, title, small=False, link=False):
    cls = "ptitle ptitle-s" if small else "ptitle"
    if link:
        cls += " ptitle-link"
    return f'<div class="{cls}">{icon}<span>{title}</span></div>'


def pct(n, total):
    return f"{(n / total * 100):.1f}%" if total else "0.0%"


# --------------------------------------------------
# PAGES
# --------------------------------------------------

def render_header():
    st.markdown(
        '<div class="top"><div class="brand">' + LOGO_BIG +
        '<div><div class="brand-title">MINI SIEM <span class="bar">|</span> '
        '<span class="blue">SECURITY OPERATIONS CENTER</span></div>'
        '<div class="brand-sub">Advanced Security Monitoring | Threat Detection | '
        'Incident Investigation</div></div></div>'
        '<div class="top-right"><div class="live"><span class="live-dot"></span>Live Monitoring</div></div></div>',
        unsafe_allow_html=True,
    )


def page_dashboard(filtered):
    total = len(filtered)
    counts = {s: int((filtered["severity"] == s).sum()) for s in SEVERITIES}

    # ---- severity cards -------------------------------------------------
    labels = {"CRITICAL": "Critical Alerts", "HIGH": "High Alerts",
              "MEDIUM": "Medium Alerts", "LOW": "Low Alerts"}
    cards = ""
    for i, s in enumerate(SEVERITIES):
        c = SEV_COLORS[s]
        b1, b2, glow = SEV_TINTS[s]
        icon = shield_check_icon(c) if s == "LOW" else warn_icon(c)
        spark = sparkline(severity_series(filtered, s), c, i)
        cards += (
            f'<div class="sev-card" style="--c:{c};--b1:{b1};--b2:{b2};--glow:{glow}">'
            f'{icon}<div class="txt"><div class="lbl">{labels[s]}</div>'
            f'<div class="val">{counts[s]}</div></div>{spark}</div>'
        )
    st.markdown(f'<div class="sev-grid">{cards}</div>', unsafe_allow_html=True)

    # ---- row 1: overview + risk ----------------------------------------
    left, right = st.columns(2, gap="medium")

    with left:
        with st.container(key="panel_overview"):
            st.markdown(panel_title(ICON_BARS, "Security Overview"), unsafe_allow_html=True)
            c1, c2 = st.columns([1, 1.05])
            with c1:
                fig = donut(
                    [s.title() for s in SEVERITIES],
                    [counts[s] for s in SEVERITIES],
                    [SEV_COLORS[s] for s in SEVERITIES],
                    250, total, "Total Alerts",
                )
                st.plotly_chart(fig, width="stretch", config={"displayModeBar": False})
            with c2:
                rows = ""
                for s in SEVERITIES:
                    rows += (
                        f'<div class="lg-row"><span class="dot" style="background:{SEV_COLORS[s]}"></span>'
                        f'<span>{s.title()}</span><span class="n">{counts[s]}</span>'
                        f'<span class="p">({pct(counts[s], total)})</span></div>'
                    )
                st.markdown(f'<div style="margin-top:14px">{rows}</div>', unsafe_allow_html=True)

    with right:
        with st.container(key="panel_risk"):
            st.markdown(panel_title(ICON_SHIELD, "Risk Score for Each IP"), unsafe_allow_html=True)
            risk = risk_scores(filtered).head(5)
            if risk.empty:
                st.info("No attacker IP information available.")
            else:
                fig = go.Figure(go.Bar(
                    x=risk.values, y=risk.index.tolist(), orientation="h",
                    text=[int(v) for v in risk.values], textposition="outside",
                    textfont=dict(color="#fff", size=15),
                    marker=dict(color="#2F8CFF"),
                    hovertemplate="%{y}: %{x}<extra></extra>",
                ))
                fig.update_layout(
                    height=270, margin=dict(l=0, r=20, t=5, b=0),
                    paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                    font=dict(color="#DCE7F5", size=14), bargap=0.45,
                    xaxis=dict(range=[0, 108], tickvals=[0, 20, 40, 60, 80, 100],
                               gridcolor="#1d3a63", zeroline=False,
                               title=dict(text="Risk Score", font=dict(color=MUTED))),
                    yaxis=dict(autorange="reversed", type="category"),
                )
                st.plotly_chart(fig, width="stretch", config={"displayModeBar": False})

    # ---- row 2: latest alert / attack types / MITRE ---------------------
    a, b, c = st.columns([1.25, 1.25, 1.25], gap="medium")

    
    with a:
        with st.container(key="panel_latest"):
            st.markdown(panel_title(ICON_BELL, "Latest Security Alert", True, True), unsafe_allow_html=True)
            st.button("View All →", key="btn_va", on_click=go_to, args=("Alerts",))
            latest = filtered.iloc[0]
            sev = latest["severity"]
            color = SEV_COLORS.get(sev, "#64748B")
            tm = (latest["time_parsed"].strftime("%H:%M:%S") + " IST"
                  if pd.notna(latest["time_parsed"]) else str(latest["time"]))
            st.markdown(
                '<div class="la"><div class="top2">'
                f'<span class="badge" style="background:{color}">{sev or "N/A"}</span>'
                f'<span class="tm">{tm}</span></div>'
                f'<div class="t">{latest["rule"] or "Unknown"}</div>'
                f'<div class="s">From {latest["ip"] or "Unknown"}</div></div>',
                unsafe_allow_html=True,
            )

            # Show up to three previous alerts with duplicate rule/IP pairs removed.
            feed = ""
            previous = filtered.iloc[1:].copy()
            if not previous.empty:
                previous["_rule_key"] = previous["rule"].fillna("Unknown").astype(str).str.strip().str.lower()
                previous["_ip_key"] = previous["ip"].fillna("Unknown").astype(str).str.strip()
                previous = previous.drop_duplicates(subset=["_rule_key", "_ip_key"], keep="first").head(3)
            for _, r in previous.iterrows():
                nm = str(r["rule"] or "Unknown").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
                t = r["time_parsed"].strftime("%H:%M") if pd.notna(r["time_parsed"]) else ""
                dot_color = SEV_COLORS.get(r["severity"], "#64748B")
                feed += (
                    f'<div class="lg-t"><span class="dot" style="background:{dot_color}"></span>'
                    f'<span class="nm" title="{nm}">{nm}</span><span class="tmu">{t}</span></div>'
                )
            if feed:
                st.markdown(f'<div class="feed-h">Previous alerts</div>{feed}', unsafe_allow_html=True)

    with b:
        with st.container(key="panel_types"):
            st.markdown(
                panel_title(ICON_BARS, "Top Attack Types", True),
                unsafe_allow_html=True
            )

            rc = filtered["rule"].replace("", "Unknown").value_counts()
            top = rc.head(3)
            others = int(rc.iloc[3:].sum())

            names = top.index.tolist()
            vals = top.values.tolist()

            if others:
                names.append("Others")
                vals.append(others)

            palette = ["#3B82F6", "#F97316", "#22C55E", "#8B5CF6"]

            fig = donut(names, vals, palette[:len(names)], 165)

            fig.update_layout(
                height=180,
                margin=dict(l=5, r=5, t=5, b=5),
                showlegend=False
            )

            st.plotly_chart(
                fig,
                width="stretch",
                config={"displayModeBar": False}
            )

            rows = ""
            for i, (n, v) in enumerate(zip(names, vals)):
                raw_name = str(n)
                lower_name = raw_name.lower()
                if "sql injection" in lower_name:
                    display_name = "SQL Injection"
                elif "icmp echo" in lower_name:
                    display_name = "ICMP Echo"
                elif "brute force" in lower_name:
                    display_name = "Brute Force"
                elif "port scan" in lower_name:
                    display_name = "Port Scan"
                elif "others" in lower_name:
                    display_name = "Others"
                else:
                    display_name = raw_name.split(":", 1)[-1].strip() if ":" in raw_name else raw_name
                    display_name = display_name.split(" (", 1)[0].strip()
                safe_name = display_name.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
                rows += (
                    f'<div class="lg-t"><span class="dot" style="background:{palette[i]}"></span>'
                    f'<span class="nm" title="{safe_name}">{safe_name}</span>'
                    f'<span class="pc">{pct(v, total)}</span></div>'
                )

            st.markdown(
                f'<div style="margin-top:4px;">{rows}</div>',
                unsafe_allow_html=True
            )

    with c:
        with st.container(key="panel_mitre"):
            st.markdown(panel_title(ICON_NODES, "MITRE ATT&CK Mapping", True, True), unsafe_allow_html=True)
            st.button("View Details →", key="btn_vd", on_click=go_to, args=("Reports",))

            techs = Counter()
            for rule in filtered["rule"]:
                _, m = mitre_for(rule)
                if m:
                    techs[(m["tactic"], m["id"], m["technique"])] += 1

            if techs:
                ranked = techs.most_common(4)
                (tactic, tid, tname), n = ranked[0]
                share = n / total * 100
                body = (
                    f'<div class="tx"><div class="a">Tactic: <b>{tactic}</b></div>'
                    f'<div class="a">Technique: <b>{tid}</b> · {tname}</div>'
                    f'<div class="track"><div class="fill" style="width:{share:.0f}%"></div></div>'
                    f'<div class="cap2">{n} of {total} alerts ({share:.0f}%)</div></div>'
                )
            else:
                ranked = []
                body = '<div class="tx"><div class="a">No mapped techniques for the selected alerts.</div></div>'

            st.markdown(f'<div class="mi">{LOCK_SHIELD}{body}</div>', unsafe_allow_html=True)

            if len(ranked) > 1:
                dots = ["#8B6BFF", "#3B82F6", "#22C55E"]
                rows = ""
                for i, ((tc, ti, tn), cnt) in enumerate(ranked[1:]):
                    label = f"{ti} · {tn}".replace("&", "&amp;")
                    rows += (
                        f'<div class="lg-t"><span class="dot" style="background:{dots[i % 3]}"></span>'
                        f'<span class="nm" title="{label} ({tc})">{label}</span>'
                        f'<span class="tmu">{cnt}</span></div>'
                    )
                st.markdown(f'<div class="feed-h">Other techniques</div>{rows}', unsafe_allow_html=True)


def page_alerts(filtered, data):
    st.markdown('<div class="page-h">🚨 Security Alerts</div>', unsafe_allow_html=True)

    critical_total = int((filtered["severity"] == "CRITICAL").sum())
    high_total = int((filtered["severity"] == "HIGH").sum())

    if critical_total > 0:
        st.error(f"🚨 CRITICAL SECURITY STATUS: {critical_total} critical threats detected!")
    elif high_total > 0:
        st.warning(f"⚠️ HIGH SECURITY STATUS: {high_total} high-risk alerts detected!")
    else:
        st.success("✅ NORMAL SECURITY STATUS: No critical or high alerts detected.")

    st.caption(
        f"Matching alerts: {len(filtered)} / {len(data)}  |  "
        f"Unique attacking IPs: {filtered.loc[filtered['ip'] != '', 'ip'].nunique()}"
    )

    display_data = filtered.drop(columns=["time_parsed"], errors="ignore")
    dark_table(display_data, height=560, sev_col="severity")


def page_analytics(filtered):
    st.markdown('<div class="page-h">📊 Analytics</div>', unsafe_allow_html=True)

    
    st.subheader("Attack Timeline")
    timeline = filtered.dropna(subset=["time_parsed"]).copy()
    if not timeline.empty:
        timeline["Attack Date"] = timeline["time_parsed"].dt.strftime("%d %b %Y")
        daily = timeline.groupby("Attack Date").size().reset_index(name="Number of Alerts")
        daily["_s"] = pd.to_datetime(daily["Attack Date"], format="%d %b %Y")
        daily = daily.sort_values("_s").drop(columns=["_s"])
        fig = px.bar(daily, x="Attack Date", y="Number of Alerts",
                     title="Daily Attack Timeline", text="Number of Alerts",
                     color_discrete_sequence=["#14B8A6"])
        fig.update_traces(textposition="outside", textfont_color=TEXT)
        st.plotly_chart(style_chart(fig, 400), width="stretch")
        st.caption(f"Valid timestamps: {len(timeline)} / {len(filtered)}")
        dark_table(daily, height=300)
    else:
        st.warning("No valid timestamps available.")
        st.write("Database timestamp values:", filtered["time"].tolist())

    st.subheader("Alerts by Attack Type")

    attack_counts = (
        filtered["rule"].value_counts()
        .rename_axis("Attack Type").reset_index(name="Number of Alerts")
    )

    fig = px.bar(
        attack_counts,
        x="Number of Alerts",
        y="Attack Type",
        orientation="h",
        title="Security Alerts by Attack Type",
        text="Number of Alerts",
        color="Attack Type",
        color_discrete_sequence=[
            "#14B8A6", "#22D3EE", "#A78BFA", "#F59E0B", "#F472B6"
        ]
    )

    fig.update_traces(
        textposition="outside",
        textfont_color=TEXT,
        cliponaxis=False
    )

    fig.update_layout(
        height=max(400, len(attack_counts) * 65 + 100),
        margin=dict(l=180, r=40, t=60, b=40),
        yaxis=dict(
            autorange="reversed",
            automargin=True,
            tickangle=0
        ),
        xaxis=dict(
            title="Number of Alerts",
            automargin=True
        ),
        showlegend=False
    )

    st.plotly_chart(
        style_chart(fig, max(400, len(attack_counts) * 65 + 100)),
        width="stretch"
    )
    st.subheader("Top 5 Attacking IPs")
    top_ips = filtered.loc[filtered["ip"] != "", "ip"].value_counts().head(5)
    if not top_ips.empty:
        top_df = top_ips.reset_index()
        top_df.columns = ["Attacker IP", "Number of Alerts"]
        dark_table(top_df, height=300)
        fig = px.bar(top_df, x="Number of Alerts", y="Attacker IP", orientation="h",
                     text="Number of Alerts", title="Top 5 Attacking IP Addresses",
                     color_discrete_sequence=["#22D3EE"])
        fig.update_traces(textposition="outside", textfont_color=TEXT)
        st.plotly_chart(style_chart(fig, 350), width="stretch")
    else:
        st.info("No attacker IPs available.")


def page_reports(filtered):
    st.markdown('<div class="page-h">📋 Reports</div>', unsafe_allow_html=True)

    st.subheader("MITRE ATT&CK Mapping")
    rows = []
    for rule in filtered["rule"].unique():
        name, m = mitre_for(rule)
        if m:
            rows.append({
                "Detected Attack": name, "Technique ID": m["id"],
                "Technique Name": m["technique"], "MITRE Tactic": m["tactic"],
                "Description": m["description"],
            })
    if rows:
        dark_table(pd.DataFrame(rows).drop_duplicates(), height=360)
    else:
        st.info("No MITRE ATT&CK techniques found for the selected alerts.")

    st.subheader("What Happened and What to Do")
    shown = set()
    for rule in filtered["rule"].unique():
        for name, d in HELP.items():
            if rule.lower().startswith(name.lower()) and name not in shown:
                with st.expander(f"🔎 {name}", expanded=True):
                    st.markdown(f"**What happened?** {d['what']}")
                    st.markdown(f"**Possible Impact:** {d['impact']}")
                    st.markdown(f"**Recommended Action:** {d['action']}")
                    st.markdown(f"**Prevention:** {d['prevention']}")
                shown.add(name)

    st.subheader("Export")
    st.download_button(
        "⬇️ Download filtered alerts (CSV)",
        filtered.drop(columns=["time_parsed"], errors="ignore").to_csv(index=False),
        file_name="siem_alerts.csv", mime="text/csv",
    )


def page_about(data):
    st.markdown('<div class="page-h">ℹ️ About Mini SIEM</div>', unsafe_allow_html=True)

    # ---- overview -------------------------------------------------------
    with st.container(key="panel_about_overview"):
        st.markdown(panel_title(ICON_SHIELD, "Project Overview"), unsafe_allow_html=True)
        st.markdown(
            '<p class="ab-p"><b>Mini SIEM</b> is a lightweight Security Information and Event '
            'Management system built as a small Security Operations Center (SOC). It uses '
            '<b>Suricata</b> as the network intrusion detection engine, stores the security alerts '
            'in a SQLite database, scores the risk of every attacking IP address, '
            'maps each detection to the <b>MITRE ATT&amp;CK</b> framework, and presents everything '
            'on a live dashboard so an analyst can see what is happening and what to do next.</p>',
            unsafe_allow_html=True,
        )

        times = data["time_parsed"].dropna()
        first = times.min().strftime("%d %b %Y, %H:%M") if not times.empty else "N/A"
        last = times.max().strftime("%d %b %Y, %H:%M") if not times.empty else "N/A"
        stats = [
            (len(data), "Total alerts stored"),
            (data.loc[data["ip"] != "", "ip"].nunique(), "Unique attacker IPs"),
            (data["rule"].nunique(), "Detection rules triggered"),
            (first, "First alert (IST)"),
            (last, "Latest alert (IST)"),
        ]
        cols = st.columns(len(stats))
        for col, (v, l) in zip(cols, stats):
            size = "22px" if isinstance(v, str) else "34px"
            col.markdown(
                f'<div class="stat"><div class="v" style="font-size:{size}">{v}</div>'
                f'<div class="l">{l}</div></div>',
                unsafe_allow_html=True,
            )

    # ---- how it works ---------------------------------------------------
    with st.container(key="panel_about_flow"):
        st.markdown(panel_title(ICON_NODES, "How It Works"), unsafe_allow_html=True)
        st.markdown(
            '<div class="flow">'
            '<div class="step"><b>1. Collect</b><span>Suricata inspects network traffic and records security events and logs.</span></div>'
            '<div class="arr">→</div>'
            '<div class="step"><b>2. Detect</b><span>Suricata signatures and detection rules flag suspicious patterns such as brute force attempts.</span></div>'
            '<div class="arr">→</div>'
            '<div class="step"><b>3. Store</b><span>Each alert (time, IP, severity, rule) is saved in <code>siem.db</code>.</span></div>'
            '<div class="arr">→</div>'
            '<div class="step"><b>4. Analyse</b><span>Alerts are scored by risk and mapped to MITRE ATT&amp;CK techniques.</span></div>'
            '<div class="arr">→</div>'
            '<div class="step"><b>5. Respond</b><span>The dashboard shows what happened, the impact and the recommended action.</span></div>'
            '</div>',
            unsafe_allow_html=True,
        )

    # ---- features + pages ----------------------------------------------
    left, right = st.columns(2, gap="medium")
    with left:
        with st.container(key="panel_about_features"):
            st.markdown(panel_title(ICON_BARS, "Key Features", True), unsafe_allow_html=True)
            st.markdown(
                '<ul class="ab-ul">'
                '<li>Real-time style monitoring with severity cards and trend lines</li>'
                '<li>Four severity levels: Critical, High, Medium and Low</li>'
                '<li>Risk score (0 to 100) for every attacking IP address</li>'
                '<li>MITRE ATT&amp;CK tactic and technique mapping</li>'
                '<li>Plain-language explanation, impact and prevention for each attack</li>'
                '<li>Filters by severity, attack type, attacker IP, time range and search across all pages</li>'
                '<li>Attack timeline, attack-type and top-IP analytics</li>'
                '<li>One-click CSV export of the filtered alerts</li>'
                '</ul>',
                unsafe_allow_html=True,
            )
    with right:
        with st.container(key="panel_about_pages"):
            st.markdown(panel_title(ICON_SHIELD, "Using the Dashboard", True), unsafe_allow_html=True)
            st.markdown(
                '<ul class="ab-ul">'
                '<li><b>Dashboard</b> – the overall security picture at a glance</li>'
                '<li><b>Alerts</b> – every alert in a colour-coded table</li>'
                '<li><b>Reports</b> – MITRE mapping, explanations and CSV download</li>'
                '<li><b>Analytics</b> – timeline, attack types and top attacking IPs</li>'
                '<li>Use the <b>Filters</b> in the sidebar to narrow the alerts, '
                '<b>Reset filters</b> to clear them and <b>Refresh</b> to reload the latest alerts</li>'
                '</ul>',
                unsafe_allow_html=True,
            )

    # ---- risk scoring + severity levels --------------------------------
    left, right = st.columns(2, gap="medium")
    with left:
        with st.container(key="panel_about_risk"):
            st.markdown(panel_title(ICON_SHIELD, "How Risk Scores Work", True), unsafe_allow_html=True)
            st.markdown(
                '<p class="ab-p">Every alert adds points to the IP address that caused it. '
                'The points are added together and capped at 100.</p>',
                unsafe_allow_html=True,
            )
            dark_table(
                pd.DataFrame({
                    "Severity": list(RISK_POINTS),
                    "Points per alert": list(RISK_POINTS.values()),
                }),
                height=230, sev_col="Severity",
            )
    with right:
        with st.container(key="panel_about_mitre"):
            st.markdown(panel_title(ICON_NODES, "Detections and MITRE ATT&CK", True), unsafe_allow_html=True)
            dark_table(
                pd.DataFrame([
                    {"Detection": name, "Technique": m["id"], "Tactic": m["tactic"]}
                    for name, m in MITRE_MAPPING.items()
                ]),
                height=260,
            )

    # ---- tech stack + limits -------------------------------------------
    with st.container(key="panel_about_tech"):
        st.markdown(panel_title(ICON_BARS, "Technology Stack", True), unsafe_allow_html=True)
        st.markdown(
            "".join(f'<span class="chip">{t}</span>' for t in
                    ["Suricata (IDS)", "Python", "Streamlit", "SQLite", "Pandas", "NumPy", "Plotly", "MITRE ATT&amp;CK"]),
            unsafe_allow_html=True,
        )
        st.markdown(
            '<p class="ab-p"><b>Good to know:</b> Mini SIEM is a learning and demonstration project. '
            'It analyses the alerts stored in its own database and is not a replacement for a '
            'production SIEM. Possible next steps include email or Telegram notifications, '
            'automatic IP blocking, threat-intelligence lookups and more detection rules.</p>',
            unsafe_allow_html=True,
        )


# --------------------------------------------------
# MAIN
# --------------------------------------------------

NAV_ICONS = {
    "Dashboard": "🏠", "Alerts": "🔔", "Reports": "📄",
    "Analytics": "📊", "About": "ℹ️",
}


def main():
    with st.sidebar:
        st.markdown(
            f'<div class="brand-side">{LOGO_SMALL}<div class="name">Mini SIEM</div>'
            '<div class="sub">SOC Center</div></div>',
            unsafe_allow_html=True,
        )
        page = st.radio(
            "Navigation", list(NAV_ICONS), key="nav",
            format_func=lambda p: f"{NAV_ICONS[p]}   {p}",
            label_visibility="collapsed",
        )

    data, db_path = load_data()
    if data is None:
        return

    has_time = data["time_parsed"].notna().any()

    with st.sidebar:
        st.markdown('<div class="side-h">Filters</div>', unsafe_allow_html=True)

        query = st.text_input(
            "Search", key="search_filter",
            placeholder="🔎 Search IP, attack, severity…",
        )

        time_options = TIME_OPTIONS if has_time else ["All time"]
        time_choice = st.selectbox("Time range", time_options, key="time_filter")
        dates = None
        if time_choice == "Custom range":
            dmin = data["time_parsed"].min().date()
            dmax = data["time_parsed"].max().date()
            dates = st.date_input(
                "Dates", value=(dmin, dmax), min_value=dmin, max_value=dmax,
                key="date_filter",
            )
        elif time_choice != "All time":
            st.caption("Counted back from the newest alert.")

        sev_counts = data["severity"].value_counts()
        sev_options = [s for s in SEVERITIES if s in sev_counts] + [
            s for s in sev_counts.index if s not in SEVERITIES and s
        ]
        sev_label = lambda s: f"{s.title()} ({sev_counts[s]})"
        if hasattr(st, "pills"):
            selected_sev = st.pills(
                "Severity", sev_options, selection_mode="multi",
                key="severity_filter", format_func=sev_label,
            ) or []
        else:
            selected_sev = st.multiselect(
                "Severity", sev_options, key="severity_filter",
                format_func=sev_label, placeholder="All severities",
            )

        type_counts = data.loc[data["rule"] != "", "rule"].value_counts()
        selected_types = st.multiselect(
            "Attack type", type_counts.index.tolist(), key="type_filter",
            format_func=lambda r: f"{r} ({type_counts[r]})",
            placeholder="All attack types",
        )

        ip_counts = data.loc[data["ip"] != "", "ip"].value_counts()
        selected_ips = st.multiselect(
            "Attacker IP", ip_counts.index.tolist(), key="ip_filter",
            format_func=lambda i: f"{i} ({ip_counts[i]})",
            placeholder="All IP addresses",
        )

        c1, c2 = st.columns(2)
        c1.button("✖ Reset", on_click=reset_filters, width="stretch")
        if c2.button("🔄 Refresh", width="stretch"):
            st.rerun()

        st.markdown(
            '<div class="side-tag">🔒<br>Secure Today,<br>Safer Tomorrow</div>',
            unsafe_allow_html=True,
        )

    render_header()

    filtered = apply_filters(
        data, selected_sev, selected_types, selected_ips, time_choice, dates, query
    )

    # ---- active-filter summary bar --------------------------------------
    chips = []
    if selected_sev:
        chips.append(f'<span class="fchip">Severity: {", ".join(x.title() for x in selected_sev)}</span>')
    if selected_types:
        chips.append(f'<span class="fchip">Attack: {len(selected_types)} selected</span>')
    if selected_ips:
        names = ", ".join(selected_ips[:2]) + (f" +{len(selected_ips) - 2}" if len(selected_ips) > 2 else "")
        chips.append(f'<span class="fchip">IP: {names}</span>')
    if time_choice != "All time":
        chips.append(f'<span class="fchip">{time_choice}</span>')
    if query.strip():
        chips.append(f'<span class="fchip">Search: “{query.strip()}”</span>')
    if chips:
        st.markdown(f'<div class="fbar">{"".join(chips)}</div>', unsafe_allow_html=True)

    if page == "About":
        page_about(data)
        return

    if filtered.empty:
        st.warning("No alerts match these filters. Click Reset in the sidebar to clear them.")
        return

    if page == "Dashboard":
        page_dashboard(filtered)
    elif page == "Alerts":
        page_alerts(filtered, data)
    elif page == "Analytics":
        page_analytics(filtered)
    elif page == "Reports":
        page_reports(filtered)


main()
