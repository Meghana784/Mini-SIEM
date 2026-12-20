# Mini SIEM – Security Information and Event Management System

A Python-based Mini SIEM system that monitors security logs, detects suspicious activities, integrates Suricata IDS, and displays security alerts through an interactive Streamlit SOC dashboard.

## Features

- SSH failed login detection
- Brute-force attack detection
- Login after multiple failures detection
- SQL injection detection
- Severity classification (LOW, MEDIUM, HIGH, CRITICAL)
- Real-time log monitoring
- Suricata IDS integration
- Offline PCAP analysis
- Live network alert monitoring
- SQLite alert storage
- MITRE ATT&CK technique mapping
- Interactive SOC dashboard
- Security analytics and reports
- Optional IP blocking and allowlisting

## Technology Stack

- Python
- SQLite
- Streamlit
- Pandas
- NumPy
- Plotly
- Suricata IDS
- Ubuntu Linux
- iptables
- MITRE ATT&CK

## Project Structure

```text
Mini-SIEM/
├── mini_siem.py
├── dashboard.py
├── suricata_live_to_siem.py
├── suricata_offline.py
├── suricata_to_siem.py
├── requirements.txt
├── .gitignore
└── README.md
```
