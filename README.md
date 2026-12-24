\# SOC Threat Detection \& Incident Response Lab



\## Overview
## SOC Dashboard Preview

![SOC Threat Monitor](dashboard-preview.webp)

A Windows-based cybersecurity portfolio project for

security log analysis, event classification, threat

investigation and authentication correlation.



\## Features

\- Windows Security Event Log Collection

\- Python Automated Detection Engine

\- Streamlit SOC Dashboard

\- Security Event Timeline and Charts

\- Event Search and Priority Filters

\- MITRE ATT\&CK Investigation Reference

\- Logon ID Correlation

\- CSV Report Generation

\- Automated Regression Testing



\## Verified Results

\- Security Events Analyzed: 1000

\- Successful Logins: 12

\- Failed Logins: 0

\- Special Privilege Events: 11

\- Correlated Privilege Events: 11

\- Automated Analyzer Tests: 6/6 PASS



\## Technologies

Python, PowerShell, Streamlit, Pandas, Altair,

Windows Event Logs, MITRE ATT\&CK and Git.



\## Run

Collect authorized Windows security events into

logs/security\_events.csv.



python analyzer.py



python -m streamlit run dashboard/app.py --server.address 127.0.0.1



\## Testing

python tests/test\_analyzer.py



\## Limitations

This is a lightweight educational SOC monitoring prototype,

not a production SIEM. Rule priorities and MITRE references

do not prove that an attack occurred.



Private security logs are excluded from this repository.



\## Author

Shailesh Ghangare

Cybersecurity Portfolio

