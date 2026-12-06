# Cybersecurity Portfolio

Security tools, labs and write-ups by **Kidus Workneh Abebe**, a software engineer moving into security engineering, with a focus on AI security, systems security and network security.

This repository is the landing page for my security work. Each tool below will be built as its own repository in Go or Python, to engineering standards: modular design, tests, CI and documentation.

## Labs

### Home SOC Lab
A home security operations centre (SOC) lab for simulating attacks and practising detection.

- **Network:** pfSense firewall
- **Targets:** Windows Server (Active Directory domain controller), Windows 11 endpoint
- **Attacker:** Kali Linux
- **Telemetry and SIEM:** Sysmon, Splunk, Wazuh

Workflow: simulate real-world attacks from Kali → collect endpoint logs with Sysmon → ingest them into Splunk and Wazuh → analyze the logs to detect and trace the attack → write an incident report.

## Security Tools (planned)

| Tool | Language | Focus | Status |
| --- | --- | --- | --- |
| **NetRecon** | Go | Concurrent network reconnaissance: TCP port discovery, service identification, DNS enumeration and TLS inspection, with JSON and HTML reports | Planned |
| **WebGuard** | Python | Web security scanner: security headers, CSP, HSTS, cookie flags and TLS certificates, with severity ratings and remediation advice | Planned |
| **APIsec** | Python | REST API testing from OpenAPI specifications: authentication, authorization (BOLA) and rate limiting, based on the OWASP API Security Top 10 | Planned |
| **PacketScope** | Python | PCAP analyzer: protocol identification, traffic summaries, and suspicious DNS and connection patterns | Planned |
| **GitLeakGuard** | Go | Secret scanner for files and Git history, with custom rules, masked output and SARIF reports for CI | Planned |

Links to each repository will be added here as the tools are released.

## Related projects

- [Transaction Categorization and Financial Insights System](https://github.com/kidusw/transaction-categorization): ML system with anomaly flagging; the model is stored in skops format instead of pickle, and credentials are kept out of Docker images.
- [Conversational PDF RAG Application](https://github.com/kidusw/pdf-rag-persistent-memory): RAG app with the backend and databases isolated on an internal Docker network.

## Practice

- OverTheWire and TryHackMe: Linux fundamentals, network enumeration and privilege escalation
- AI application security: prompt injection through user queries and retrieved documents

## Responsible use

All tools here are for authorized testing only. They are demonstrated against my own lab machines and intentionally vulnerable applications such as OWASP Juice Shop and DVWA. Never scan or test systems without explicit permission.
