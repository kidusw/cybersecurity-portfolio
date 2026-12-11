# Cybersecurity Portfolio

Security tools, labs and write-ups by **Kidus Workneh Abebe**, a software engineer moving into security engineering, with a focus on AI security, systems security and network security.

This repository holds my security work. Each tool lives in its own folder, as its own Go module or Python project, built to engineering standards: modular design, tests, CI and documentation.

## Labs

### Home SOC Lab
A home security operations centre (SOC) lab for simulating attacks and practising detection.

- **Network:** pfSense firewall
- **Targets:** Windows Server (Active Directory domain controller), Windows 11 endpoint
- **Attacker:** Kali Linux
- **Telemetry and SIEM:** Sysmon, Splunk, Wazuh

Workflow: simulate real-world attacks from Kali → collect endpoint logs with Sysmon → ingest them into Splunk and Wazuh → analyze the logs to detect and trace the attack → write an incident report.

## Security Tools

| Tool | Language | Focus | Status |
| --- | --- | --- | --- |
| **[NetRecon](netrecon/)** | Go | Concurrent network reconnaissance: TCP port discovery, service identification, DNS enumeration and TLS inspection, with JSON and HTML reports | [v1.0.0](https://github.com/kidusw/cybersecurity-portfolio/releases/tag/netrecon/v1.0.0) |
| **[WebGuard](webguard/)** | Python | Passive web security scanner: security headers, CSP, HSTS, cookie flags, TLS certificates and exposed files, graded A–F with nginx and Apache fixes | [v1.0.0](https://github.com/kidusw/cybersecurity-portfolio/releases/tag/webguard/v1.0.0) |
| **APIsec** | Python | REST API testing from OpenAPI specifications: authentication, authorization (BOLA) and rate limiting, based on the OWASP API Security Top 10 | Planned |
| **[PacketScope](packetscope/)** | Python | PCAP analyzer: protocol identification, traffic summaries, and explainable rule-based detections (port scans, beaconing, DNS tunneling, cleartext credentials) | In development |
| **[GitLeakGuard](gitleakguard/)** | Go | Secret scanner for files and Git history, with custom rules, masked output and SARIF reports for CI | In development |

Links are added here as each tool is released.

## Write-ups

- [Security headers: what each one actually defends against](writeups/security-headers.md): HSTS, nosniff, framing, Referrer-Policy, Permissions-Policy and cookie attributes, the attack each one stops and the mistakes people make; why allowlist CSPs fail and what a nonce-based policy costs to deploy. Written while building WebGuard.
- [How a TCP connect scan works, and what "filtered" really means](writeups/tcp-ip-analysis.md): the handshake, how OS error codes become open/closed/filtered (including Windows quirks), and how concurrency, rate and timeout trade speed for accuracy, with timings measured in NetRecon's lab. Written while building NetRecon.

## Related projects

- [Transaction Categorization and Financial Insights System](https://github.com/kidusw/transaction-categorization): ML system with anomaly flagging; the model is stored in skops format instead of pickle, and credentials are kept out of Docker images.
- [Conversational PDF RAG Application](https://github.com/kidusw/pdf-rag-persistent-memory): RAG app with the backend and databases isolated on an internal Docker network.

## Practice

- OverTheWire and TryHackMe: Linux fundamentals, network enumeration and privilege escalation
- AI application security: prompt injection through user queries and retrieved documents

## Responsible use

All tools here are for authorized testing only. They are demonstrated against my own lab machines and intentionally vulnerable applications such as OWASP Juice Shop and DVWA. Never scan or test systems without explicit permission.

## License

MIT, see [LICENSE](LICENSE). Each tool folder carries a copy so it ships with that tool's release archives and packages.
