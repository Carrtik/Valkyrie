# Valkyrie - Automated Linux Privilege Escalation Engine

**Valkyrie** is a Python-based Red Team tool designed to audit Linux systems for common privilege escalation vectors. It mimics the methodology of a manual attacker to identify misconfigurations that could allow unauthorized root access.

## 🚀 Features
* **SUID/SGID Hunter:** Scans system binaries for dangerous SUID bits (e.g., `nmap`, `vim`, `bash`) that allow privilege escalation (GTFOBins techniques).
* **Cronjob Auditor:** Detects world-writable cron scripts and directories that enable persistence mechanisms.
* **Config Hardening:** Checks SSH configurations for weak settings (e.g., Root Login enabled).
* **Scoring Algorithm:** Assigns a security score (0-100) based on the severity of vulnerabilities found (CIS Benchmark alignment).

## 🛠️ Installation & Usage
Valkyrie runs on standard Python 3 libraries. No external dependencies required.

```bash
# Clone the repository
git clone [https://github.com/kartiknair/Valkyrie.git](https://github.com/kartiknair/Valkyrie.git)

# Run the scanner
python3 valkyrie.py

🧠 Methodology
The tool is based on concepts from OverTheWire Bandit Wargames and real-world infrastructure hardening:

Permission Analysis: Uses Python's os and stat modules to bitwise-check file permissions (S_ISUID, S_IWOTH).

Path Traversal: Targeted scanning of /bin, /sbin, and /etc to optimize performance.

⚠️ Disclaimer
This tool is for educational and authorized auditing purposes only.
