#!/usr/bin/env python3
"""
VALKYRIE - Automated Linux Privilege Escalation Hunter
Author: Kartik Nair
Version: 1.0.0
Description: Scans Linux systems for SUID binaries, writable cronjobs, and misconfigurations.
"""

import os
import stat
import json
import datetime
import sys

# Color codes for terminal output
RED = '\033[91m'
GREEN = '\033[92m'
YELLOW = '\033[93m'
RESET = '\033[0m'

class ValkyrieScanner:
    def __init__(self):
        self.system_score = 100  # Start with perfect score
        self.vulnerabilities = []
        self.report = {
            "timestamp": str(datetime.datetime.now()),
            "scan_target": "Localhost",
            "findings": []
        }

    def log_finding(self, severity, message, deduction):
        """Logs a vulnerability and deducts points."""
        self.system_score -= deduction
        finding = {
            "severity": severity,
            "message": message,
            "score_deduction": deduction
        }
        self.vulnerabilities.append(finding)

        # Terminal Output
        color = RED if severity == "HIGH" else YELLOW
        print(f"[{color}{severity}{RESET}] {message}")

    def check_suid_binaries(self):
        """Scans for SUID binaries (Bandit Level 19 Concept)."""
        print(f"\n{GREEN}[*] Scanning for Dangerous SUID Binaries...{RESET}")

        # Common dangerous binaries (GTFOBins)
        dangerous_bins = ['nmap', 'vim', 'find', 'bash', 'more', 'less', 'nano', 'cp']

        # Limit scan to /bin and /usr/bin for speed (avoid full disk scan)
        search_paths = ['/bin', '/usr/bin', '/sbin', '/usr/sbin']

        for path in search_paths:
            if not os.path.exists(path): continue

            for root, dirs, files in os.walk(path):
                for name in files:
                    try:
                        filepath = os.path.join(root, name)
                        file_stat = os.stat(filepath)

                        # Check if SUID bit is set (4000)
                        if file_stat.st_mode & stat.S_ISUID:
                            if name in dangerous_bins:
                                self.log_finding("HIGH", f"Dangerous SUID Binary found: {filepath}", 10)
                            else:
                                # Info level for unknown SUIDs
                                print(f"    [INFO] SUID found: {filepath}")
                    except PermissionError:
                        continue

    def check_writable_cron(self):
        """Checks for world-writable Cronjobs (Bandit Level 21-25 Concept)."""
        print(f"\n{GREEN}[*] Scanning for Writable Cron Configurations...{RESET}")

        cron_paths = ['/etc/cron.d', '/etc/cron.daily', '/etc/cron.hourly', '/etc/crontab']

        for path in cron_paths:
            if os.path.exists(path):
                try:
                    # Check directory permissions
                    mode = os.stat(path).st_mode
                    if mode & stat.S_IWOTH: # Writeable by Others
                        self.log_finding("CRITICAL", f"World-Writable Cron Directory: {path}", 20)

                    if os.path.isdir(path):
                        for file in os.listdir(path):
                            filepath = os.path.join(path, file)
                            f_mode = os.stat(filepath).st_mode
                            if f_mode & stat.S_IWOTH:
                                self.log_finding("CRITICAL", f"World-Writable Cron Job: {filepath}", 20)
                except Exception as e:
                    pass

    def check_ssh_root_login(self):
        """Checks if Root Login is permitted in SSH Config."""
        print(f"\n{GREEN}[*] Auditing SSH Configuration...{RESET}")
        config_path = '/etc/ssh/sshd_config'

        if os.path.exists(config_path):
            try:
                with open(config_path, 'r') as f:
                    for line in f:
                        if "PermitRootLogin" in line and "yes" in line and not line.strip().startswith('#'):
                            self.log_finding("MEDIUM", "SSH Root Login is enabled (PermitRootLogin yes)", 10)
            except PermissionError:
                print(f"    {YELLOW}[WARN] Could not read {config_path} (Need Root){RESET}")
        else:
            print(f"    [INFO] SSH Config not found at standard path.")

    def generate_report(self):
        """Generates final JSON report and Score."""
        print(f"\n{GREEN}================ SCAN COMPLETE ================{RESET}")
        print(f"Final Security Score: {self.system_score}/100")

        self.report["findings"] = self.vulnerabilities
        self.report["final_score"] = self.system_score

        with open('valkyrie_report.json', 'w') as f:
            json.dump(self.report, f, indent=4)

        print(f"Report saved to: {os.getcwd()}/valkyrie_report.json")

if __name__ == "__main__":
    print(f"{GREEN}VALKYRIE - Linux Privilege Escalation Hunter v1.0{RESET}")
    print("--------------------------------------------------")

    scanner = ValkyrieScanner()
    scanner.check_suid_binaries()
    scanner.check_writable_cron()
    scanner.check_ssh_root_login()
    scanner.generate_report()
