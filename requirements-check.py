#!/usr/bin/env python3
"""
BLUE-BEAR-V1 - Requirements Checker
Verifies all dependencies are installed and system tools available.
"""

import sys
import subprocess
import shutil
import importlib
from pathlib import Path


def print_header(title):
    print(f"\n{'=' * 60}")
    print(f"  {title}")
    print(f"{'=' * 60}")


def check_python_version():
    print_header("Python Version")
    major, minor, micro = sys.version_info[:3]
    version = f"{major}.{minor}.{micro}"
    if (major, minor) >= (3, 8):
        print(f"  ✅ Python {version} (OK)")
        return True
    print(f"  ❌ Python {version} (need >= 3.8)")
    return False


def check_python_packages():
    print_header("Python Packages")
    
    packages = {
        "psutil": "psutil",
        "requests": "requests",
        "flask": "flask",
        "flask_socketio": "flask-socketio",
        "flask_cors": "flask-cors",
        "scapy": "scapy",
        "paramiko": "paramiko",
        "dns": "dnspython",
        "whois": "whois",
        "discord": "discord.py",
        "telethon": "telethon",
        "slack_sdk": "slack-sdk",
        "googleapiclient": "google-api-python-client",
        "google.oauth2": "google-auth",
        "qrcode": "qrcode",
        "selenium": "selenium",
        "yaml": "pyyaml",
        "dotenv": "python-dotenv",
    }
    
    missing = []
    optional_missing = []
    
    optional = {"discord", "telethon", "slack_sdk", "googleapiclient",
                "google.oauth2", "qrcode", "selenium", "whois"}
    
    for module, package in packages.items():
        try:
            importlib.import_module(module)
            print(f"  ✅ {package}")
        except ImportError:
            if module in optional:
                print(f"  ⚠️  {package} (optional, not installed)")
                optional_missing.append(package)
            else:
                print(f"  ❌ {package} (MISSING)")
                missing.append(package)
    
    if missing:
        print(f"\n  Install missing: pip install {' '.join(missing)}")
    if optional_missing:
        print(f"\n  Optional (install for full features): pip install {' '.join(optional_missing)}")
    
    return len(missing) == 0


def check_system_tools():
    print_header("System Tools")
    
    tools = {
        "ping": "ICMP ping",
        "traceroute": "Network path tracing",
        "nmap": "Port scanning",
        "curl": "HTTP requests",
        "nc": "Netcat",
        "ssh": "SSH client",
        "wget": "File download",
        "whois": "WHOIS lookup",
        "dig": "DNS lookup",
        "tcpdump": "Packet capture",
    }
    
    missing = []
    for tool, desc in tools.items():
        if shutil.which(tool):
            print(f"  ✅ {tool} ({desc})")
        else:
            print(f"  ⚠️  {tool} ({desc}) - not found")
            missing.append(tool)
    
    if missing:
        print(f"\n  Missing tools: {', '.join(missing)}")
        print("  Install: apt-get install -y " + " ".join(missing))
    
    return len(missing) == 0


def check_root():
    print_header("Privileges")
    import os
    if os.name == "nt":
        try:
            import ctypes
            is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception:
            is_admin = False
    else:
        is_admin = os.geteuid() == 0 if hasattr(os, "geteuid") else False
    
    if is_admin:
        print("  ✅ Running with elevated privileges (packet sniffing OK)")
    else:
        print("  ⚠️  Not running as root/admin - packet capture may fail")
        print("     Use sudo on Linux/Mac, or Run as Administrator on Windows")
    return is_admin


def check_directories():
    print_header("Directories")
    base = Path(".blue_bear_v1")
    dirs = [
        base, base / "threat_logs", base / "phishing",
        base / "credentials", base / "ssh_keys",
        base / "traffic_logs", base / "network_monitor",
        base / "incident_response", base / "social_engineering",
        base / "web_templates", base / "sessions",
        Path("blue_bear_reports"), Path("blue_bear_reports/scans"),
    ]
    for d in dirs:
        d.mkdir(parents=True, exist_ok=True)
        print(f"  ✅ {d}")
    return True


def main():
    print("""
╔══════════════════════════════════════════════════════════════╗
║        BLUE-BEAR-V1 - REQUIREMENTS CHECK                     ║
╚══════════════════════════════════════════════════════════════╝
""")
    
    results = {
        "Python": check_python_version(),
        "Packages": check_python_packages(),
        "System Tools": check_system_tools(),
        "Privileges": check_root(),
        "Directories": check_directories(),
    }
    
    print_header("SUMMARY")
    for name, ok in results.items():
        print(f"  {'✅' if ok else '❌'} {name}")
    
    critical_ok = results["Python"] and results["Packages"]
    
    if critical_ok:
        print("\n✅ Critical requirements satisfied. You can run: python3 blue_bear_v1.py")
        sys.exit(0)
    else:
        print("\n❌ Critical requirements missing. Install with: pip install -r requirements.txt")
        sys.exit(1)


if __name__ == "__main__":
    main()
