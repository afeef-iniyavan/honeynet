#!/usr/bin/env python3
"""
HoneyNet - Main launcher. Starts SSH honeypot, HTTP honeypot,
and dashboard API in concurrent threads.

Usage:
    python main.py                    # run all services
    python main.py --ssh-only         # SSH honeypot only
    python main.py --http-only        # HTTP honeypot only
    python main.py --dashboard-only   # dashboard API only
"""

import argparse
import threading
import logging
import sys

logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
    handlers=[
        logging.FileHandler("logs/honeypot.log"),
        logging.StreamHandler(sys.stdout),
    ],
    level=logging.INFO,
)

from analyzer.profiler import AttackerProfiler
from honeypot.ssh_honeypot import SSHHoneypot
from honeypot.http_honeypot import HTTPHoneypot
from dashboard.api import DashboardAPI


def banner():
    print("""
  ██╗  ██╗ ██████╗ ███╗   ██╗███████╗██╗   ██╗███╗   ██╗███████╗████████╗
  ██║  ██║██╔═══██╗████╗  ██║██╔════╝╚██╗ ██╔╝████╗  ██║██╔════╝╚══██╔══╝
  ███████║██║   ██║██╔██╗ ██║█████╗   ╚████╔╝ ██╔██╗ ██║█████╗     ██║   
  ██╔══██║██║   ██║██║╚██╗██║██╔══╝    ╚██╔╝  ██║╚██╗██║██╔══╝     ██║   
  ██║  ██║╚██████╔╝██║ ╚████║███████╗   ██║   ██║ ╚████║███████╗   ██║   
  ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚═╝  ╚═══╝╚══════╝   ╚═╝   
                     Attacker Profiling Honeypot
  ⚠  FOR EDUCATIONAL USE AND AUTHORIZED RESEARCH ONLY
    """)


def main():
    banner()

    parser = argparse.ArgumentParser(description="HoneyNet Launcher")
    parser.add_argument("--ssh-port",       type=int, default=2222)
    parser.add_argument("--http-port",      type=int, default=8080)
    parser.add_argument("--api-port",       type=int, default=5000)
    parser.add_argument("--ssh-only",       action="store_true")
    parser.add_argument("--http-only",      action="store_true")
    parser.add_argument("--dashboard-only", action="store_true")
    args = parser.parse_args()

    # Shared profiler across all services
    profiler = AttackerProfiler()

    threads = []

    if not args.http_only and not args.dashboard_only:
        ssh_hp = SSHHoneypot(port=args.ssh_port)
        t = threading.Thread(target=ssh_hp.start, name="SSHHoneypot", daemon=True)
        threads.append(t)
        print(f"[+] SSH Honeypot   → port {args.ssh_port}")

    if not args.ssh_only and not args.dashboard_only:
        http_hp = HTTPHoneypot(port=args.http_port)
        t = threading.Thread(target=http_hp.start, name="HTTPHoneypot", daemon=True)
        threads.append(t)
        print(f"[+] HTTP Honeypot  → port {args.http_port}")

    if not args.ssh_only and not args.http_only:
        api = DashboardAPI(port=args.api_port, profiler=profiler)
        t = threading.Thread(target=api.start, name="DashboardAPI", daemon=True)
        threads.append(t)
        print(f"[+] Dashboard API  → http://localhost:{args.api_port}")
        print(f"[+] Dashboard UI   → open dashboard/index.html in browser")

    print()
    for t in threads:
        t.start()

    print("[*] All services running. Press Ctrl+C to stop.\n")
    try:
        for t in threads:
            t.join()
    except KeyboardInterrupt:
        print("\n[!] Shutting down HoneyNet.")


if __name__ == "__main__":
    main()
