"""
SSH Honeypot - Simulates an SSH server to capture attacker credentials,
commands, and behavior patterns.
"""

import socket
import threading
import logging
import json
import os
from datetime import datetime
import paramiko
from paramiko import RSAKey

from analyzer.profiler import AttackerProfiler
from analyzer.geoip import GeoIPLookup

# ── Logging setup ─────────────────────────────────────────────────────────────
os.makedirs("logs", exist_ok=True)
logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler("logs/honeypot.log"),
        logging.StreamHandler()
    ],
    level=logging.INFO
)
log = logging.getLogger("ssh_honeypot")


# ── Fake SSH Server Interface ──────────────────────────────────────────────────
class HoneypotInterface(paramiko.ServerInterface):
    """Accepts all auth attempts and logs credentials."""

    def __init__(self, client_ip: str, profiler: AttackerProfiler):
        self.client_ip = client_ip
        self.profiler = profiler
        self.event = threading.Event()

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_auth_password(self, username: str, password: str):
        """Log every credential attempt — always fail after logging."""
        log.info(f"AUTH ATTEMPT | IP: {self.client_ip} | user: {username} | pass: {password}")
        self.profiler.record_credential(self.client_ip, username, password)
        # Occasionally "succeed" to capture post-auth commands
        if self.profiler.should_accept(self.client_ip):
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        key_fingerprint = key.get_fingerprint().hex()
        log.info(f"PUBKEY ATTEMPT | IP: {self.client_ip} | user: {username} | fp: {key_fingerprint}")
        self.profiler.record_pubkey(self.client_ip, username, key_fingerprint)
        return paramiko.AUTH_FAILED

    def check_channel_shell_request(self, channel):
        self.event.set()
        return True

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        return True

    def get_allowed_auths(self, username):
        return "password,publickey"


# ── Session Handler ────────────────────────────────────────────────────────────
class SSHSession:
    """Manages a single attacker session: shell interaction + command capture."""

    FAKE_PROMPT = "root@ubuntu:~# "
    FAKE_RESPONSES = {
        "whoami": "root",
        "id": "uid=0(root) gid=0(root) groups=0(root)",
        "uname -a": "Linux ubuntu 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux",
        "ls": "bin  boot  dev  etc  home  lib  media  mnt  opt  proc  root  run  sbin  srv  sys  tmp  usr  var",
        "pwd": "/root",
        "cat /etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
        "ifconfig": "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST> mtu 1500\ninet 192.168.1.10  netmask 255.255.255.0",
    }

    def __init__(self, channel, client_ip: str, profiler: AttackerProfiler):
        self.channel = channel
        self.client_ip = client_ip
        self.profiler = profiler
        self.commands = []

    def handle(self):
        self.channel.send(f"Welcome to Ubuntu 22.04.3 LTS\r\n{self.FAKE_PROMPT}")
        buf = ""
        try:
            while True:
                data = self.channel.recv(1024).decode("utf-8", errors="ignore")
                if not data:
                    break
                for char in data:
                    if char in ("\r", "\n"):
                        cmd = buf.strip()
                        if cmd:
                            self._process_command(cmd)
                        buf = ""
                    elif char == "\x7f":  # backspace
                        buf = buf[:-1]
                    else:
                        buf += char
                        self.channel.send(char)
        except Exception as e:
            log.debug(f"Session ended: {e}")
        finally:
            self.profiler.record_commands(self.client_ip, self.commands)
            self.channel.close()

    def _process_command(self, cmd: str):
        log.info(f"COMMAND | IP: {self.client_ip} | cmd: {cmd!r}")
        self.commands.append({"cmd": cmd, "timestamp": datetime.utcnow().isoformat()})
        response = self.FAKE_RESPONSES.get(cmd, f"bash: {cmd.split()[0]}: command not found")
        self.channel.send(f"\r\n{response}\r\n{self.FAKE_PROMPT}")


# ── Main Honeypot Server ───────────────────────────────────────────────────────
class SSHHoneypot:
    def __init__(self, host: str = "0.0.0.0", port: int = 2222, host_key_path: str = "honeypot/server.key"):
        self.host = host
        self.port = port
        self.host_key_path = host_key_path
        self.profiler = AttackerProfiler()
        self.geo = GeoIPLookup()
        self._load_or_generate_key()

    def _load_or_generate_key(self):
        if os.path.exists(self.host_key_path):
            self.host_key = RSAKey(filename=self.host_key_path)
        else:
            log.info("Generating new RSA host key...")
            self.host_key = RSAKey.generate(2048)
            self.host_key.write_private_key_file(self.host_key_path)
            log.info(f"Host key saved to {self.host_key_path}")

    def _handle_connection(self, client_sock: socket.socket, client_addr: tuple):
        client_ip = client_addr[0]
        log.info(f"CONNECTION | IP: {client_ip} | Port: {client_addr[1]}")

        geo_data = self.geo.lookup(client_ip)
        self.profiler.record_connection(client_ip, geo_data)

        transport = paramiko.Transport(client_sock)
        transport.add_server_key(self.host_key)
        transport.local_version = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"

        interface = HoneypotInterface(client_ip, self.profiler)
        try:
            transport.start_server(server=interface)
            channel = transport.accept(20)
            if channel is None:
                return
            interface.event.wait(10)
            session = SSHSession(channel, client_ip, self.profiler)
            session.handle()
        except Exception as e:
            log.debug(f"Transport error from {client_ip}: {e}")
        finally:
            transport.close()
            client_sock.close()

    def start(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        sock.listen(100)
        log.info(f"🍯 SSH Honeypot listening on {self.host}:{self.port}")
        while True:
            try:
                client, addr = sock.accept()
                t = threading.Thread(target=self._handle_connection, args=(client, addr), daemon=True)
                t.start()
            except KeyboardInterrupt:
                log.info("Honeypot shutting down.")
                break
            except Exception as e:
                log.error(f"Accept error: {e}")
        sock.close()


if __name__ == "__main__":
    honeypot = SSHHoneypot()
    honeypot.start()
