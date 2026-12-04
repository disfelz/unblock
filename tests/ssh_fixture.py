"""Loopback-only SSH server. Serves a static passport and never runs a shell."""
import base64
import hashlib
import json
from pathlib import Path
import re
import socket
import threading

import paramiko


class ProbeServer(paramiko.ServerInterface):
    def __init__(self):
        self.exec_requested = threading.Event()
        self.command = None

    def check_auth_password(self, username, password):
        if username == "tester" and password == "fixture-only":
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password"

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_exec_request(self, channel, command):
        read_targets = (b"/tmp/unblock-lease-v1/owner.json", b"/data/unblock/owner.json", b"/tmp/unblock-pilot/owner.json")
        if command == b"sh -s" or any(command.startswith(b"p='" + target + b"'") for target in read_targets) or (
            command.startswith(b"set -eu\n[ ! -e /tmp/unblock-lease-v1 ]") and b"for proc in /proc/" in command
        ):
            self.command = command
            self.exec_requested.set()
            return True
        return False


def serve(conn, key, passport):
    with conn:
        ssh = paramiko.Transport(conn)
        try:
            ssh.add_server_key(key)
            server = ProbeServer()
            ssh.start_server(server=server)
            while ssh.is_active():
                channel = ssh.accept(5)
                if channel is None or not server.exec_requested.wait(5):
                    return
                command = server.command
                server.exec_requested.clear()
                channel.settimeout(5)
                script = channel.makefile("rb").read(8192)
                if command == b"sh -s":
                    if b"===OS_RELEASE===" not in script or b"===ELF_HEADERS===" not in script:
                        channel.send_exit_status(1)
                    else:
                        channel.sendall(passport)
                        channel.send_exit_status(0)
                elif command.startswith(b"p="):
                    channel.send_exit_status(44)
                else:
                    channel.send_exit_status(0)
                channel.close()
        except (EOFError, OSError, paramiko.SSHException):
            pass
        finally:
            ssh.close()


def main():
    source = (Path(__file__).parents[1] / "internal/probe/probe_test.go").read_text(encoding="utf-8")
    passport = re.search(r"const xiaomi = `([\s\S]+?)`", source).group(1).encode()
    key = paramiko.RSAKey.generate(2048)
    fingerprint = base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        print(json.dumps({"port": listener.getsockname()[1], "fingerprint": "SHA256:" + fingerprint}), flush=True)
        while True:
            conn, _ = listener.accept()
            threading.Thread(target=serve, args=(conn, key, passport), daemon=True).start()


if __name__ == "__main__":
    main()
