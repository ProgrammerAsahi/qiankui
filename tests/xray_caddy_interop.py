#!/usr/bin/env python3
"""Loopback interoperability smoke test with real Xray-core and Caddy binaries."""

import argparse
from contextlib import contextmanager, ExitStack
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlsplit
import uuid


ROOT = Path(__file__).resolve().parents[1]
LOOPBACK = "127.0.0.1"
PUBLIC_NAME = "localhost"
WS_PATH = "/interop-ws"


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        pass


def available_port():
    with socket.socket() as sock:
        sock.bind((LOOPBACK, 0))
        return sock.getsockname()[1]


def tcp_ready(port):
    try:
        with socket.create_connection((LOOPBACK, port), timeout=0.2):
            return True
    except OSError:
        return False


@contextmanager
def process(args, log, env, redact):
    with log.open("wb") as stream:
        child = subprocess.Popen(args, cwd=log.parent, env=env, stdout=stream, stderr=stream)
    try:
        yield child
    except Exception:
        diagnostic = log.read_text(errors="replace")[-4000:]
        for value in redact:
            diagnostic = diagnostic.replace(value, "<test credential>")
        print(f"{log.stem}:\n{diagnostic}", file=sys.stderr)
        raise
    finally:
        child.terminate()
        try:
            child.wait(timeout=3)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=3)


def wait_ready(child, name, check):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        status = child.poll()
        if status is not None:
            raise RuntimeError(f"{name} exited before it was ready (status {status})")
        ready = check()
        if ready:
            return ready
        time.sleep(0.05)
    raise RuntimeError(f"{name} did not become ready")


def relay_ports(log):
    text = log.read_text()
    native = re.search(r"^Qiankui relay listening on 127\.0\.0\.1:(\d+) ", text, re.MULTILINE)
    compat = re.search(r"^Compat listener on 127\.0\.0\.1:(\d+)$", text, re.MULTILINE)
    if native and compat:
        return int(native[1]), int(compat[1])
    return None


def make_test_certificate(work, env):
    (work / "leaf.ext").write_text("subjectAltName=DNS:localhost\n")
    commands = [
        ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-nodes", "-days", "1", "-subj", "/CN=Qiankui test CA", "-keyout", "ca.key", "-out", "ca.pem"],
        ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-nodes", "-subj", "/CN=localhost", "-keyout", "leaf.key", "-out", "leaf.csr"],
        ["x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
         "-CAcreateserial", "-days", "1", "-extfile", "leaf.ext", "-out", "leaf.pem"],
    ]
    for args in commands:
        subprocess.run(["openssl", *args], cwd=work, env=env, check=True, timeout=10,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def caddyfile(https_port, native_port, compat_port):
    template = (ROOT / "deploy/caddy/Caddyfile.example").read_text()
    # Enable the two optional @compat blocks from the actual deployment template.
    before, marker, tail = template.partition("\t# @compat {")
    compat, blank, after = (marker + tail).partition("\n\n")
    if not marker or not blank or "\t# handle @compat {" not in compat:
        raise RuntimeError("Caddy template no longer contains the expected @compat blocks")
    enabled = "\n".join(line.replace("\t# ", "\t", 1) for line in compat.splitlines())
    return (
        "{\n\tadmin off\n\tauto_https off\n\tservers {\n\t\tprotocols h1 h2\n\t}\n}\n\n"
        + (before + enabled + blank + after)
        .replace("relay.example.com {", f"https://{PUBLIC_NAME}:{https_port} {{\n"
                 f"\tbind {LOOPBACK}\n\ttls leaf.pem leaf.key", 1)
        .replace("/replace-with-compat-path", WS_PATH)
        .replace("127.0.0.1:8443", f"{LOOPBACK}:{native_port}", 1)
        .replace("127.0.0.1:8444", f"{LOOPBACK}:{compat_port}", 1)
    )


def check_path(xray, work, env, redact, share, options, target, payload, mode, compat_port):
    socks_port = available_port()
    use_tls = mode != "ws"
    stream = {
        "network": options["type"],
        "security": options["security"] if use_tls else "none",
        "wsSettings": {"host": options["host"], "path": options["path"]},
    }
    if use_tls:
        tls = {
            "serverName": options["sni"],
            "fingerprint": options["fp"],
            "disableSystemRoot": True,
        }
        if mode == "wss":
            tls["certificates"] = [{"certificateFile": str(work / "ca.pem"), "usage": "verify"}]
        stream["tlsSettings"] = tls
    config = {
        "log": {"loglevel": "info"},
        "inbounds": [{"listen": LOOPBACK, "port": socks_port, "protocol": "socks"}],
        "outbounds": [{
            "protocol": "vless",
            "settings": {
                "address": share.hostname if use_tls else LOOPBACK,
                "port": share.port if use_tls else compat_port,
                "id": share.username,
                "encryption": options["encryption"],
            },
            "streamSettings": stream,
        }],
    }
    config_file = work / f"{mode}.json"
    config_file.write_text(json.dumps(config))
    log = work / f"xray-{mode}.log"
    with process([xray, "run", "-c", config_file], log, env, redact) as child:
        wait_ready(child, f"Xray ({mode})", lambda: tcp_ready(socks_port))
        result = subprocess.run(
            ["curl", "--disable", "--noproxy", "", "--fail", "--silent", "--show-error",
             "--max-time", "8", "--proxy", f"socks5h://{LOOPBACK}:{socks_port}", target],
            env=env, capture_output=True, timeout=10,
        )
        if mode == "untrusted-wss":
            if result.returncode == 0 or "certificate signed by unknown authority" not in log.read_text():
                raise RuntimeError("WSS without the test CA did not fail certificate verification")
            print("ok    Xray rejects the untrusted Caddy TLS certificate")
        else:
            if result.returncode != 0:
                raise RuntimeError(f"TCP request over {mode} failed: {result.stderr.decode().strip()}")
            if result.stdout != payload:
                raise RuntimeError(f"TCP response over {mode} did not match the loopback origin")
            print(f"ok    Xray {mode.upper()} relays the loopback HTTP response")


def test_interop(relay, xray, caddy):
    with ExitStack() as stack:
        work = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="qiankui-interop-")))
        client_id = str(uuid.uuid4())
        native_token = secrets.token_hex(24)
        redact = (client_id, native_token)
        env = {
            "HOME": str(work), "PATH": os.environ["PATH"],
            "XDG_DATA_HOME": str(work / "data"), "XDG_CONFIG_HOME": str(work / "config"),
        }
        relay_env = {
            **env,
            "QIANKUI_TOKEN": native_token, "QIANKUI_COMPAT_WS_UUID": client_id,
            "QIANKUI_COMPAT_WS_PATH": WS_PATH,
        }
        make_test_certificate(work, env)

        origin = work / "origin"
        origin.mkdir()
        payload = secrets.token_bytes(128)
        (origin / "payload").write_bytes(payload)
        server = stack.enter_context(ThreadingHTTPServer(
            (LOOPBACK, 0), partial(QuietHandler, directory=origin),
        ))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        stack.callback(server.shutdown)
        target = f"http://{LOOPBACK}:{server.server_port}/payload"

        log = work / "relay.log"
        relay_child = stack.enter_context(process(
            [relay, "--h2c", "--listen", f"{LOOPBACK}:0", "--compat-ws-listen", f"{LOOPBACK}:0",
             "--allow-private", "--ports", str(server.server_port)],
            log, relay_env, redact,
        ))
        native_port, compat_port = wait_ready(relay_child, "qiankui-relay", lambda: relay_ports(log))

        https_port = available_port()
        config = work / "Caddyfile"
        config.write_text(caddyfile(https_port, native_port, compat_port))
        caddy_child = stack.enter_context(process(
            [caddy, "run", "--adapter", "caddyfile", "--config", config], work / "caddy.log", env, redact,
        ))
        wait_ready(caddy_child, "Caddy", lambda: tcp_ready(https_port))
        exported = subprocess.run(
            [relay, "export-vless", "--host", PUBLIC_NAME, "--port", str(https_port)],
            cwd=work, env=relay_env, check=True, capture_output=True, text=True, timeout=10,
        )
        share = urlsplit(exported.stdout.strip())
        options = {name: values[0] for name, values in parse_qs(share.query, strict_parsing=True).items()}
        if (share.scheme, share.hostname, share.port) != ("vless", PUBLIC_NAME, https_port):
            raise RuntimeError("export-vless did not emit the loopback TLS endpoint")
        for mode in ("ws", "wss", "untrusted-wss"):
            check_path(xray, work, env, redact, share, options, target, payload, mode, compat_port)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for binary in ("relay", "xray", "caddy"):
        parser.add_argument(f"--{binary}", type=Path, required=True)
    args = parser.parse_args()
    test_interop(args.relay.resolve(), args.xray.resolve(), args.caddy.resolve())


if __name__ == "__main__":
    main()
