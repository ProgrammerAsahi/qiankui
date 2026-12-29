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


def wait_ready(child, name, check, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status = child.poll()
        if status is not None:
            raise RuntimeError(f"{name} exited before it was ready (status {status})")
        ready = check()
        if ready:
            return ready
        time.sleep(0.05)
    raise RuntimeError(f"{name} did not become ready")


@contextmanager
def listening_process(command, log, env, redact, ready_message):
    # These daemons require a concrete port. Retry only an actual bind collision.
    for attempt in range(3):
        port = available_port()
        with process(command(port), log, env, redact) as child:
            try:
                wait_ready(child, log.stem, lambda: ready_message(port) in log.read_text())
            except RuntimeError:
                if attempt < 2 and "address already in use" in log.read_text():
                    continue
                raise
            yield child, port
            return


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
        "outbounds": [{
            "protocol": "vless",
            "settings": {
                "address": LOOPBACK,
                "port": share.port if use_tls else compat_port,
                "id": share.username,
                "encryption": options["encryption"],
            },
            "streamSettings": stream,
        }],
    }
    config_file = work / f"{mode}.json"
    log = work / f"xray-{mode}.log"

    def command(port):
        config["inbounds"] = [{"listen": LOOPBACK, "port": port, "protocol": "socks"}]
        config_file.write_text(json.dumps(config))
        return [xray, "run", "-c", config_file]

    with listening_process(
        command, log, env, redact, lambda port: f"listening tcp on {LOOPBACK}:{port}",
    ) as (child, socks_port):
        result = subprocess.run(
            ["curl", "--disable", "--noproxy", "", "--fail", "--silent", "--show-error",
             "--max-time", "8", "--proxy", f"socks5h://{LOOPBACK}:{socks_port}", target],
            env=env, capture_output=True, timeout=10,
        )
        if mode == "untrusted-wss":
            if result.returncode == 0:
                raise RuntimeError("WSS accepted the certificate without the test CA")
            wait_ready(
                child, "Xray certificate rejection",
                lambda: "certificate signed by unknown authority" in log.read_text(), timeout=2,
            )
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

        config = work / "Caddyfile"

        def caddy_command(port):
            config.write_text(caddyfile(port, native_port, compat_port))
            return [caddy, "run", "--adapter", "caddyfile", "--config", config]

        _, https_port = stack.enter_context(listening_process(
            caddy_command, work / "caddy.log", env, redact, lambda _port: "serving initial configuration",
        ))
        exported = subprocess.run(
            [relay, "export-vless", "--host", PUBLIC_NAME, "--port", str(https_port)],
            cwd=work, env=relay_env, check=True, capture_output=True, text=True, timeout=10,
        )
        lines = exported.stdout.splitlines()
        if len(lines) != 1 or any(character.isspace() for character in lines[0]):
            raise RuntimeError("export-vless must emit exactly one URI with no whitespace")
        try:
            share = urlsplit(lines[0])
            endpoint = (share.scheme, share.hostname, share.port)
            query = parse_qs(share.query, keep_blank_values=True, strict_parsing=True)
        except ValueError:
            raise RuntimeError("export-vless emitted an invalid URI") from None
        if (
            endpoint != ("vless", PUBLIC_NAME, https_port)
            or share.username != client_id
            or share.password is not None
            or share.path
        ):
            raise RuntimeError("export-vless did not emit the test endpoint and client")
        expected = {
            "encryption": "none", "security": "tls", "type": "ws",
            "host": PUBLIC_NAME, "sni": PUBLIC_NAME, "path": WS_PATH, "fp": "chrome",
        }
        # Reject unexpected and duplicate options, including ones this Xray config does not map.
        if query != {name: [value] for name, value in expected.items()}:
            raise RuntimeError("export-vless emitted unexpected connection options")
        options = {name: values[0] for name, values in query.items()}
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
