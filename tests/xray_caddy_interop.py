#!/usr/bin/env python3
"""End-to-end interoperability suite with real Qiankui, Xray-core, and Caddy binaries.

Covers:
  - P0: Native `qiankui` client -> real Caddy `@tunnel` (Caddyfile.example) -> `--h2c` relay:
        8 MiB upload + 8 MiB download SHA-256 parity, 4 concurrent streams, encrypted DNS,
        and wrong-token POST 404 parity with an ordinary POST 404.
  - P1: Real Xray-core (from `export-vless`) direct WS, Caddy WSS 8 MiB upload + 8 MiB download
        SHA-256 parity, and untrusted Caddy TLS certificate rejection.
  - P1: Real Xray-core SOCKS5 UDP/53 DNS -> Caddy WSS -> `--dns-upstream` mock resolver.
  - P1: Real Caddy `caddy reload` continuity (`stream_close_delay 5m`) for an active Xray WSS
        transfer plus a subsequent fresh WSS connection.
  - P1: Active-probe matrix on real Caddy (`Caddyfile.example` with `handle_errors`):
        404 GET parity across nonexistent path / plain GET compat / early-data header / bad key
        (zero Server/Via), mismatched Host check, and separate 502 parity with relay stopped.
"""

from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import struct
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
NATIVE_PATH = "/interop-native"
WS_PATH = "/interop-ws"
BULK_BYTES = 8 * 1024 * 1024


def available_port() -> int:
    with socket.socket() as sock:
        sock.bind((LOOPBACK, 0))
        return sock.getsockname()[1]


@contextmanager
def process(args, log: Path, env: dict[str, str], redact: tuple[str, ...]):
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
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)


def wait_ready(child: subprocess.Popen, name: str, check, timeout: float = 15.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status = child.poll()
        if status is not None:
            raise RuntimeError(f"{name} exited before it was ready (status {status})")
        ready = check()
        if ready:
            return ready
        time.sleep(0.05)
    raise RuntimeError(f"{name} did not become ready within {timeout}s")


@contextmanager
def listening_process(command, log: Path, env: dict[str, str], redact: tuple[str, ...], ready_message):
    # These daemons require a concrete port. Retry only an actual bind collision.
    for attempt in range(3):
        port = available_port()
        with process(command(port), log, env, redact) as child:
            try:
                wait_ready(child, log.stem, lambda: ready_message(port) in log.read_text(errors="replace"))
            except RuntimeError:
                if attempt < 2 and "address already in use" in log.read_text(errors="replace"):
                    continue
                raise
            yield child, port
            return


def relay_ports(log: Path):
    text = log.read_text(errors="replace")
    native = re.search(r"^Qiankui relay listening on 127\.0\.0\.1:(\d+) ", text, re.MULTILINE)
    compat = re.search(r"^Compat listener on 127\.0\.0\.1:(\d+)$", text, re.MULTILINE)
    if native and compat:
        return int(native[1]), int(compat[1])
    return None


def client_ports(log: Path):
    text = log.read_text(errors="replace")
    socks = re.search(r"^Qiankui socks5 listening on 127\.0\.0\.1:(\d+) -> group auto ", text, re.MULTILINE)
    dns = re.search(r"^Qiankui dns listening on 127\.0\.0\.1:(\d+)\b", text, re.MULTILINE)
    if socks and dns:
        return int(socks[1]), int(dns[1])
    return None


def make_test_certificate(work: Path, env: dict[str, str]) -> None:
    (work / "leaf.ext").write_text("subjectAltName=DNS:localhost,IP:127.0.0.1\n")
    commands = [
        ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-nodes", "-days", "1", "-subj", "/CN=Qiankui test CA",
         "-addext", "basicConstraints=critical,CA:TRUE",
         "-addext", "keyUsage=critical,keyCertSign,cRLSign",
         "-keyout", "ca.key", "-out", "ca.pem"],
        ["req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-nodes", "-subj", "/CN=localhost", "-keyout", "leaf.key", "-out", "leaf.csr"],
        ["x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
         "-CAcreateserial", "-days", "1", "-extfile", "leaf.ext", "-out", "leaf.pem"],
    ]
    for args in commands:
        subprocess.run(["openssl", *args], cwd=work, env=env, check=True, timeout=15,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def caddyfile(
    https_port: int,
    native_port: int,
    compat_port: int,
    site_dir: Path,
    admin_port: int,
    reload_marker: str = "rev-1",
    strip_stream_close_delay: bool = False,
) -> str:
    template = (ROOT / "deploy/caddy/Caddyfile.example").read_text(encoding="utf-8")
    before, marker, tail = template.partition("\t# @compat {")
    compat, blank, after = (marker + tail).partition("\n\n")
    if not marker or not blank or "\t# handle @compat {" not in compat:
        raise RuntimeError("Caddy template no longer contains the expected @compat blocks")
    enabled = "\n".join(line.replace("\t# ", "\t", 1) for line in compat.splitlines())
    if strip_stream_close_delay:
        enabled = "\n".join(
            line for line in enabled.splitlines() if "stream_close_delay" not in line
        )
    body = (
        (before + enabled + blank + after)
        .replace(
            "relay.example.com {",
            f"https://{PUBLIC_NAME}:{https_port} {{\n"
            f"\tbind {LOOPBACK}\n"
            f"\ttls leaf.pem leaf.key\n"
            f"\thandle /__interop_reload_probe {{\n"
            f"\t\trespond \"{reload_marker}\" 200\n"
            f"\t}}",
            1,
        )
        .replace("/replace-with-random-path", NATIVE_PATH)
        .replace("/replace-with-compat-path", WS_PATH)
        .replace("127.0.0.1:8443", f"{LOOPBACK}:{native_port}", 1)
        .replace("127.0.0.1:8444", f"{LOOPBACK}:{compat_port}", 1)
        .replace("/var/www/qiankui-site", str(site_dir))
    )
    if "/var/www/qiankui-site" in body:
        raise RuntimeError("failed to substitute static site directory in Caddyfile")
    return (
        "{\n"
        f"\tadmin {LOOPBACK}:{admin_port}\n"
        "\tauto_https off\n"
        "\tservers {\n"
        "\t\tprotocols h1 h2\n"
        "\t}\n"
        "}\n\n"
        + body
    )


class TcpEchoServer:
    """Loopback TCP echo server supporting 8 MiB half-close transfers and concurrency."""

    def __init__(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((LOOPBACK, 0))
        self._sock.listen(64)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        self._sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._echo, args=(conn,), daemon=True).start()

    @staticmethod
    def _echo(conn: socket.socket) -> None:
        try:
            conn.settimeout(25)
            while True:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                conn.sendall(chunk)
            try:
                conn.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        except OSError:
            pass
        finally:
            conn.close()

    def close(self) -> None:
        self._stop.set()
        self._sock.close()


def build_dns_response(query: bytes, answer_ip: bytes) -> bytes:
    """Builds a deterministic A-record DNS response for `query`."""
    pos = 12
    while pos < len(query):
        length = query[pos]
        pos += 1
        if length == 0:
            break
        pos += length
    q_end = pos + 4
    if q_end > len(query):
        return b""
    question = query[12:q_end]
    txid = query[:2]
    # QR=1, AA=1, RD=copied, RA=1, RCODE=0; QDCOUNT=1, ANCOUNT=1
    flags = 0x8580 if (query[2] & 0x01) else 0x8480
    header = txid + struct.pack("!HHHHH", flags, 1, 1, 0, 0)
    # Compression pointer 0xC00C -> QNAME, TYPE A (1), CLASS IN (1), TTL 60, RDLEN 4
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + answer_ip
    return header + question + answer


class MockDnsServer:
    """Minimal authoritative UDP DNS responder returning deterministic A records."""

    def __init__(self, answer_ip: bytes = b"\xc0\x00\x02\x2a") -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind((LOOPBACK, 0))
        self.port = self._sock.getsockname()[1]
        self.answer_ip = answer_ip
        self.queries = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        self._sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                packet, addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(packet) < 12:
                continue
            with self._lock:
                self.queries += 1
            resp = build_dns_response(packet, self.answer_ip)
            if resp:
                self._sock.sendto(resp, addr)

    def count(self) -> int:
        with self._lock:
            return self.queries

    def close(self) -> None:
        self._stop.set()
        self._sock.close()


def build_dns_query(domain: str, txid: bytes | None = None) -> tuple[bytes, bytes]:
    txid = txid or os.urandom(2)
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.strip(".").split("."))
    packet = txid + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0) + labels + b"\x00" + struct.pack("!HH", 1, 1)
    return txid, packet


def socks5_connect(proxy_port: int, target_host: str, target_port: int, timeout: float = 20.0) -> socket.socket:
    sock = socket.create_connection((LOOPBACK, proxy_port), timeout=timeout)
    sock.settimeout(timeout)
    sock.sendall(b"\x05\x01\x00")
    if recv_exact(sock, 2) != b"\x05\x00":
        sock.close()
        raise RuntimeError("SOCKS5 greeting rejected")
    ip_bytes = socket.inet_aton(target_host)
    sock.sendall(b"\x05\x01\x00\x01" + ip_bytes + struct.pack("!H", target_port))
    reply = recv_exact(sock, 4)
    if reply[0] != 5 or reply[1] != 0:
        sock.close()
        raise RuntimeError(f"SOCKS5 CONNECT failed with code {reply[1]}")
    atyp = reply[3]
    if atyp == 1:
        recv_exact(sock, 6)
    elif atyp == 3:
        n = recv_exact(sock, 1)[0]
        recv_exact(sock, n + 2)
    elif atyp == 4:
        recv_exact(sock, 18)
    else:
        sock.close()
        raise RuntimeError(f"unexpected SOCKS5 reply atyp {atyp}")
    return sock


def recv_exact(sock: socket.socket, n: int, *, deadline: float | None = None) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"deadline exceeded after {len(buf)}/{n} bytes")
            sock.settimeout(min(1.0, remaining))
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"EOF after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


def sendall_until(sock: socket.socket, data: bytes, deadline: float) -> None:
    view = memoryview(data)
    sent = 0
    while sent < len(view):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f"send deadline exceeded after {sent}/{len(view)} bytes")
        sock.settimeout(min(1.0, remaining))
        written = sock.send(view[sent:])
        if written <= 0:
            raise BrokenPipeError("socket send returned 0 bytes")
        sent += written


def socks5_bulk_echo(
    proxy_port: int,
    echo_port: int,
    total_bytes: int,
    label: str,
    *,
    sync_barrier: threading.Barrier | None = None,
    concurrency_state: tuple[threading.Lock, list[int]] | None = None,
) -> None:
    """Streams `total_bytes` upload, verifies SHA-256 of echoed download, and checks EOF."""
    seed = os.urandom(32)
    expected = hashlib.sha256()
    received = hashlib.sha256()
    received_bytes = [0]
    saw_eof = [False]
    err: list[BaseException] = []

    sock = socks5_connect(proxy_port, LOOPBACK, echo_port, timeout=30.0)
    entered_concurrency = False
    try:
        if concurrency_state is not None:
            lock, counters = concurrency_state
            with lock:
                counters[0] += 1
                if counters[0] > counters[1]:
                    counters[1] = counters[0]
            entered_concurrency = True

        def reader() -> None:
            try:
                while True:
                    chunk = sock.recv(65536)
                    if not chunk:
                        saw_eof[0] = True
                        break
                    received.update(chunk)
                    received_bytes[0] += len(chunk)
            except BaseException as exc:  # pragma: no cover - surfaced below
                err.append(exc)

        t = threading.Thread(target=reader, daemon=True)
        t.start()

        # Deterministic fast chunk generation (~64 KiB block repeated with counter tag).
        base_block = (seed * 2048)[:65532]
        sent = 0
        seq = 0
        synced = False
        while sent < total_bytes:
            want = min(65536, total_bytes - sent)
            block = struct.pack("!I", seq) + base_block
            piece = block[:want]
            expected.update(piece)
            sock.sendall(piece)
            sent += want
            seq += 1
            if sync_barrier is not None and not synced:
                synced = True
                sync_barrier.wait(timeout=15.0)
        try:
            sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        t.join(timeout=30.0)
        if t.is_alive():
            raise RuntimeError(f"{label}: timed out waiting for echoed bytes/EOF ({received_bytes[0]}/{total_bytes})")
        if err:
            raise RuntimeError(f"{label}: reader error: {err[0]}") from err[0]
        if received_bytes[0] != total_bytes:
            raise RuntimeError(f"{label}: byte count mismatch ({received_bytes[0]}/{total_bytes} bytes)")
        if not saw_eof[0]:
            raise RuntimeError(f"{label}: peer did not close cleanly after half-close")
        if received.digest() != expected.digest():
            raise RuntimeError(f"{label}: SHA-256 mismatch across {total_bytes} bytes")
    finally:
        if entered_concurrency and concurrency_state is not None:
            lock, counters = concurrency_state
            with lock:
                counters[0] -= 1
        sock.close()


def socks5_udp_dns(proxy_port: int, domain: str, expected_ip: bytes) -> None:
    """Sends a real UDP/53 DNS query through Xray's SOCKS5 UDP ASSOCIATE."""
    ctrl = socket.create_connection((LOOPBACK, proxy_port), timeout=10.0)
    ctrl.settimeout(10.0)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.settimeout(10.0)
    try:
        ctrl.sendall(b"\x05\x01\x00")
        if recv_exact(ctrl, 2) != b"\x05\x00":
            raise RuntimeError("SOCKS5 UDP greeting rejected")
        ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        head = recv_exact(ctrl, 4)
        if head[0] != 5 or head[1] != 0 or head[3] != 1:
            raise RuntimeError(f"SOCKS5 UDP ASSOCIATE failed: {head!r}")
        relay_ip = socket.inet_ntoa(recv_exact(ctrl, 4))
        relay_port = struct.unpack("!H", recv_exact(ctrl, 2))[0]

        _txid, query = build_dns_query(domain)
        expected_resp = build_dns_response(query, expected_ip)
        # RFC 1928 UDP header: RSV(2) FRAG(1) ATYP=1 DST.ADDR(127.0.0.1) DST.PORT(53)
        udp_frame = b"\x00\x00\x00\x01" + socket.inet_aton(LOOPBACK) + struct.pack("!H", 53) + query
        udp.sendto(udp_frame, (relay_ip, relay_port))
        packet, _ = udp.recvfrom(4096)
        if len(packet) < 10 or packet[:4] != b"\x00\x00\x00\x01":
            raise RuntimeError(f"unexpected SOCKS5 UDP reply header: {packet[:10]!r}")
        dns_resp = packet[10:]
        if dns_resp != expected_resp:
            raise RuntimeError(f"Xray UDP/53 DNS response mismatch: {dns_resp.hex()} != {expected_resp.hex()}")
    finally:
        udp.close()
        ctrl.close()


def direct_udp_dns(dns_port: int, domain: str, expected_ip: bytes) -> None:
    _txid, query = build_dns_query(domain)
    expected_resp = build_dns_response(query, expected_ip)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.settimeout(10.0)
    try:
        udp.sendto(query, (LOOPBACK, dns_port))
        resp, _ = udp.recvfrom(4096)
        if resp != expected_resp:
            raise RuntimeError(f"native DNS response mismatch: {resp.hex()} != {expected_resp.hex()}")
    finally:
        udp.close()


def raw_tls_http(
    https_port: int, ca_file: Path, req_bytes: bytes, sni: str = PUBLIC_NAME
) -> tuple[str, list[tuple[str, str]], bytes]:
    ctx = ssl.create_default_context(cafile=str(ca_file))
    ctx.set_alpn_protocols(["http/1.1"])
    with socket.create_connection((LOOPBACK, https_port), timeout=10.0) as raw:
        with ctx.wrap_socket(raw, server_hostname=sni) as tls:
            tls.settimeout(5.0)
            tls.sendall(req_bytes)
            chunks = bytearray()
            content_length: int | None = None
            header_end: int | None = None
            while True:
                try:
                    data = tls.recv(4096)
                except socket.timeout:
                    if header_end is not None and content_length is not None and len(chunks) - header_end == content_length:
                        break
                    raise RuntimeError(f"timed out reading HTTP response after {len(chunks)} bytes")
                if not data:
                    break
                chunks.extend(data)
                if header_end is None:
                    sep = chunks.find(b"\r\n\r\n")
                    if sep != -1:
                        header_end = sep + 4
                        head_lines = bytes(chunks[:sep]).decode("latin1").split("\r\n")[1:]
                        for line in head_lines:
                            if ":" in line:
                                k, v = line.split(":", 1)
                                if k.strip().lower() == "content-length":
                                    if content_length is not None:
                                        raise RuntimeError("duplicate Content-Length header")
                                    content_length = int(v.strip())
                if header_end is not None and content_length is not None:
                    if len(chunks) - header_end >= content_length:
                        break
            raw_resp = bytes(chunks)
    if header_end is None:
        raise RuntimeError(f"malformed HTTP response without header terminator: {raw_resp!r}")
    head_b = raw_resp[: header_end - 4]
    body_b = raw_resp[header_end:]
    if content_length is not None and len(body_b) != content_length:
        raise RuntimeError(
            f"HTTP framing length mismatch: got {len(body_b)} body bytes, Content-Length={content_length}"
        )
    lines = head_b.decode("latin1").split("\r\n")
    status = lines[0]
    header_pairs: list[tuple[str, str]] = []
    for ln in lines[1:]:
        if ":" not in ln:
            raise RuntimeError(f"malformed HTTP header line: {ln!r}")
        name, value = ln.split(":", 1)
        key = name.strip().lower()
        if key in ("date", "connection"):
            continue
        header_pairs.append((key, value.strip()))
    header_pairs.sort()
    return status, header_pairs, body_b


def assert_no_proxy_headers(label: str, headers: list[tuple[str, str]]) -> None:
    names = {name for name, _value in headers}
    for forbidden in ("server", "via"):
        if forbidden in names:
            raise RuntimeError(f"{label}: leaked forbidden header {forbidden!r} in {headers}")


def verify_active_probe_404_matrix(https_port: int, ca_file: Path) -> None:
    ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
    get_probes = {
        "get-404-miss": f"GET /does-not-exist-404 HTTP/1.1\r\nHost: {PUBLIC_NAME}\r\nConnection: close\r\n\r\n".encode(),
        "get-compat-plain": f"GET {WS_PATH} HTTP/1.1\r\nHost: {PUBLIC_NAME}\r\nConnection: close\r\n\r\n".encode(),
        "get-compat-earlydata": (
            f"GET {WS_PATH} HTTP/1.1\r\nHost: {PUBLIC_NAME}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {ws_key}\r\n"
            f"Sec-WebSocket-Protocol: earlydata\r\n\r\n"
        ).encode(),
        "get-compat-badkey": (
            f"GET {WS_PATH} HTTP/1.1\r\nHost: {PUBLIC_NAME}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: not-24-bytes\r\n\r\n"
        ).encode(),
    }
    sigs = {}
    for name, req in get_probes.items():
        status, headers, body = raw_tls_http(https_port, ca_file, req)
        assert_no_proxy_headers(name, headers)
        if not status.startswith("HTTP/1.1 404") or body != b"":
            raise RuntimeError(f"{name}: expected empty 404, got {status!r} len={len(body)}")
        sigs[name] = (status, headers, body)
    baseline = sigs["get-404-miss"]
    for name, sig in sigs.items():
        if sig != baseline:
            raise RuntimeError(f"404 probe parity mismatch on {name}: {sig} != {baseline}")
    print("ok    Caddy 404 GET probe matrix has exact status/header/body parity and zero Server/Via")

    # Wrong-token POST on @tunnel vs ordinary POST 404 parity (Opus P0 #9).
    post_miss = raw_tls_http(
        https_port,
        ca_file,
        f"POST /does-not-exist-404 HTTP/1.1\r\nHost: {PUBLIC_NAME}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode(),
    )
    post_bad_tok = raw_tls_http(
        https_port,
        ca_file,
        (
            f"POST {NATIVE_PATH} HTTP/1.1\r\nHost: {PUBLIC_NAME}\r\nAuthorization: Bearer wrong-token\r\n"
            f"Content-Length: 0\r\nConnection: close\r\n\r\n"
        ).encode(),
    )
    assert_no_proxy_headers("post-miss", post_miss[1])
    assert_no_proxy_headers("post-bad-token", post_bad_tok[1])
    if post_miss != post_bad_tok or not post_miss[0].startswith("HTTP/1.1 404") or post_miss[2] != b"":
        raise RuntimeError(f"POST wrong-token parity mismatch: {post_bad_tok} != {post_miss}")
    print("ok    Caddy @tunnel wrong-token POST matches ordinary POST 404 byte-for-byte")

    # L9 observation: mismatched Host header on HTTPS listener.
    wrong_host = raw_tls_http(
        https_port,
        ca_file,
        b"GET / HTTP/1.1\r\nHost: wrong.invalid\r\nConnection: close\r\n\r\n",
    )
    print(f"info  Caddy mismatched-Host probe: status={wrong_host[0]!r} hdrs={wrong_host[1]} body_len={len(wrong_host[2])}")


def verify_relay_down_502_matrix(https_port: int, ca_file: Path, native_token: str) -> None:
    ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
    compat_req = (
        f"GET {WS_PATH} HTTP/1.1\r\nHost: {PUBLIC_NAME}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {ws_key}\r\n\r\n"
    ).encode()
    native_req = (
        f"POST {NATIVE_PATH} HTTP/1.1\r\nHost: {PUBLIC_NAME}\r\nAuthorization: Bearer {native_token}\r\n"
        f"Content-Length: 0\r\nConnection: close\r\n\r\n"
    ).encode()
    for name, req in (("compat-502", compat_req), ("native-502", native_req)):
        status, headers, body = raw_tls_http(https_port, ca_file, req)
        assert_no_proxy_headers(name, headers)
        if not status.startswith("HTTP/1.1 502") or body != b"":
            raise RuntimeError(f"{name}: expected empty 502 with no Server/Via, got {status!r} hdrs={headers} body={body!r}")
    print("ok    Caddy returns empty 502 with zero Server/Via when relay is stopped")


def xray_config(work: Path, share, options: dict[str, str], mode: str, compat_port: int, socks_port: int) -> dict:
    use_tls = mode != "ws"
    stream: dict = {
        "network": options["type"],
        "security": options["security"] if use_tls else "none",
        "wsSettings": {"host": options["host"], "path": options["path"]},
    }
    if use_tls:
        tls: dict = {
            "serverName": options["sni"],
            "fingerprint": options["fp"],
            "disableSystemRoot": True,
        }
        if mode == "wss":
            tls["certificates"] = [{"certificateFile": str(work / "ca.pem"), "usage": "verify"}]
        stream["tlsSettings"] = tls
    return {
        "log": {"loglevel": "info"},
        "inbounds": [
            {
                "listen": LOOPBACK,
                "port": socks_port,
                "protocol": "socks",
                "settings": {"udp": True, "ip": LOOPBACK},
            }
        ],
        "outbounds": [
            {
                "protocol": "vless",
                "settings": {
                    "address": LOOPBACK,
                    "port": share.port if use_tls else compat_port,
                    "id": share.username,
                    "encryption": options["encryption"],
                },
                "streamSettings": stream,
            }
        ],
    }


def check_xray_mode(
    xray: Path,
    caddy: Path,
    caddy_config: Path,
    caddy_log: Path,
    admin_port: int,
    https_port: int,
    native_port: int,
    compat_port: int,
    site_dir: Path,
    work: Path,
    env: dict[str, str],
    redact: tuple[str, ...],
    share,
    options: dict[str, str],
    echo_port: int,
    dns_server: MockDnsServer,
    mode: str,
    strip_stream_close_delay: bool = False,
    expect_reload_drop: bool = False,
) -> None:
    config_file = work / f"xray-{mode}.json"
    log = work / f"xray-{mode}.log"

    def command(port: int):
        config_file.write_text(json.dumps(xray_config(work, share, options, mode, compat_port, port)))
        return [str(xray), "run", "-c", str(config_file)]

    with listening_process(
        command, log, env, redact, lambda port: f"listening tcp on {LOOPBACK}:{port}"
    ) as (child, socks_port):
        if mode == "untrusted-wss":
            try:
                socks5_bulk_echo(socks_port, echo_port, 1024, "untrusted-wss")
            except (RuntimeError, OSError, EOFError):
                pass
            else:
                raise RuntimeError("WSS accepted an untrusted Caddy certificate")
            wait_ready(
                child,
                "Xray certificate rejection",
                lambda: "certificate signed by unknown authority" in log.read_text(errors="replace"),
                timeout=3.0,
            )
            print("ok    Xray rejects the untrusted Caddy TLS certificate")
            return

        if mode == "ws":
            socks5_bulk_echo(socks_port, echo_port, 256 * 1024, "xray-ws")
            print("ok    Xray direct WS relays 256 KiB echo cleanly")
            return

        # Full WSS checks: 8 MiB upload+download (Opus #10), UDP/53 DNS (Opus #11 / Astra E2),
        # and real `caddy reload` active-stream continuity (Astra N7).
        if not expect_reload_drop:
            socks5_bulk_echo(socks_port, echo_port, BULK_BYTES, "xray-wss-8mib")
            print("ok    Xray Caddy WSS relays 8 MiB upload + 8 MiB download with exact SHA-256")

            before_dns = dns_server.count()
            socks5_udp_dns(socks_port, "interop-xray.test", dns_server.answer_ip)
            after_dns = dns_server.count()
            if after_dns != before_dns + 1:
                raise RuntimeError(
                    f"Xray UDP/53 DNS expected exactly +1 upstream query, got {before_dns} -> {after_dns}"
                )
            print(f"ok    Xray Caddy WSS relays UDP/53 DNS byte-for-byte (upstream queries {before_dns} -> {after_dns})")

        # Astra N7 + Opus P1: Hold an active WSS transfer across an effective `caddy reload`
        # with an observable semantic route change and confirm the new config actually loaded.
        probe_req = f"GET /__interop_reload_probe HTTP/1.1\r\nHost: {PUBLIC_NAME}\r\nConnection: close\r\n\r\n".encode()
        pre_status, pre_hdrs, pre_body = raw_tls_http(https_port, work / "ca.pem", probe_req)
        assert_no_proxy_headers("reload-probe-pre", pre_hdrs)
        if not pre_status.startswith("HTTP/1.1 200") or pre_body != b"rev-1":
            raise RuntimeError(f"unexpected pre-reload probe response: {pre_status!r} {pre_body!r}")

        sock = socks5_connect(socks_port, LOOPBACK, echo_port, timeout=20.0)
        try:
            chunk1 = os.urandom(64 * 1024)
            sock.sendall(chunk1)
            if recv_exact(sock, len(chunk1)) != chunk1:
                raise RuntimeError("pre-reload WSS chunk mismatch")

            log_offset = caddy_log.stat().st_size if caddy_log.exists() else 0
            caddy_config.write_text(
                caddyfile(
                    https_port, native_port, compat_port, site_dir, admin_port,
                    reload_marker="rev-2",
                    strip_stream_close_delay=strip_stream_close_delay,
                ),
                encoding="utf-8",
            )
            subprocess.run(
                [str(caddy), "validate", "--adapter", "caddyfile", "--config", str(caddy_config)],
                cwd=work, env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=10,
            )
            subprocess.run(
                [
                    str(caddy), "reload", "--force", "--adapter", "caddyfile",
                    "--config", str(caddy_config), "--address", f"{LOOPBACK}:{admin_port}",
                ],
                cwd=work, env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=10,
            )

            post_status, post_hdrs, post_body = raw_tls_http(https_port, work / "ca.pem", probe_req)
            assert_no_proxy_headers("reload-probe-post", post_hdrs)
            if not post_status.startswith("HTTP/1.1 200") or post_body != b"rev-2":
                raise RuntimeError(
                    f"Caddy reload did not activate new config: got {post_status!r} {post_body!r}"
                )
            reload_log = caddy_log.read_text(errors="replace")[log_offset:]
            if "config is unchanged" in reload_log:
                raise RuntimeError("Caddy skipped reload ('config is unchanged')")
            if "load complete" not in reload_log:
                raise RuntimeError(f"Caddy log did not confirm config load complete: {reload_log[-400:]!r}")

            if expect_reload_drop:
                # Negative control (Opus P2-2): with stream_close_delay stripped, Caddy
                # must drop the active WSS stream promptly on reload. A single absolute
                # 5-second deadline bounds every send, recv, and sleep so slow echoes or
                # post-deadline EOFs can never slip past the window.
                dropped = False
                deadline = time.monotonic() + 5.0
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    try:
                        chunk2 = os.urandom(64 * 1024)
                        sendall_until(sock, chunk2, deadline)
                        if recv_exact(sock, len(chunk2), deadline=deadline) != chunk2:
                            raise RuntimeError("negative-control active WSS stream returned corrupted bytes")
                    except (EOFError, ConnectionResetError, BrokenPipeError):
                        if time.monotonic() <= deadline:
                            dropped = True
                        break
                    except (TimeoutError, socket.timeout):
                        if time.monotonic() >= deadline:
                            break
                        continue
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    time.sleep(min(0.1, remaining))
                if not dropped:
                    raise RuntimeError(
                        "negative-control failed: active Xray WSS stream survived 5s after reload without stream_close_delay"
                    )
            else:
                chunk2 = os.urandom(64 * 1024)
                sock.sendall(chunk2)
                if recv_exact(sock, len(chunk2)) != chunk2:
                    raise RuntimeError("post-reload active WSS chunk mismatch")
                sock.shutdown(socket.SHUT_WR)
                if sock.recv(1) != b"":
                    raise RuntimeError("post-reload active WSS stream did not end cleanly after half-close")
        finally:
            sock.close()

        # Fresh connection AFTER reload must also succeed.
        socks5_bulk_echo(socks_port, echo_port, 64 * 1024, "xray-wss-post-reload")
        if expect_reload_drop:
            print("ok    Negative control: stripping stream_close_delay drops active Xray WSS on `caddy reload` (rev-1 -> rev-2) while new connections succeed")
        else:
            print("ok    Active Xray WSS transfer survives effective `caddy reload` (rev-1 -> rev-2) and new connections succeed")


def test_interop(
    client: Path,
    relay: Path,
    xray: Path,
    caddy: Path,
    *,
    strip_stream_close_delay: bool = False,
    reload_negative_control: bool = False,
) -> None:
    if reload_negative_control:
        strip_stream_close_delay = True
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
            "QIANKUI_TOKEN": native_token,
            "QIANKUI_RELAY_PATH": NATIVE_PATH,
            "QIANKUI_COMPAT_WS_UUID": client_id,
            "QIANKUI_COMPAT_WS_PATH": WS_PATH,
        }
        make_test_certificate(work, env)

        site_dir = work / "site"
        site_dir.mkdir()
        (site_dir / "index.html").write_text("ok\n", encoding="utf-8")

        echo = TcpEchoServer()
        stack.callback(echo.close)
        dns_server = MockDnsServer(answer_ip=b"\xc0\x00\x02\x2a")
        stack.callback(dns_server.close)
        domestic_dns = MockDnsServer(answer_ip=b"\xc0\x00\x02\x63")
        stack.callback(domestic_dns.close)

        relay_log = work / "relay.log"
        relay_child = stack.enter_context(
            process(
                [
                    str(relay), "--h2c", "--listen", f"{LOOPBACK}:0",
                    "--compat-ws-listen", f"{LOOPBACK}:0",
                    "--dns-upstream", f"{LOOPBACK}:{dns_server.port}",
                    "--allow-private", "--ports", str(echo.port),
                ],
                relay_log, relay_env, redact,
            )
        )
        native_port, compat_port = wait_ready(relay_child, "qiankui-relay", lambda: relay_ports(relay_log))

        site_body = b"<!doctype html><title>qiankui-interop-site</title>\n"
        (site_dir / "index.html").write_bytes(site_body)
        caddy_config = work / "Caddyfile"
        caddy_log = work / "caddy.log"
        admin_port = available_port()

        def caddy_command(port: int):
            caddy_config.write_text(
                caddyfile(
                    port, native_port, compat_port, site_dir, admin_port,
                    reload_marker="rev-1",
                    strip_stream_close_delay=strip_stream_close_delay,
                ),
                encoding="utf-8",
            )
            subprocess.run(
                [str(caddy), "validate", "--adapter", "caddyfile", "--config", str(caddy_config)],
                cwd=work, env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=10,
            )
            return [str(caddy), "run", "--adapter", "caddyfile", "--config", str(caddy_config)]

        _, https_port = stack.enter_context(
            listening_process(
                caddy_command, caddy_log, env, redact,
                lambda _port: "serving initial configuration",
            )
        )
        print("ok    Caddyfile.example validated and started with Caddy")

        # Verify static site root substitution is genuinely active (Opus P2-3).
        root_status, root_hdrs, root_body = raw_tls_http(
            https_port,
            work / "ca.pem",
            f"GET / HTTP/1.1\r\nHost: {PUBLIC_NAME}\r\nConnection: close\r\n\r\n".encode(),
        )
        assert_no_proxy_headers("static-root", root_hdrs)
        if not root_status.startswith("HTTP/1.1 200") or root_body != site_body:
            raise RuntimeError(f"static site root did not serve site_dir/index.html: {root_status!r} {root_body!r}")
        print("ok    Caddy static site root serves site_dir/index.html with zero Server/Via")

        # --- P0 (Opus #9): Native qiankui client -> real Caddy @tunnel -> --h2c relay ---
        if not reload_negative_control:
            client_toml = work / "client.toml"
            client_toml.write_text(
                f'[[relays]]\nname = "caddy"\ntransport = "h2-stream"\n'
                f'endpoint = "https://{PUBLIC_NAME}:{https_port}"\n'
                f'ca = "ca.pem"\nca_mode = "custom_only"\n'
                f'token = "{native_token}"\npath = "{NATIVE_PATH}"\n\n'
                f'[[groups]]\nname = "auto"\nmembers = ["caddy"]\non_failure = "reject"\n\n'
                f'[[inbounds]]\nname = "auto"\nlisten = "{LOOPBACK}:0"\ngroup = "auto"\n\n'
                f'[dns]\nlisten = "{LOOPBACK}:0"\nrelay_group = "auto"\n'
                f'domestic_upstreams = ["{LOOPBACK}:{domestic_dns.port}"]\n',
                encoding="utf-8",
            )
            client_log = work / "client.log"
            client_child = stack.enter_context(
                process([str(client), "--config", str(client_toml)], client_log, env, redact)
            )
            native_socks_port, native_dns_port = wait_ready(
                client_child, "qiankui", lambda: client_ports(client_log)
            )

            socks5_bulk_echo(native_socks_port, echo.port, BULK_BYTES, "native-caddy-8mib")
            print("ok    Native qiankui -> real Caddy @tunnel -> h2c relays 8 MiB upload+download with exact SHA-256")

            conc_barrier = threading.Barrier(4)
            conc_state = (threading.Lock(), [0, 0])
            with ThreadPoolExecutor(max_workers=4) as pool:
                futs = [
                    pool.submit(
                        socks5_bulk_echo,
                        native_socks_port,
                        echo.port,
                        512 * 1024,
                        f"native-concurrent-{i}",
                        sync_barrier=conc_barrier,
                        concurrency_state=conc_state,
                    )
                    for i in range(4)
                ]
                for f in futs:
                    f.result()
            if conc_state[1][1] != 4:
                raise RuntimeError(f"expected 4 simultaneously active streams, observed peak={conc_state[1][1]}")
            print("ok    Native qiankui -> real Caddy handles 4 simultaneously overlapping streams cleanly")

            before_native_dns = dns_server.count()
            direct_udp_dns(native_dns_port, "interop-native.test", dns_server.answer_ip)
            after_native_dns = dns_server.count()
            if after_native_dns != before_native_dns + 1:
                raise RuntimeError(
                    f"Native encrypted DNS expected exactly +1 upstream query, got {before_native_dns} -> {after_native_dns}"
                )
            print(f"ok    Native qiankui -> real Caddy relays encrypted DNS byte-for-byte (upstream queries {before_native_dns} -> {after_native_dns})")

        # --- Exported URI validation ---
        exported = subprocess.run(
            [str(relay), "export-vless", "--host", PUBLIC_NAME, "--port", str(https_port)],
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
        if query != {name: [value] for name, value in expected.items()}:
            raise RuntimeError("export-vless emitted unexpected connection options")
        options = {name: values[0] for name, values in query.items()}

        if reload_negative_control:
            check_xray_mode(
                xray, caddy, caddy_config, caddy_log, admin_port, https_port, native_port, compat_port,
                site_dir, work, env, redact, share, options, echo.port, dns_server, "wss",
                strip_stream_close_delay=True,
                expect_reload_drop=True,
            )
            return

        # --- Active probe 404 & wrong-token parity (Opus #9, #12) ---
        verify_active_probe_404_matrix(https_port, work / "ca.pem")

        # --- Real Xray-core WS, WSS (8 MiB + UDP/53 + reload), untrusted WSS ---
        for mode in ("ws", "wss", "untrusted-wss"):
            check_xray_mode(
                xray, caddy, caddy_config, caddy_log, admin_port, https_port, native_port, compat_port,
                site_dir, work, env, redact, share, options, echo.port, dns_server, mode,
                strip_stream_close_delay=strip_stream_close_delay,
            )

        # --- Separate 502 assertion with relay stopped (Opus #12) ---
        relay_child.terminate()
        relay_child.wait(timeout=10)
        verify_relay_down_502_matrix(https_port, work / "ca.pem", native_token)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for binary in ("client", "relay", "xray", "caddy"):
        parser.add_argument(f"--{binary}", type=Path, required=True)
    parser.add_argument(
        "--strip-stream-close-delay",
        action="store_true",
        help="Negative-control mode: strip stream_close_delay from @compat to prove reload drops active WSS.",
    )
    parser.add_argument(
        "--reload-negative-control",
        action="store_true",
        help="Run only the reload negative-control assertion: prove stripping stream_close_delay drops active WSS while new connections succeed.",
    )
    args = parser.parse_args()
    test_interop(
        args.client.resolve(),
        args.relay.resolve(),
        args.xray.resolve(),
        args.caddy.resolve(),
        strip_stream_close_delay=args.strip_stream_close_delay,
        reload_negative_control=args.reload_negative_control,
    )


if __name__ == "__main__":
    main()
