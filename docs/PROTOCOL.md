# Qiankui Wire Protocol Specification (v2 Draft)

**English** | [简体中文](zh-CN/PROTOCOL.md)

This document defines the transport-level contract for Qiankui `v2` multiplexed streams alongside the legacy `v1` HTTP/1.1 `CONNECT` carrier. It is the canonical specification for client and relay implementations starting in `v0.2`.

## 1. Design Principles

1. **No custom cryptography**: All confidentiality, integrity, and server authentication are provided by standard TLS 1.3 (or TLS 1.2/1.3 as configured). Early data (TLS `0-RTT`) MUST remain disabled on authenticated tunnel requests to prevent replay attacks.
2. **Explicit in-band status**: A relay MUST NOT report stream establishment success until authentication, egress policy authorization, and outbound connection establishment (for TCP) have all succeeded.
3. **Silent non-tunnel behavior**: When deployed behind a standard web front door (such as Caddy) or in standalone fallback mode, unauthenticated or non-matching HTTP requests MUST NOT disclose proxy identity via `401 Unauthorized` or proxy-specific headers. Clients MUST treat non-protocol HTTP responses as `UnexpectedResponse` rather than assuming an explicit authentication error code.
4. **Bounded resources**: Every frame, preamble, credential, and concurrent stream is strictly bounded to prevent memory exhaustion on both public relays and resource-constrained embedded routers.

## 2. Carriers

### 2.1 `h1-connect` (Legacy v1)

- TLS 1.3 (ALPN `http/1.1`), single TCP stream per TLS connection.
- `CONNECT <authority> HTTP/1.1` with `Authorization: Bearer <token>`.
- A relay MUST verify the credential before it examines `<authority>`. A client can therefore test its credential with a destination that is never valid (`qiankui.invalid:0`): `401` means rejected, `400` means accepted, and the relay connects to nothing.
- Retained for backward compatibility and fault isolation. A relay MAY disable this carrier (`qiankui-relay --h2-only`): it then offers only ALPN `h2` and closes connections that did not negotiate `h2` without sending a response.

### 2.2 `h2-stream` (Primary v2)

- TLS 1.3 (client advertises TLS 1.2 + 1.3 and ALPN `["h2", "http/1.1"]`), HTTP/2 full-duplex `POST <configured-path>`.
- Designed to operate seamlessly behind a standard reverse proxy (e.g. Caddy terminating public TLS on port `443` and forwarding the configured path via unbuffered `h2c` to `127.0.0.1`).
- Authentication header (configurable header name, default `Authorization: Bearer <token>`) MUST be marked `never_indexed` in HPACK to avoid dynamic table persistence.
- Request body carries the v2 stream preamble followed by stream payload.
- Response headers return HTTP `200 OK` (`content-type: application/octet-stream`) only after authentication succeeds; response body begins with the v2 status byte followed by downstream payload.

## 3. v2 Stream Framing

### 3.1 Client Stream Preamble

All multi-byte integers are big-endian (network byte order).

```text
+--------+--------+--------+------------+-------------+-------------+
|  ver   |  cmd   | pad_len|  padding   | cmd_payload |   stream    |
|  (1B)  |  (1B)  |  (2B)  | (pad_len B)|  (variable) |    data     |
+--------+--------+--------+------------+-------------+-------------+
```

- `ver`: Protocol version (`0x02`).
- `cmd`: Command code:
  - `0x01` (`TCP`): Open an outbound TCP stream to `Target`.
  - `0x02` (`DNS`): Multiplexed DNS query/response stream (length-prefixed DNS wire messages).
  - `0x03` (`PING`): End-to-end health probe echoing an opaque nonce.
- `pad_len`: Unsigned 16-bit integer (`0..=1024`). Reserved for optional stream-start padding; `0` in initial `v0.2` implementations. Relays MUST read and discard `pad_len` bytes before parsing `cmd_payload` and MUST reject `pad_len > 1024`.

### 3.2 `cmd = 0x01` (`TCP`) Payload

```text
+--------+--------------+--------+
|  atyp  |     addr     |  port  |
|  (1B)  |  (variable)  |  (2B)  |
+--------+--------------+--------+
```

- `atyp = 0x01`: 4-byte IPv4 address.
- `atyp = 0x03`: 1-byte length `N` (`1..=253`) followed by `N` ASCII hostname bytes (no whitespace, control chars, or slashes).
- `atyp = 0x04`: 16-byte IPv6 address.
- `port`: Non-zero 16-bit unsigned port (`1..=65535`).

### 3.3 `cmd = 0x02` (`DNS`) Framing

After the preamble (empty `cmd_payload`), both directions exchange length-prefixed standard DNS wire messages (RFC 1035 TCP framing):

```text
+----------+----------------------+
| msg_len  |    DNS wire bytes    |
|  (2B BE) |     (msg_len B)      |
+----------+----------------------+
```

- Maximum `msg_len`: `4096` bytes. Relays forward each query to a configured trusted upstream resolver (never exposing arbitrary public UDP port 53 forwarding) and write back the corresponding length-prefixed DNS response.

### 3.4 `cmd = 0x03` (`PING`) Payload

- `cmd_payload`: 8-byte opaque client nonce.
- Relay replies with status `0x00` followed immediately by the same 8-byte nonce and closes the stream cleanly (`END_STREAM`).

### 3.5 Server In-Band Status Byte

Immediately after accepting an authenticated v2 stream and executing the command setup (e.g., egress policy check and outbound TCP dial), the relay sends a 1-byte status code at the start of the response body:

| Code | Meaning | Client Action |
|---|---|---|
| `0x00` | `OK` | Begin bidirectional streaming (or DNS message exchange / read PING nonce) |
| `0x01` | `PolicyDenied` | Map to `PolicyDenied` (do NOT fail over to another relay) |
| `0x02` | `TargetDnsFailed` | Map to `TargetDnsFailed` (target-scoped, do NOT mark relay unhealthy) |
| `0x03` | `TargetConnectFailed` | Map to `TargetConnectFailed` (target-scoped, do NOT mark relay unhealthy) |
| `0x04` | `UnsupportedCommand` | Map to `UnsupportedCapability` |
| `0x05` | `Overloaded` | Map to `RelayOverloaded` (backoff / try healthy peer in group) |

## 4. Half-Close, Cancellation, and Flow Control

- **Half-close**: Local client EOF sends HTTP/2 `END_STREAM` on the request stream while continuing to read downstream data until the relay sends `END_STREAM` on the response stream.
- **Abrupt reset**: Error or cancellation triggers `RST_STREAM` and MUST release all local buffer budgets and flow-control capacity.
- **Flow control**: Implementations MUST only call `release_capacity` after bytes have been written downstream or accounted against a bounded buffer budget, and MUST use `reserve_capacity` / `poll_capacity` before sending `DATA` frames.

## 5. Multi-Credential Authentication & Rotation

- Relays authenticate against a set of named credentials (`id` + SHA-256 digest only; plaintext secrets are not retained in relay memory).
- Multiple active credentials allow per-device revocation and zero-downtime key rotation with overlapping validity windows.
- Operational logs MAY record non-sensitive credential IDs on authorization failures or connection limits, and MUST NEVER log raw tokens or destination hostnames.
