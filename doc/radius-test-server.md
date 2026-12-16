# RADIUS test server (`tests/radius-server.py`)

A minimal RADIUS server written in Python 3 (stdlib only) used by the test suite
to craft responses that a real server such as FreeRADIUS would not produce, and
to exercise client behavior (delivery, non-blocking sends) without root or a
real `radiusd`/`freeradius` in `PATH`. Currently used by:

- `tests/msg-auth-tests.sh` — Message-Authenticator handling (Access-Request/Accept,
  Access-Reject and Access-Challenge via `--reply-code`)
- `tests/acct-async-tests.sh` — `rc_acct_async()` delivery and non-blocking return
  (Accounting-Request/Response, `--no-reply`)
- `tests/request-async-validation-tests.sh` — reply validation on the
  `RADCLI_REQUEST_SENDONLY` path (`--stale-truncated`,
  `--short-datagrams-first`, `--spoof-source`, `--spoof-address`,
  `--other-port-first`, `--bad-resp-auth`, `--forged-first`, `--msg-auth`)
- `tests/request-reply-code-tests.sh` — `radcli_request_code()` after a
  rejected reply (`--reply-code`)
- `tests/request-stray-reply-tests.sh` — reply validation on the blocking
  path (`--stray-first`, `--stale-truncated`, `--short-datagrams-first`,
  `--spoof-source`, `--spoof-address`, `--other-port-first`, `--bad-resp-auth`,
  `--forged-first`, `--msg-auth`)
- `tests/request-servers-file-tests.sh` — radcli2 requests keyed with a
  secret from a `servers` file (`--verify-request`, `--reply-tunnel-password`,
  `--no-reply`)

## Invocation

```
python3 tests/radius-server.py [--port PORT] [--secret SECRET] \
                               [--msg-auth MODE] [--no-reply]
                               [--stale-truncated] [--spoof-source]
                               [--reply-code N] [--stray-first]
                               [--short-datagrams-first] [--other-port-first]
                               [--spoof-address] [--verify-request]
                               [--reply-tunnel-password VALUE]
```

| Option | Default | Meaning |
|--------|---------|---------|
| `--port` | 1812 | UDP port to listen on |
| `--secret` | `testing123` | Shared secret (must match the client config) |
| `--msg-auth` | `correct` | How to handle the Message-Authenticator attribute in an Access-Accept reply (ignored for Accounting-Request) |
| `--no-reply` | off | Log every received Access-/Accounting-Request but send no response (UDP transport only) |
| `--stale-truncated` | off | Send each reply as two datagrams: the full valid reply under the next Identifier, then only the real reply's 20-byte header with its Length unchanged (UDP transport only) |
| `--reply-code` | 2 | RADIUS code of the reply to an Access-Request; the packet is otherwise built exactly like the Access-Accept, authenticators included (UDP transport only) |
| `--stray-first` | off | Send each reply twice: first a valid copy under the next Identifier, then the reply itself (UDP transport only) |
| `--spoof-source` | off | Send each valid reply from a different local port than the one the request arrived on (UDP transport only) |
| `--short-datagrams-first` | off | Send a 4-byte datagram and the reply's bare 20-byte header (Length unchanged) ahead of each reply (UDP transport only) |
| `--spoof-address` | off | Send each valid reply from the server's own port on 127.0.0.2 instead of the address the request arrived on (UDP over IPv4 only) |
| `--other-port-first` | off | Answer the first request only with a reply under the next Identifier, from a different local port; answer later requests normally (UDP transport only) |
| `--bad-resp-auth` | off | Flip one bit of every reply's Response Authenticator, leaving the rest of the reply, a Message-Authenticator included, valid (UDP transport only) |
| `--forged-first` | off | Send an Access-Reject with the request's Identifier, a valid Message-Authenticator and a wrong Response Authenticator ahead of each reply (UDP transport only) |
| `--verify-request` | off | Discard, without replying, an Access-Request whose Message-Authenticator or an Accounting-Request whose Request Authenticator does not verify against `--secret` (UDP transport only) |
| `--reply-tunnel-password` | none | Add this value to every Access-Accept as a salt-encrypted Tunnel-Password (RFC 2868 §3.5), keyed with `--secret` and the request's Request Authenticator (UDP transport only) |

The server accepts one UDP packet at a time and, unless `--no-reply` or
`--stale-truncated` is given, sends one reply, looping forever. It exits when killed (SIGTERM/SIGKILL). Every
recognized request (Access-Request or Accounting-Request) is logged to stdout
as `radius-server: received <Access-Request|Accounting-Request> id=<N>` as soon
as it's parsed — regardless of `--no-reply` — so a test can grep the server's
captured output to prove a packet was actually delivered, not just that the
client returned successfully.

### Accounting-Request handling

An Accounting-Request (code 4) gets an empty Accounting-Response (code 5) with
a correctly computed Response Authenticator — `--msg-auth` does not apply, since
Message-Authenticator enforcement is Access-only (`REQ-NET-SEC-008`). Combined
with `--no-reply`, this lets a test model an accounting server that receives
requests but never (or slowly) answers, to verify a client's non-blocking send
path — see `tests/acct-async-tests.sh` for how it drives two such servers to
verify both that `rc_acct_async()` returns promptly and that every configured
server was actually reached.

### `--stale-truncated`

Models a reply truncated in transit, arriving right after another datagram
the client discards. The first datagram is the complete, correctly
authenticated reply but with Identifier + 1, so it matches no outstanding
request. The second is only the first 20 bytes (the header) of the real
reply, with the correct Identifier and a Length that still claims the full
packet. A client that reuses its receive buffer and does not reject a
datagram shorter than its own Length field ends up authenticating the real
header plus the decoy's leftover attribute bytes, and accepts the reply.
Both `tests/request-stray-reply-tests.sh` (blocking) and
`tests/request-async-validation-tests.sh` (`RADCLI_REQUEST_SENDONLY`) use
this to check that it is rejected (`REQ-NET-ERR-005`).

### `--short-datagrams-first`

Sends two datagrams the client must discard ahead of the real reply: a
4-byte one, shorter than the RADIUS header, and the reply's first 20 bytes
with its Length still claiming the whole reply. Both
`tests/request-stray-reply-tests.sh` (blocking) and
`tests/request-async-validation-tests.sh` (`RADCLI_REQUEST_SENDONLY`) check
that the request still completes with the real reply, rather than failing
on the short datagrams (`REQ-NET-ERR-005`).

### `--spoof-source`

Sends the correct, fully valid reply, but from a fresh socket on another
local port, so its source address does not match the server the request
went to. Both `tests/request-stray-reply-tests.sh` (blocking) and
`tests/request-async-validation-tests.sh` (`RADCLI_REQUEST_SENDONLY`) use
this to check that a reply from an unexpected source is discarded on the
client's unconnected UDP socket (`REQ-NET-NET-024`).

### `--spoof-address`

Like `--spoof-source`, but the reply leaves from the server's own port on
127.0.0.2, so only its source address differs from the server the request
went to (Linux delivers all of 127.0.0.0/8 on loopback). Both test scripts
use it to check that the address, not just the port, is compared
(`REQ-NET-NET-024`).

### `--other-port-first`

Answers the first request it receives only from a fresh socket on another
local port, with a reply under the next Identifier, and sends nothing from
its own port; every later request (the client's retransmission) is answered
normally. Both `tests/request-stray-reply-tests.sh` and
`tests/request-async-validation-tests.sh` use this, with one retry, to check
that a datagram from another address does not redirect the retransmission:
the server must receive the request twice and the request must complete
(`REQ-NET-NET-024`).

### `--bad-resp-auth`

Models a reply forged without the shared secret. Only the Response
Authenticator is wrong: the Identifier, Length, attributes and any
Message-Authenticator (computed over the Request Authenticator, RFC 3579
§3.2) all verify, so the reply can only be rejected by the Response
Authenticator check (`REQ-NET-SEC-004`), whatever `--msg-auth` or
`require-message-authenticator` says. It applies to Accounting-Responses too.
`tests/request-stray-reply-tests.sh`, `tests/request-async-validation-tests.sh`
(with `--reply-code` 2, 3 and 11) and `tests/resp-auth-tests.sh` check that
the request ends in a timeout rather than acting on the reply's code.

### `--forged-first`

Sends, ahead of each real reply, an Access-Reject with the request's
Identifier, a valid Message-Authenticator and a wrong Response
Authenticator: what an off-path attacker who guessed the Identifier could
inject. The decoy is a reject even for an Accounting-Request, so a client
that acted on it ends with a different result than the real reply gives.
The same scripts check that the request completes with the real reply,
i.e. that the forged one was neither used nor ended the wait
(`REQ-NET-SEC-004`, `REQ-NET-NET-009`).

### `--verify-request`

Checks that the client keyed the request with `--secret`: an
Access-Request's Message-Authenticator (RFC 2869 §5.14; one is required) or
an Accounting-Request's Request Authenticator (RFC 2866 §3). A request that
fails is logged as `radius-server: discarding <Access-Request|Accounting-Request>
id=<N>: <reason>` and silently discarded, as those RFCs require of a real
server, so the client times out. Without it the server never checks a
request, so a client that encoded with the wrong secret but verifies the
reply with the right one would still succeed.
`tests/request-servers-file-tests.sh` uses it to check the secret radcli
resolves from a `servers` file (`REQ-NET2-SEND-020`).

### `--reply-tunnel-password`

Adds a Tunnel-Password attribute (RFC 2868 §3.5) after the other reply
attributes of every Access-Accept. Its value is encrypted with `--secret`
and the request's Request Authenticator, so a client recovers the plaintext
only if it decodes the reply with that same secret, which checks the
client's decoding as well as its verification of the reply.
`tests/request-servers-file-tests.sh` checks the decrypted value.

---

## RADIUS packet structure

Every RADIUS packet starts with a fixed 20-byte header, followed by zero or more
attributes encoded as type-length-value (TLV) triples:

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|     Code      | Identifier    |            Length             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
|                     Authenticator (16)                        |
|                                                               |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Attributes ...
```

**Code** (1 byte): packet type.  Relevant codes:

| Code | Name |
|------|------|
| 1 | Access-Request |
| 2 | Access-Accept |
| 3 | Access-Reject |
| 11 | Access-Challenge |

**Identifier** (1 byte): copied from the request into the reply so the client can
match responses to requests.

**Length** (2 bytes, big-endian): total packet length including the header.

**Authenticator** (16 bytes): its meaning differs between request and reply (see
below).

**Attributes**: a sequence of TLVs, each structured as:

```
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-
|     Type      |    Length     |  Value ...
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

`Length` includes the two header bytes, so a 4-byte integer attribute has
`Length = 6` (2 header + 4 value).

---

## The two Authenticator fields

### Request Authenticator (inside Access-Request)

The client fills this with 16 random bytes.  It serves as a nonce: the server
uses it when computing the Response Authenticator and when verifying the
Message-Authenticator sent by the client.

### Response Authenticator (inside Access-Accept / Access-Reject / …)

Computed by the server over the entire reply packet:

```
ResponseAuth = MD5(Code || Identifier || Length || RequestAuth || Attributes || Secret)
```

The MD5 input is the concatenation of: the reply's code, identifier, and length
(from the reply header); the **request**'s authenticator (16 bytes); all reply
attributes; and the shared secret.  The result is placed in bytes 4–19 of the
reply.

The client recomputes the same MD5 to verify that the response came from a server
that knows the shared secret.

In the server:

```python
def compute_response_authenticator(code, ident, length, req_auth, attrs, secret):
    data = struct.pack('!BBH', code, ident, length) + req_auth + attrs + secret.encode()
    return hashlib.md5(data).digest()
```

---

## Message-Authenticator attribute (type 80, RFC 3579)

The Message-Authenticator attribute (attribute type 80) carries an HMAC-MD5
over the entire packet.  Its purpose is to authenticate the packet contents,
closing an MD5-prefix attack (BLAST RADIUS / CVE-2024-3596) that is possible
when only the Response Authenticator is used.

The attribute is 18 bytes long:

```
+------+------+--------------------------------------------------+
| 0x50 | 0x12 |  HMAC-MD5 (16 bytes)                            |
+------+------+--------------------------------------------------+
  type   len
  (80)   (18)
```

The HMAC-MD5 is computed over the **complete** packet with the 16 value bytes of
this attribute set to all-zeros:

```
MA = HMAC-MD5(packet_with_MA_zeroed, secret)
```

Per `draft-ietf-radext-deprecating-radius` (the BLAST RADIUS mitigation), the
Message-Authenticator MUST be the **first** attribute in Access-Accept /
Access-Reject / Access-Challenge replies.  radcli enforces this by checking that
the first attribute byte is type 80 before trusting the value.

In the server:

```python
def compute_hmac_md5(packet, secret):
    return hmac.new(secret.encode(), packet, hashlib.md5).digest()
```

---

## Packet construction order

Building a reply involves a circular dependency: the Response Authenticator
covers the attributes (including MA), but the MA covers the full packet
(including the Response Authenticator).  The dependency is broken by using
all-zeros as the MA placeholder during both computations, then filling in the
real MA at the end:

```
1. Build reply attributes with MA value = 00 00 ... 00  (16 zero bytes)
2. ResponseAuth = MD5(code + id + len + RequestAuth + attrs + secret)
3. Assemble packet = header(code+id+len) + ResponseAuth + attrs
   (MA value is still all-zeros in the assembled packet)
4. MA = HMAC-MD5(packet, secret)   ← packet still has zero MA
5. Write MA into packet at the known offset
```

This is why `handle_packet` builds `attrs` first, computes `resp_auth`, assembles
the `bytearray`, and only then overwrites the MA field:

```python
# Step 1 – MA placeholder first (position check requires it to be first)
ma_placeholder = build_ma_attr()          # type=80, len=18, value=00*16
attrs = ma_placeholder + build_reply_attrs()
ma_offset = 22                            # 20 (header) + 2 (type+len)

# Step 2+3 – Response Authenticator and packet assembly
resp_auth = compute_response_authenticator(ACCESS_ACCEPT, ident, total_len,
                                           req_auth, attrs, secret)
packet = bytearray(struct.pack('!BBH', ACCESS_ACCEPT, ident, total_len)
                   + resp_auth + attrs)

# Step 4+5 – fill in real MA (packet still has zero MA at ma_offset)
ma_value = compute_hmac_md5(bytes(packet), secret)
packet[ma_offset:ma_offset + MA_LEN] = ma_value
```

---

## `--msg-auth` modes

| Mode | What the server sends |
|------|-----------------------|
| `correct` | MA present, first, with valid HMAC-MD5 |
| `absent` | No MA attribute at all |
| `wrong` | MA present, first, but value is 16 zero bytes (invalid HMAC) |
| `not-first` | MA present, valid HMAC-MD5, but placed after the other attributes |
| `resp-auth-vector` | MA present, first, HMAC-MD5 keyed to a Response Authenticator instead of the Request Authenticator |
| `bad-length` | MA present, first, with a 15-byte value (attribute length 17) |

`wrong` is produced by skipping steps 4+5 above: the MA attribute is present in
the packet (so the "first attribute" position check passes) but its value is
never filled in, so the HMAC comparison in the client fails.

`not-first` places the MA attribute after `build_reply_attrs()` instead of
before it.  The HMAC is still computed correctly, so value verification passes —
but radcli rejects the packet because `recv_buffer[AUTH_HDR_LEN]` is not type 80.

`resp-auth-vector` models a server that gets RFC 3579 §3.2 wrong. The
reply's final Response Authenticator covers the MA value, so the HMAC is
computed with the Response Authenticator the reply would have with its MA
zeroed in the Authenticator field. The final Response Authenticator is then
computed normally, so only the MA check can reject the reply
(`REQ-NET-SEC-005`).

`bad-length` checks that an MA attribute of the wrong length is rejected for
its length rather than compared over 16 bytes it does not hold
(`REQ-NET-SEC-005`).

Every mode applies to whatever `--reply-code` selects, so a wrong MA on an
Access-Reject or Access-Challenge is `--msg-auth wrong --reply-code 3` or
`11` (`REQ-NET-SEC-006`).

---

## Adding a new test scenario

Typical extension points:

**Different response code** (e.g. Access-Reject):  change `ACCESS_ACCEPT` to `3`
in `handle_packet`.

**Additional attributes**: add a `build_*_attr` helper following the same
`struct.pack('!BB...', type, length, value...)` pattern, then append it in
`build_reply_attrs`.

**New `--msg-auth` mode**: add a choice to the `argparse` definition and a
corresponding branch after the `packet` assembly in `handle_packet`.

**Model a non-responsive or slow server**: use `--no-reply` (`handle_packet`
returns `None` right after logging receipt, before building any response) to
test a client's non-blocking/fire-and-forget path, or add a `time.sleep()`
before the `sock.sendto()` in `run()` to test a slow-but-eventually-replying
server instead.

**Inspect the incoming request**: the raw request bytes are in `data`; the
attributes start at `data[20:]` and can be walked with a `while` loop reading
`type = data[pos]`, `length = data[pos+1]`, `value = data[pos+2:pos+length]`,
`pos += length`.
