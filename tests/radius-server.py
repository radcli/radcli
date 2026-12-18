#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
#
# Minimal RADIUS server for testing Message-Authenticator handling and
# Accounting-Request delivery, without root or a real freeradius/radiusd.
# Sends Access-Accept responses with configurable Message-Authenticator:
#   correct  - valid HMAC-MD5 (per RFC 3579), placed first per BLAST RADIUS spec
#   absent   - no Message-Authenticator attribute in the response
#   wrong    - attribute present (first) but value is all-zeros (deliberately incorrect)
#   resp-auth-vector - first, HMAC computed with a Response Authenticator in
#              the header instead of the Request Authenticator
#   bad-length - first, with a 15-byte value (attribute length 17, not 18)
# Accounting-Requests get an empty Accounting-Response (no Message-Authenticator
# handling, per REQ-NET-SEC-008).
#
# Usage:
#   python3 radius-server.py [--port 1812] [--secret testing123] \
#                            [--msg-auth correct|absent|wrong|...] [--no-reply]
#
# --no-reply logs every received Access-/Accounting-Request (proving it was
# delivered) but never sends a response -- used to test a client's
# non-blocking/fire-and-forget path (see acct-async-tests.sh) without relying
# on an unreachable-host timeout.
#
# --transport tls speaks RADIUS/TLS (RFC 6614) instead of plain UDP: the same
# Access-Accept packet bytes are framed over a TLS-wrapped TCP stream instead
# of individual UDP datagrams, so a test doesn't need a full TLS-capable RADIUS
# server (freeradius + root + network namespaces) just to exercise the
# client-side TLS handshake/hostname-verification path (see
# tls-verify-hostname-tests.sh).

import argparse
import hashlib
import hmac
import socket
import ssl
import struct

# RADIUS codes
ACCESS_REQUEST      = 1
ACCESS_ACCEPT       = 2
ACCESS_REJECT       = 3
ACCOUNTING_REQUEST  = 4
ACCOUNTING_RESPONSE = 5

# Attribute types
ATTR_SERVICE_TYPE        = 6   # value 2 = Framed-User
ATTR_FRAMED_PROTOCOL     = 7   # value 1 = PPP
ATTR_FRAMED_IP_ADDRESS   = 8
ATTR_NAS_IP_ADDRESS      = 4
ATTR_NAS_IDENTIFIER      = 32
ATTR_NAS_IPV6_ADDRESS    = 95
ATTR_TUNNEL_PASSWORD     = 69
ATTR_MESSAGE_AUTHENTICATOR = 80

MA_LEN = 16  # HMAC-MD5 digest size

def build_uint32_attr(attr_type, value):
    return struct.pack('!BBL', attr_type, 6, value)

def build_ipv4_attr(attr_type, addr_str):
    parts = [int(x) for x in addr_str.split('.')]
    return struct.pack('!BBBBBB', attr_type, 6, *parts)

def build_reply_attrs(attrs_mode='normal'):
    if attrs_mode == 'malformed-type-zero':
        # Valid attrs followed by an attr with type=0 (always invalid per RFC 2865)
        attrs  = build_uint32_attr(ATTR_SERVICE_TYPE, 2)
        attrs += build_uint32_attr(ATTR_FRAMED_PROTOCOL, 1)
        attrs += build_ipv4_attr(ATTR_FRAMED_IP_ADDRESS, '192.168.1.190')
        attrs += struct.pack('!BBL', 0, 6, 0)   # type=0, len=6
        return attrs
    if attrs_mode == 'malformed-len-one':
        # Valid attrs followed by an attr whose length field is 1 (< 2 minimum)
        attrs  = build_uint32_attr(ATTR_SERVICE_TYPE, 2)
        attrs += build_uint32_attr(ATTR_FRAMED_PROTOCOL, 1)
        attrs += build_ipv4_attr(ATTR_FRAMED_IP_ADDRESS, '192.168.1.190')
        attrs += struct.pack('!BB', ATTR_SERVICE_TYPE, 1)  # len=1 < 2
        return attrs
    if attrs_mode == 'malformed-overflow':
        # Valid attrs followed by an attr that declares len=255 but the packet
        # is truncated to only 7 bytes for it (type+len+5 payload bytes).
        # total_len is set honestly for those 7 bytes; the attr loop detects
        # that 255 > pb_len (7) and rejects the packet.
        attrs  = build_uint32_attr(ATTR_SERVICE_TYPE, 2)
        attrs += build_uint32_attr(ATTR_FRAMED_PROTOCOL, 1)
        attrs += build_ipv4_attr(ATTR_FRAMED_IP_ADDRESS, '192.168.1.190')
        attrs += struct.pack('!BB', ATTR_SERVICE_TYPE, 255) + b'\x00' * 5
        return attrs
    if attrs_mode == 'unknown-attrs':
        # Normal attrs plus two attributes with types unknown to the dictionary.
        # rc_avpair_gen2 must skip them and still decode Framed-Protocol.
        attrs  = build_uint32_attr(ATTR_SERVICE_TYPE, 2)
        attrs += build_uint32_attr(ATTR_FRAMED_PROTOCOL, 1)
        attrs += build_ipv4_attr(ATTR_FRAMED_IP_ADDRESS, '192.168.1.190')
        attrs += struct.pack('!BBL', 250, 6, 0)  # unknown type
        attrs += struct.pack('!BBL', 251, 6, 0)  # unknown type
        return attrs
    if attrs_mode == 'int-badlen':
        # Service-Type sent with length=5 instead of the correct 6 (4-byte INTEGER
        # + 2-byte header = 6).  rc_avpair_gen2 must skip it (bad length) and still
        # decode Framed-Protocol.
        attrs  = struct.pack('!BB', ATTR_SERVICE_TYPE, 5) + b'\x00' * 3  # len=5
        attrs += build_uint32_attr(ATTR_FRAMED_PROTOCOL, 1)
        attrs += build_ipv4_attr(ATTR_FRAMED_IP_ADDRESS, '192.168.1.190')
        return attrs
    if attrs_mode == 'vsa-unknown-subattrs':
        # VSA envelope for DSL-Forum (vendor 3561, registered in the dictionary
        # but with no sub-attributes defined).  rc_avpair_gen2 processes the
        # envelope, finds vendor 3561 known, then recurses into the sub-attrs.
        # Sub-attribute type 1 is unknown to the dictionary so it is skipped;
        # the recursive call returns *out=NULL with rc=0 (success, not an error).
        # The outer loop must treat that as a valid empty result and continue
        # decoding Framed-Protocol.
        DSL_FORUM_VENDOR = 3561
        sub_attr = struct.pack('!BBL', 1, 6, 0)        # sub-type=1, sub-len=6
        vsa_len  = 2 + 4 + len(sub_attr)               # type(1)+len(1)+vendor(4)+sub
        attrs  = struct.pack('!BB', 26, vsa_len) + struct.pack('!L', DSL_FORUM_VENDOR) + sub_attr
        attrs += build_uint32_attr(ATTR_FRAMED_PROTOCOL, 1)
        attrs += build_ipv4_attr(ATTR_FRAMED_IP_ADDRESS, '192.168.1.190')
        return attrs
    # normal
    attrs  = build_uint32_attr(ATTR_SERVICE_TYPE, 2)
    attrs += build_uint32_attr(ATTR_FRAMED_PROTOCOL, 1)
    attrs += build_ipv4_attr(ATTR_FRAMED_IP_ADDRESS, '192.168.1.190')
    return attrs

def build_tunnel_password_attr(value, secret, req_auth):
    """RFC 2868 SS3.5 Tunnel-Password: Tag, Salt (high bit set), then a
    length octet plus value, zero-padded to 16 octets, encrypted with
    b(1) = MD5(secret + Request Authenticator + Salt), b(i) = MD5(secret + c(i-1))."""
    salt = bytes([0x80 | 0x15, 0x2a])
    plain = bytes([len(value)]) + value
    plain += bytes((16 - len(plain) % 16) % 16)
    prev = req_auth + salt
    cipher = b''
    for i in range(0, len(plain), 16):
        b = hashlib.md5(secret.encode() + prev).digest()
        block = bytes(x ^ y for x, y in zip(plain[i:i + 16], b))
        cipher += block
        prev = block
    data = bytes([1]) + salt + cipher
    return struct.pack('!BB', ATTR_TUNNEL_PASSWORD, 2 + len(data)) + data

def build_ma_attr(value=None):
    """Build a Message-Authenticator TLV (type=80, len=18, value=16 bytes)."""
    v = value if value is not None else bytes(MA_LEN)
    return struct.pack('!BB', ATTR_MESSAGE_AUTHENTICATOR, 2 + MA_LEN) + v

def compute_response_authenticator(code, ident, length, req_auth, attrs, secret):
    """Response Authenticator = MD5(Code+ID+Length+RequestAuth+Attrs+Secret)."""
    data = (struct.pack('!BBH', code, ident, length) +
            req_auth + attrs + secret.encode())
    return hashlib.md5(data).digest()

def compute_hmac_md5(packet, secret):
    """HMAC-MD5 over the full packet (MA value must already be zeroed)."""
    return hmac.new(secret.encode(), packet, hashlib.md5).digest()

def request_verification_error(data, secret):
    """
    Return why a request is not keyed with secret, or None if it is: an
    Access-Request's Message-Authenticator (RFC 2869 SS5.14) or an
    Accounting-Request's Request Authenticator (RFC 2866 SS3).
    """
    code, _ident, length = struct.unpack('!BBH', data[:4])
    if length < 20 or length > len(data):
        return 'bad Length'
    pkt = data[:length]

    if code == ACCOUNTING_REQUEST:
        expected = hashlib.md5(pkt[:4] + bytes(16) + pkt[20:] + secret.encode()).digest()
        if not hmac.compare_digest(expected, pkt[4:20]):
            return 'bad Request Authenticator'
        return None

    off = 20
    while off + 2 <= length:
        attr_type, attr_len = pkt[off], pkt[off + 1]
        if attr_len < 2 or off + attr_len > length:
            return 'malformed attributes'
        if attr_type == ATTR_MESSAGE_AUTHENTICATOR and attr_len == 2 + MA_LEN:
            zeroed = pkt[:off + 2] + bytes(MA_LEN) + pkt[off + 2 + MA_LEN:]
            if not hmac.compare_digest(compute_hmac_md5(zeroed, secret),
                                       pkt[off + 2:off + 2 + MA_LEN]):
                return 'bad Message-Authenticator'
            return None
        off += attr_len
    return 'no Message-Authenticator'

def nas_attrs_summary(data):
    """The request's NAS-IP-Address, NAS-IPv6-Address and NAS-Identifier
    values, as 'nas-ip=... nas-ipv6=... nas-id=...' ('-' when absent,
    comma-joined when repeated)."""
    found = {ATTR_NAS_IP_ADDRESS: [], ATTR_NAS_IPV6_ADDRESS: [], ATTR_NAS_IDENTIFIER: []}
    length = min(struct.unpack('!H', data[2:4])[0], len(data))
    off = 20
    while off + 2 <= length:
        attr_type, attr_len = data[off], data[off + 1]
        if attr_len < 2 or off + attr_len > length:
            break
        value = data[off + 2:off + attr_len]
        if attr_type == ATTR_NAS_IP_ADDRESS and len(value) == 4:
            found[attr_type].append(socket.inet_ntop(socket.AF_INET, value))
        elif attr_type == ATTR_NAS_IPV6_ADDRESS and len(value) == 16:
            found[attr_type].append(socket.inet_ntop(socket.AF_INET6, value))
        elif attr_type == ATTR_NAS_IDENTIFIER:
            found[attr_type].append(value.decode(errors='replace'))
        off += attr_len

    def fmt(values):
        return ','.join(values) if values else '-'
    return (f"nas-ip={fmt(found[ATTR_NAS_IP_ADDRESS])} "
            f"nas-ipv6={fmt(found[ATTR_NAS_IPV6_ADDRESS])} "
            f"nas-id={fmt(found[ATTR_NAS_IDENTIFIER])}")

def handle_packet(data, secret, msg_auth_mode, attrs_mode='normal', no_reply=False,
                  reply_code=ACCESS_ACCEPT, verify_request=False, tunnel_password=None,
                  log_nas_attrs=False):
    """
    Parse an Access-Request or Accounting-Request and build the matching
    reply. Returns the response bytes, or None if the packet's code is not
    recognized, --no-reply was requested, or --verify-request found the
    request not keyed with secret (the packet is still logged as received
    either way -- see the print() below -- it is simply not answered, e.g.
    to test a non-blocking/fire-and-forget client path).
    """
    if len(data) < 20:
        return None

    code, ident, _pkt_len = struct.unpack('!BBH', data[:4])
    req_auth = data[4:20]

    if code not in (ACCESS_REQUEST, ACCOUNTING_REQUEST):
        return None

    code_name = 'Access-Request' if code == ACCESS_REQUEST else 'Accounting-Request'
    print(f"radius-server: received {code_name} id={ident}", flush=True)
    if log_nas_attrs:
        print(f"radius-server: {code_name} {nas_attrs_summary(data)}", flush=True)

    if verify_request:
        error = request_verification_error(data, secret)
        if error is not None:
            # Silently discarded, as RFC 2869 SS5.14 and RFC 2866 SS3 require.
            print(f"radius-server: discarding {code_name} id={ident}: {error}", flush=True)
            return None

    if no_reply:
        return None

    if code == ACCOUNTING_REQUEST:
        # No Message-Authenticator handling for accounting (REQ-NET-SEC-008);
        # an empty Accounting-Response is enough to exercise the reply path.
        total_len = 20
        resp_auth = compute_response_authenticator(
            ACCOUNTING_RESPONSE, ident, total_len, req_auth, b'', secret)
        return struct.pack('!BBH', ACCOUNTING_RESPONSE, ident, total_len) + resp_auth

    return build_access_reply(ident, req_auth, secret, msg_auth_mode, attrs_mode, reply_code,
                              tunnel_password)

def build_access_reply(ident, req_auth, secret, msg_auth_mode, attrs_mode, reply_code,
                       tunnel_password=None):
    """Build the reply to an Access-Request with Identifier ident."""
    # Build attribute payload.  Per draft-ietf-radext-deprecating-radius,
    # Message-Authenticator MUST be the first attribute in the response.
    reply_attrs = build_reply_attrs(attrs_mode)
    if tunnel_password is not None:
        reply_attrs += build_tunnel_password_attr(tunnel_password.encode(), secret, req_auth)
    if msg_auth_mode == 'absent':
        attrs = reply_attrs
        ma_offset = None
    elif msg_auth_mode == 'bad-length':
        attrs = struct.pack('!BB', ATTR_MESSAGE_AUTHENTICATOR, 2 + MA_LEN - 1) + \
            bytes(MA_LEN - 1) + reply_attrs
        ma_offset = None
    elif msg_auth_mode in ('not-first', 'wrong-not-first'):
        # MA placed after the other attributes (not first)
        ma_placeholder = build_ma_attr()   # 18 bytes, value = 00..0
        attrs = reply_attrs + ma_placeholder
        # MA value starts at: header(20) + len(reply_attrs) + type(1) + len(1)
        ma_offset = 20 + len(reply_attrs) + 2
    else:
        # correct or wrong: MA is first
        ma_placeholder = build_ma_attr()   # 18 bytes, value = 00..0
        attrs = ma_placeholder + reply_attrs
        # MA value starts at: header(20) + type(1) + len(1) = offset 22
        ma_offset = 22

    total_len = 20 + len(attrs)

    if msg_auth_mode == 'resp-auth-vector':
        # The RFC 3579 §3.2 mistake of keying the HMAC to a Response
        # Authenticator rather than the Request Authenticator. The final
        # Response Authenticator covers the MA value, so the one computed
        # with the MA still zeroed is used; the reply's own is then valid.
        vector = compute_response_authenticator(
            reply_code, ident, total_len, req_auth, attrs, secret)
        scratch = bytearray(
            struct.pack('!BBH', reply_code, ident, total_len) + vector + attrs)
        scratch[ma_offset:ma_offset + MA_LEN] = compute_hmac_md5(bytes(scratch), secret)
        attrs = bytes(scratch[20:])
    elif msg_auth_mode in ('correct', 'not-first'):
        # RFC 3579 §3.2: MA in responses is computed over the packet with the
        # Request Authenticator (from the Access-Request) in the Authenticator
        # field — NOT the Response Authenticator.  Build a scratch packet with
        # req_auth and zeroed MA, compute the HMAC, then fill in the result.
        scratch = bytearray(
            struct.pack('!BBH', reply_code, ident, total_len) + req_auth + attrs)
        ma_value = compute_hmac_md5(bytes(scratch), secret)
        scratch[ma_offset:ma_offset + MA_LEN] = ma_value
        attrs = bytes(scratch[20:])   # attrs now carry the real MA value

    # Compute Response Authenticator over the final attributes (MA filled in)
    resp_auth = compute_response_authenticator(
        reply_code, ident, total_len, req_auth, attrs, secret)

    # Assemble final packet with Response Authenticator in the header
    packet = struct.pack('!BBH', reply_code, ident, total_len) + resp_auth + attrs
    # 'wrong':  MA value stays as 16 zero bytes — deliberately incorrect
    # 'absent': no MA attribute at all

    if attrs_mode == 'short-header-length':
        # Lie about the header's own Length field (claim 5 bytes, under the
        # 20-byte RADIUS header) while the actual UDP datagram sent is a
        # normal, full-size reply. Regresses the sendserver.c decode_reply()
        # bug fixed under REQ-GEN-STYLE-009: rc_check_reply() flags this as
        # BADRESP_RC (length < 20), but the earlier gating logic let it
        # through anyway, and decode_reply() then asserted totallen >=
        # AUTH_HDR_LEN and aborted the client process.
        packet = struct.pack('!BBH', reply_code, ident, 5) + packet[4:]

    return packet

def with_bad_response_authenticator(packet):
    """The packet with one bit of its Response Authenticator flipped; every
    other field, a Message-Authenticator included, stays valid, so only the
    Response Authenticator check can reject it."""
    return packet[:4] + bytes([packet[4] ^ 0x01]) + packet[5:]

def forged_reject_for(request, secret, msg_auth_mode, attrs_mode):
    """An Access-Reject carrying the request's Identifier and a valid
    Message-Authenticator, but a wrong Response Authenticator: what an
    off-path attacker who guessed the Identifier could send without the
    shared secret."""
    return with_bad_response_authenticator(
        build_access_reply(request[1], request[4:20], secret, msg_auth_mode, attrs_mode,
                           ACCESS_REJECT))

def run(port, secret, msg_auth_mode, attrs_mode='normal', no_reply=False, bind_addr='0.0.0.0',
        stale_truncated=False, spoof_source=False, reply_code=ACCESS_ACCEPT,
        stray_first=False, short_datagrams_first=False, other_port_first=False,
        spoof_address=False, bad_resp_auth=False, forged_first=False, verify_request=False,
        tunnel_password=None, log_nas_attrs=False):
    family = socket.AF_INET6 if ':' in bind_addr else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((bind_addr, port))
    print(f"radius-server: listening on {bind_addr}:{port}, msg-auth={msg_auth_mode}, "
          f"attrs={attrs_mode}, no-reply={no_reply}", flush=True)

    answered_from_other_port = False
    while True:
        data, addr = sock.recvfrom(4096)
        response = handle_packet(data, secret, msg_auth_mode, attrs_mode, no_reply, reply_code,
                                 verify_request, tunnel_password, log_nas_attrs)
        if response is None:
            continue
        if bad_resp_auth:
            response = with_bad_response_authenticator(response)
        if forged_first:
            # The client must discard the forged Access-Reject and keep
            # waiting for the real reply.
            sock.sendto(forged_reject_for(data, secret, msg_auth_mode, attrs_mode), addr)
            sock.sendto(response, addr)
        elif stale_truncated:
            # A full, valid reply under a different Identifier (which the
            # client discards), then only the real reply's 20-byte header,
            # whose Length still claims the full packet: a client that does
            # not check the received length against Length authenticates
            # the header plus the decoy's leftover bytes in its buffer.
            decoy = response[:1] + bytes([(response[1] + 1) % 256]) + response[2:]
            sock.sendto(decoy, addr)
            sock.sendto(response[:20], addr)
        elif stray_first:
            # A valid reply under the next Identifier, which the client must
            # ignore, ahead of the real one.
            sock.sendto(response[:1] + bytes([(response[1] + 1) % 256]) + response[2:], addr)
            sock.sendto(response, addr)
        elif short_datagrams_first:
            # A datagram shorter than the RADIUS header, then the reply's
            # bare header (Length still claiming the whole reply), both of
            # which the client must discard, ahead of the real reply.
            sock.sendto(response[:4], addr)
            sock.sendto(response[:20], addr)
            sock.sendto(response, addr)
        elif other_port_first and not answered_from_other_port:
            # Answer the first request only from another local port, with a
            # reply under the next Identifier, and send nothing from this
            # one: the client must still send its retransmission here.
            answered_from_other_port = True
            with socket.socket(family, socket.SOCK_DGRAM) as other:
                other.sendto(response[:1] + bytes([(response[1] + 1) % 256]) + response[2:],
                             addr)
        elif spoof_source:
            # The correct, valid reply, but from another local port than
            # the one the request was sent to.
            with socket.socket(family, socket.SOCK_DGRAM) as other:
                other.sendto(response, addr)
        elif spoof_address:
            # The correct, valid reply from the server's own port, but on
            # another loopback address than the one the request was sent to.
            with socket.socket(family, socket.SOCK_DGRAM) as other:
                other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                other.bind(('127.0.0.2', port))
                other.sendto(response, addr)
        else:
            sock.sendto(response, addr)

def recv_exact(conn, n):
    """Read exactly n bytes from a stream socket, or return None on EOF."""
    buf = b''
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf

def recv_radius_packet(conn):
    """Read one RADIUS PDU from a stream socket, framed by its own header
    Length field (RFC 6614 uses no additional TCP-level framing)."""
    header = recv_exact(conn, 4)
    if header is None:
        return None
    (pkt_len,) = struct.unpack('!H', header[2:4])
    if pkt_len < 20:
        return None
    rest = recv_exact(conn, pkt_len - 4)
    if rest is None:
        return None
    return header + rest

def run_tls(port, secret, msg_auth_mode, tls_cert, tls_key, attrs_mode='normal'):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=tls_cert, keyfile=tls_key)
    # This server only exercises the client's verification of the server's
    # certificate/hostname; it does not need (and does not request) a client
    # certificate.
    ctx.verify_mode = ssl.CERT_NONE

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(('0.0.0.0', port))
    sock.listen(5)
    print(f"radius-server: listening (TLS) on port {port}, msg-auth={msg_auth_mode}, attrs={attrs_mode}",
          flush=True)

    while True:
        conn, addr = sock.accept()
        try:
            with ctx.wrap_socket(conn, server_side=True) as tls_conn:
                while True:
                    data = recv_radius_packet(tls_conn)
                    if data is None:
                        break
                    response = handle_packet(data, secret, msg_auth_mode, attrs_mode)
                    if response is not None:
                        tls_conn.sendall(response)
        except (ssl.SSLError, OSError) as e:
            # Expected outcome of the hostname-mismatch tests: the client
            # aborts the handshake. Depending on how the client tears down
            # the connection this surfaces either as an SSLError (a TLS
            # alert was sent) or a plain OSError such as
            # ConnectionResetError (the client just dropped the TCP
            # connection) -- either way it must not take the accept loop
            # down with it, or every later connection would see
            # "Connection refused" instead of a fresh handshake attempt.
            print(f"radius-server: connection with {addr} failed: {e}", flush=True)
        finally:
            conn.close()

def main():
    parser = argparse.ArgumentParser(
        description='Minimal RADIUS server for Message-Authenticator testing')
    parser.add_argument('--port', type=int, default=1812)
    parser.add_argument('--secret', default='testing123')
    parser.add_argument('--msg-auth', dest='msg_auth',
                        choices=['correct', 'absent', 'wrong', 'not-first', 'wrong-not-first',
                                 'resp-auth-vector', 'bad-length'],
                        default='correct')
    parser.add_argument('--attrs', dest='attrs',
                        choices=['normal', 'malformed-type-zero', 'malformed-len-one',
                                 'malformed-overflow', 'unknown-attrs', 'int-badlen',
                                 'vsa-unknown-subattrs', 'short-header-length'],
                        default='normal')
    parser.add_argument('--transport', choices=['udp', 'tls'], default='udp')
    parser.add_argument('--tls-cert', help='PEM certificate file (required for --transport tls)')
    parser.add_argument('--tls-key', help='PEM private key file (required for --transport tls)')
    parser.add_argument('--no-reply', action='store_true',
                        help='Log each received Access-/Accounting-Request but send no response '
                             '(models a slow/unresponsive accounting server for testing a '
                             'non-blocking client path). UDP transport only.')
    parser.add_argument('--bind', default='0.0.0.0',
                        help='Local address to bind to (default 0.0.0.0). An address '
                             'containing \':\' selects AF_INET6, e.g. \'::1\'. UDP transport only.')
    parser.add_argument('--stale-truncated', action='store_true',
                        help='Answer each request with a valid reply under the next '
                             'Identifier, then with only the real reply\'s 20-byte header '
                             '(Length unchanged). UDP transport only.')
    parser.add_argument('--spoof-source', action='store_true',
                        help='Send each valid reply from a different local port than the '
                             'one the request arrived on. UDP transport only.')
    parser.add_argument('--stray-first', action='store_true',
                        help='Send each reply twice: first under the next Identifier, then '
                             'unchanged. UDP transport only.')
    parser.add_argument('--short-datagrams-first', action='store_true',
                        help='Send a 4-byte datagram and the reply\'s bare 20-byte header '
                             'ahead of each reply. UDP transport only.')
    parser.add_argument('--other-port-first', action='store_true',
                        help='Answer the first request only with a reply under the next '
                             'Identifier from a different local port; answer later ones '
                             'normally. UDP transport only.')
    parser.add_argument('--spoof-address', action='store_true',
                        help='Send each valid reply from the same port on 127.0.0.2 instead '
                             'of the address the request arrived on. UDP over IPv4 only.')
    parser.add_argument('--bad-resp-auth', action='store_true',
                        help='Flip one bit of every reply\'s Response Authenticator, leaving '
                             'the rest of the reply valid. UDP transport only.')
    parser.add_argument('--forged-first', action='store_true',
                        help='Send an Access-Reject with the request\'s Identifier and a '
                             'wrong Response Authenticator ahead of each reply. UDP '
                             'transport only.')
    parser.add_argument('--reply-code', type=int, default=ACCESS_ACCEPT,
                        help='RADIUS code to answer an Access-Request with, otherwise '
                             'built exactly like the Access-Accept (default 2). UDP '
                             'transport only.')
    parser.add_argument('--verify-request', action='store_true',
                        help='Discard, without replying, an Access-Request whose '
                             'Message-Authenticator or an Accounting-Request whose Request '
                             'Authenticator does not verify against --secret. UDP transport '
                             'only.')
    parser.add_argument('--reply-tunnel-password', dest='tunnel_password', default=None,
                        help='Add this value to every Access-Accept as a salt-encrypted '
                             'Tunnel-Password (RFC 2868 SS3.5). UDP transport only.')
    parser.add_argument('--log-nas-attrs', action='store_true',
                        help='Log each request\'s NAS-IP-Address, NAS-IPv6-Address and '
                             'NAS-Identifier values. UDP transport only.')
    args = parser.parse_args()

    if args.transport == 'tls':
        if not args.tls_cert or not args.tls_key:
            parser.error('--transport tls requires --tls-cert and --tls-key')
        if (args.no_reply or args.stale_truncated or args.spoof_source or
                args.stray_first or args.short_datagrams_first or
                args.other_port_first or args.spoof_address or
                args.bad_resp_auth or args.forged_first or args.verify_request or
                args.tunnel_password is not None or args.reply_code != ACCESS_ACCEPT or
                args.log_nas_attrs):
            parser.error('--no-reply/--stale-truncated/--spoof-source/--stray-first/'
                         '--short-datagrams-first/--other-port-first/--spoof-address/'
                         '--bad-resp-auth/--forged-first/--verify-request/'
                         '--reply-tunnel-password/--reply-code/--log-nas-attrs are only '
                         'supported with '
                         '--transport udp')
        run_tls(args.port, args.secret, args.msg_auth, args.tls_cert, args.tls_key, args.attrs)
    else:
        if args.spoof_address and ':' in args.bind:
            parser.error('--spoof-address is only supported over IPv4')
        run(args.port, args.secret, args.msg_auth, args.attrs, args.no_reply, args.bind,
            args.stale_truncated, args.spoof_source, args.reply_code, args.stray_first,
            args.short_datagrams_first, args.other_port_first, args.spoof_address,
            args.bad_resp_auth, args.forged_first, args.verify_request,
            args.tunnel_password, args.log_nas_attrs)

if __name__ == '__main__':
    main()
