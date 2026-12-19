---
title: radcli2.h transport/request-reply entry point (radcli_request_new()/_perform()/etc.)
generator: requirements-from-implementation
id-prefix: REQ-NET2
categories:
  INIT: radcli_request_new/_free construction and destruction, and server/type/secret selection
  NET: radcli_ctx_get_poll()/_dispatch() — descriptor exposure and
    validation-before-delivery, shared infrastructure serving DAE and
    RADCLI_REQUEST_SENDONLY traffic alike
  SEND: radcli_request_perform packet construction (Access-Request vs Accounting-Request)
  RECV: radcli_request_perform reply handling, and the radcli_request_code/_attrs/_server accessors
  ERR: rejection and failure-mapping contracts
  AAA: radcli_aaa autofill and multi-server fail-over
sources:
  - lib/request.c
  - lib/aaa2.c
  - include/radcli/radcli2.h
  - lib/radcli2.map.in
  - lib/sendserver.c (radcli_transport_exchange(), shared transport core; and
    the RADCLI_REQUEST_SENDONLY request registry/persistent socket)
  - lib/dae.c (radcli_ctx_get_poll()/_dispatch() implementation; the
    DAE-specific validation steps built atop it are cited not owned — see
    dae.md)
  - doc/requirements/config2.md (radcli_ctx construction and option storage, cited not owned)
  - doc/requirements/dae.md (the DAE-specific validation steps —
    source-address check, Request/Message-Authenticator, Event-Timestamp,
    duplicate suppression — that REQ-NET2-NET-002's pipeline invokes, and the
    DAE listener descriptor REQ-NET2-NET-001 reports alongside the
    request-registry one; cited not owned)
---

# radcli2.h Transport/Request-Reply Requirements

This document covers the `radcli_request_*` entry point in `lib/request.c`/
`include/radcli/radcli2.h`: constructing a request from configuration and a
`radcli_avp_list` (`radcli_request_new()`), sending it and awaiting the reply
(`radcli_request_perform()`), reading the outcome (`radcli_request_code()`,
`radcli_request_attrs()`, `radcli_request_server()`), and releasing it
(`radcli_request_free()`). It is the `radcli2.h` counterpart to `net.md` — both
document a full send/retry/receive/verify cycle built on the same
`radcli_transport_exchange()` core (`lib/sendserver.c`), `net.md` for the
legacy `rc_send_server()`/`rc_send_server_ctx()` entry point and this document
for `radcli_request_perform()` — but the two share no other source, no
lifecycle, and no ABI-versioning history (`radcli_request_*` symbols are new
additions to `lib/radcli2.map.in`'s public `RADCLI2_@LIBMAJOR2@` version
node, not migrations of existing ones; REQ-GEN-ABI-004). Both take a `radcli_ctx` built via `config2.md`'s
`radcli_ctx_new()`/`_read_config()`/`_apply()` as a given — this document
treats `radcli_ctx` construction as out of scope and reads option values
from it only through the internal `radcli2_priv_conf_*` accessors
(`lib/config.c`). `radcli_request_new()`/`_perform()` themselves do no
NAS-Port/Acct-Delay-Time auto-filling and no multi-server failover — see
`REQ-NET2-INIT-003` — that gap is `attrs.md`'s counterpart's job
(`rc_auth()`/`rc_acct()`/`rc_aaa_ctx()`) on the legacy side, and this
document's own `radcli_aaa()` (`lib/aaa2.c`, `AAA` category below) on the new
API side: a higher-level wrapper over `radcli_do_exchange()` (the packet-build/
transport-exchange primitive `radcli_request_perform()` itself is built from,
lib/request.c), added specifically because `radcli_request_new()`'s
single-server contract is by design and not going to change.

**Out of scope, owned elsewhere:** `radcli_transport_exchange()` itself
(declared in `include/includes.h`, not exported via `lib/radcli2.map`) is the
shared low-level send/retry/receive core for *both* this document's API and
`rc_send_server_ctx()`'s; its own contract (address fail-over, Response
Authenticator / Message-Authenticator verification, retry/timeout accounting)
is stated in full by `net.md` (REQ-NET-NET-009/018, REQ-NET-SEC-001 through
-015, REQ-NET-TEARDOWN-001 through -005) and only cited below where this
API's behavior depends on it. `radcli_avp_encode()`/`radcli_avp_decode()`
(the wire codec this API calls into) are likewise stated in full by
`avp2.md` (REQ-AVP2-DATA-026 through REQ-AVP2-ERR-032), cited below only
where this document's own behavior depends on them.

---

## INIT — construction and destruction

### REQ-NET2-INIT-001 — radcli_request_new validates ctx and code before touching configuration

**Requirement:** `radcli_request_new()` MUST return `NULL` without side
effects if `ctx` is `NULL`, or if `code` is neither `RADCLI_CODE_ACCESS_REQUEST`
nor `RADCLI_CODE_ACCOUNTING_REQUEST`.
**Strength:** MUST
**Status:** DERIVED
**Source:** lib/request.c (`radcli_request_new()`, argument checks)
**Acceptance:** [INIT] unit, local — `tests/request.c` calls
`radcli_request_new(NULL, RADCLI_CODE_ACCESS_REQUEST, send_list)` and
`radcli_request_new(ctx, (radcli_code)0, send_list)` and confirms both return
`NULL`.
**Links:** REQ-NET2-ERR-010

### REQ-NET2-INIT-002 — request type/server-option selection matches rc_select_aaa_server()'s TCP/TLS/DTLS rule

**Requirement:** `radcli_request_new()` MUST select the `"authserver"` option
and `AUTH` type when `code` is `RADCLI_CODE_ACCESS_REQUEST`, OR when the
handle's transport is `RC_SOCKET_TCP`/`RC_SOCKET_TLS`/`RC_SOCKET_DTLS` (which
carry both request types over one connection to `authserver`, net.md's
REQ-NET-NET-004); otherwise (a UDP Accounting-Request) it MUST select
`"acctserver"` and `ACCT`.
**Strength:** MUST
**Status:** DERIVED
**Source:** lib/request.c (`radcli_request_new()`, server/type selection; its
comment cross-references `rc_select_aaa_server()`, lib/legacy/buildreq.c)
**Acceptance:** [INIT] unit, local — construct a handle with `so_type` forced
to `RC_SOCKET_TLS` and only `"authserver"` configured, call
`radcli_request_new()` with `RADCLI_CODE_ACCOUNTING_REQUEST`, confirm it
succeeds (i.e. did not look for `"acctserver"`); `tests/tcp-session-tests.sh`'s
`acct` case does the same over `serv-type tcp` end to end.
**Links:** REQ-ATTR-* (rc_select_aaa_server()'s own requirement, attrs.md)

### REQ-NET2-INIT-003 — a request carries exactly one server; extra configured entries only warn

**Requirement:** `radcli_request_new()` MUST use only the first entry
(`servers->name[0]`/`port[0]`/`secret[0]`) of the resolved `"authserver"`/
`"acctserver"` configuration, regardless of how many entries are configured.
If more than one entry is configured, it MUST log at `LOG_WARNING` (not treat
it as an error), so a caller migrating a legacy multi-server config one entry
point at a time is not broken by the leftover entries.
**Strength:** MUST
**Status:** DERIVED
**Source:** lib/request.c (`radcli_request_new()`; comment: "By design, the new API carries
one server per handle...")
**Acceptance:** [INIT] unit, local — configure two `"authserver"` entries,
call `radcli_request_new()`, confirm `radcli_request_server()` on the result
equals the *first* configured name, and (if the test harness captures log
output) that a `LOG_WARNING` was emitted.
**Links:** REQ-NET2-RECV-009

### REQ-NET2-INIT-004 — no server configured for the selected type is a hard failure

**Requirement:** `radcli_request_new()` MUST return `NULL` if `rc_conf_srv()`
for the selected option returns `NULL` or an empty (`max == 0`) list.
**Strength:** MUST
**Status:** DERIVED
**Source:** lib/request.c (`radcli_request_new()`, server lookup)
**Acceptance:** [INIT] unit, local — `tests/request.c`'s construction with no
`"authserver"`/`"acctserver"` configured confirms `radcli_request_new()`
returns `NULL`.

### REQ-NET2-INIT-005 — send is deep-copied; caller's list may be freed or reused immediately after the call

**Requirement:** `radcli_request_new()` MUST copy every attribute of `send`
(by definition and raw bytes, via `radcli_avp_get_bytes()`/`radcli_avp_add_bytes()`)
into request-owned storage before returning, so the caller may free or mutate
`send` immediately after the call returns without affecting a later
`radcli_request_perform()`. On a copy failure (allocation, or a rejected
`radcli_avp_add_bytes()` call) it MUST free the partial copy and return `NULL`
without allocating the request object.
**Strength:** MUST
**Status:** DERIVED
**Source:** lib/request.c (`radcli_request_new()`, copy of `send`); contract restated in include/radcli/radcli2.h's
`radcli_request_new()` doc comment ("send may be freed or reused by the
caller immediately after this call returns")
**Acceptance:** [INIT] unit, local — build a `send_list`, call
`radcli_request_new()`, immediately `radcli_avp_list_free(send_list)`, then
confirm the returned request is still usable (e.g. `radcli_request_server()`
succeeds; a full `radcli_request_perform()` round trip is covered by
`tests/request-freeradius.c` instead, since it needs a live server).

### REQ-NET2-INIT-006 — timeout/retries are read from configuration at construction time, not at perform time

**Requirement:** `radcli_request_new()` MUST capture `"radius_timeout"` and
`"radius_retries"` (`rc_conf_int()`) into the request at construction time;
`radcli_request_perform()` MUST use those captured values, not re-read
configuration. `radcli_request_set_timeout()` (REQ-NET2-INIT-009) is the only
way to replace them, and only for that request.
**Strength:** MUST
**Status:** DERIVED
**Source:** lib/request.c (`radcli_request_new()` captures,
`radcli_request_perform()` uses)
**Acceptance:** [INIT] unit, local — construct a request, then change
`"radius_timeout"` in the handle's configuration, and confirm (by code
inspection / a mock transport) that the original value is what
`radcli_transport_exchange()` receives.
**Links:** REQ-NET2-INIT-009

### REQ-NET2-INIT-007 — radcli_request_free is a matched release; NULL is a valid no-op

**Requirement:** `radcli_request_free()` MUST release the request's copied
`send` list, its decoded `reply_attrs` list (if any), scrub the copied secret
(`memset` before `free()`), and free the request itself; it MUST accept `NULL`
as a no-op.
**Strength:** MUST
**Status:** DERIVED
**Source:** lib/request.c (`radcli_request_free()`)
**Acceptance:** [INIT] unit, local — `tests/request.c` frees a constructed
request and calls `radcli_request_free(NULL)`, confirming no crash (ASan/UBSan
clean, per `REQ-GEN-MEM-*`).
**Links:** REQ-GEN-MEM-001

### REQ-NET2-INIT-008 — `radius_timeout <= 0` / `radius_retries < 0` MUST be rejected at request-construction time, matching the config-file path's check — WITHDRAWN

**Status:** WITHDRAWN — superseded by `REQ-CONFIG2-CFG-004`, which now
routes `radcli_ctx_apply()` through the same check
(`radcli2_priv_check_config()`, `lib/config.c`) `radcli2_priv_test_config()`
already used for the config-file path. That resolves this requirement's
ambiguity in favor of the single-choke-point alternative it had described
(rather than the request-construction-time default it originally proposed):
no `radcli_ctx` can reach `radcli_request_new()` with an invalid
`radius_timeout`/`radius_retries` in the first place, since
`radcli_ctx_apply()` itself now rejects them, making a second check inside
`radcli_request_new()` unreachable dead code. The DAE-only-context
regression this document's Ambiguity note raised as the cost of that
alternative did not materialize: `REQ-CONFIG2-CFG-004`'s authserver
requirement was relaxed to "authserver or a configured DAE listener"
instead, so `tests/dae.c`/`tests/dae-codec.c` needed only to add a valid
`radius_timeout`/`radius_retries` (already harmless/unused for a DAE-only
context) rather than a dummy `authserver`.
**Links:** REQ-CONFIG2-CFG-004, REQ-NET2-INIT-004, REQ-NET2-INIT-006,
REQ-CONFIG-CFG-010

### REQ-NET2-INIT-009 — radcli_request_set_timeout overrides one request's timeout and retries before it is performed

**Requirement:** `radcli_request_set_timeout(r, timeout_ms, retries)` MUST
replace the `radius_timeout`/`radius_retries` values `r` captured at
construction (REQ-NET2-INIT-006) with `timeout_ms` (milliseconds to wait for
a reply per attempt) and `retries` (retransmissions after the first send),
and return 0. They then govern `r` in every `radcli_request_perform()` mode
exactly as the configured values would: `r` resolves to `RADCLI_TIMEOUT`
once `retries + 1` attempts of `timeout_ms` milliseconds each have gone
unanswered, counted from `radcli_request_perform()` (for
`RADCLI_REQUEST_SENDONLY_NONBLOCK`, including time the packet spends
queued, REQ-NET2-SEND-018). The call MUST NOT change the context's
configuration or any other request, and MUST NOT affect the deadline for
establishing the context's shared TCP/TLS/DTLS connection, which remains
`radius_timeout`. It MUST return -1 and leave `r` unchanged if `r` is NULL,
if `r` has already been passed to `radcli_request_perform()`, if
`timeout_ms <= 0`, or if `retries < 0` — the same bounds
`radcli_ctx_apply()` enforces on the configured values
(REQ-CONFIG2-CFG-004).
**Strength:** MUST
**Status:** DERIVED — added for ocserv's shutdown, which must send its final
Accounting-Stops without retransmission and within a fixed deadline
independent of `radius_timeout`/`radius_retries`, over the context's existing
connection (ocserv#648).
**Source:** lib/request.c (`radcli_request_set_timeout()`),
include/radcli/radcli2.h, lib/radcli2.map.in
**Acceptance:** [INIT] unit, local — `tests/request-set-timeout.c`, against
a local UDP socket that never replies, with the context configured for
`radius_timeout 1`, `radius_retries 2`: a `RADCLI_REQUEST_SENDONLY_NONBLOCK`
request set to `(1500, 0)` reaches `RADCLI_TIMEOUT` after about 1.5 seconds
with exactly one datagram sent; a blocking request set to `(500, 0)` sends one
datagram and times out after about 0.5 seconds; a request on the same context without the call still sends
three. NULL, an already-performed request, `timeout_ms` 0 or negative, and
`retries` negative each return -1.
**Links:** REQ-NET2-INIT-006, REQ-NET2-SEND-018, REQ-CONFIG2-CFG-004

---

## NET — descriptor exposure and validated dispatch

### REQ-NET2-NET-001 — radcli exposes ctx's descriptor(s) and never drives a loop

**Requirement:** `radcli_ctx_get_poll(ctx, pfds, max_pfds, &nfds, &timeout_ms)`
MUST fill the caller-supplied `pfds` array (capacity `max_pfds`, MUST be at
least `RADCLI_CTX_MAX_POLLFDS` == 2, else the call fails) with the
descriptor(s) to watch and the direction(s) to watch each in, report how many
of them it used in `*nfds` (0 if there is nothing to watch yet), and radcli
MUST NOT call `poll()`, `select()`, `epoll_wait()`, or sleep on the caller's
behalf, so that any event loop (libev, libevent, epoll, plain `poll()`) can
host it. Without an active UDP DAE listener (no `radcli_dae`, or a RadSec
one under `dae-accept yes`), this is at most one descriptor: the session fd
(TCP/TLS/DTLS, also carrying any in-flight `RADCLI_REQUEST_SENDONLY` request
traffic, REQ-NET2-SEND-013/016, and any RadSec DAE traffic) or the
request-registry socket (UDP, REQ-NET2-SEND-016). An active UDP DAE listener
is reported as a second, independent descriptor alongside it under every
`serv-type` — including `dae-accept udp` under TLS/DTLS, which binds that
listener regardless of `serv-type` — the two are genuinely different local sockets/ports
(dae.md's REQ-DAE-INIT-002) and cannot be merged into one without changing
the wire protocol; two is the maximum this API ever needs. "On the caller's
behalf" means waiting: a zero-timeout `poll()` that only checks a descriptor's
state is allowed. `*timeout_ms` MUST NOT be -1 while a request or a connection
attempt is pending. The caller MUST call `radcli_ctx_dispatch()` when
`*timeout_ms` expires, even if no descriptor became ready, and MUST call
`radcli_ctx_get_poll()` again afterwards: radcli owns no timer
(REQ-GEN-SEC-003), so retransmissions, timeouts and connection attempts advance
only from those calls.

`radcli_ctx_dispatch()` reads whatever is ready — and, for the request-socket
and watchdog-deadline cases, transmits when due (REQ-NET2-SEND-013,
watchdog.md's REQ-WATCHDOG-NET-001) — without needing to know which of the
(up to two) descriptors `poll()` actually reported ready: like the pre-existing
DAE-socket path, it always attempts a non-blocking operation per slot and
tolerates "nothing there" (`EAGAIN`), so the caller never has to demultiplex
by hand. Once packet validation lands (REQ-NET2-NET-002), it demultiplexes and
invokes the registered `radcli_dae_handler`. There is deliberately no
per-object descriptor accessor (no `radcli_dae_fd()`, no per-`radcli_request`
one either — REQ-NET2-SEND-013): descriptors belong to the `radcli_ctx`, so
that a transport sharing one descriptor between DAE and ordinary requests
(already true for TCP/TLS/DTLS) never leaves an application holding a watcher on
a descriptor that silently starts meaning something else.

Reconnecting a failed TCP/TLS/DTLS session is no exception: when
`radcli_ctx_dispatch()` must send on it — a `RADCLI_REQUEST_SENDONLY`
retransmit, or the watchdog's forced reconnect to a silent peer
(REQ-WATCHDOG-NET-003) — it only begins a connection attempt
(REQ-NET-NET-023) and queues the record for the new connection
(REQ-NET2-NET-005). Each later `radcli_ctx_dispatch()` advances the attempt
as far as it goes without waiting, and `radcli_ctx_get_poll()` reports the
attempt's descriptor — `POLLOUT` while `connect()` completes, then whatever
the TLS/DTLS handshake waits for — with a timeout no later than the
attempt's deadline (or DTLS's next handshake retransmission). The one wait
that remains is name resolution when an attempt begins, bounded only by
the system resolver.
**Strength:** MUST
**Status:** DERIVED — fixes a bug (#147): `radcli_ctx_dispatch()` reconnected
synchronously, blocking for the TCP connect and the TLS/DTLS handshake (up
to `radius_timeout`, or the operating system's SYN retry timeout).
**Source:** REQ-GEN-SEC-003; lib/session.c (`attempt_begin()`,
`attempt_step()`, `radcli2_priv_sess_progress()`, `radcli2_priv_sess_poll()`,
`radcli2_priv_sess_send_queued()`, `radcli2_priv_sess_force_reconnect()`);
lib/sendserver.c (`radcli2_priv_reqreg_service_timeouts()`); lib/dae.c
(`radcli_ctx_dispatch()`, `radcli_ctx_get_poll()`,
`radcli2_priv_dae_send_watchdog()`)
**Acceptance:** [NET] positive, unit, local — `tests/dae.c`: `radcli_ctx_get_poll()` reports `*nfds == 0` before `radcli_dae_start()` and after `radcli_dae_free()` (UDP, no in-flight requests), and a valid, `POLLIN`-watched descriptor in between; no polling symbol appears in `lib/dae.c`. `src/raddaeserver.c` is a real plain-`poll()`-loop application built on exactly this contract, driven end to end by `tests/dae-tests.sh`/`tests/dae-client.py`. [NET] positive, unit, local — `tests/request-poll-multi.c`: a UDP `ctx` with both an active `radcli_dae` and several in-flight `RADCLI_REQUEST_SENDONLY` requests reports exactly two descriptors (`*nfds == 2`), not one per request. [NET] positive, unit, local — `tests/dae.c`: a `serv-type tls` `ctx` with a started `dae-accept udp` listener (no session established yet) reports the listener as a `POLLIN`-watched descriptor, and a datagram sent to it wakes `poll()` on what was reported; with a TLS connection attempt also in progress (a `RADCLI_REQUEST_SENDONLY_NONBLOCK` request to a local peer that never handshakes) it reports exactly two descriptors, one `SOCK_DGRAM` (the listener) and one `SOCK_STREAM` (the session). Confirmed failing against the unfixed code (`*nfds == 0` and `*nfds == 1` respectively). [NET] positive, unit, local — `tests/poll-inventory.c`: every socket radcli opened for a `ctx` is reported, and nothing else, across `serv-type` udp/tcp/tls/dtls × no DAE / `dae-accept udp` × idle / one `RADCLI_REQUEST_SENDONLY_NONBLOCK` request in flight, compared against `/proc/self/fd` rather than a per-case expected list; `tests/poll-inventory-tests.sh` adds RadSec `dae-accept yes` against `tests/radius-server.py --transport tls`, where only the session is reported. Confirmed failing against the code before the `dae-accept udp` listener was reported under TLS/DTLS. [NET] negative, local —
`tests/session-timeout-tests.sh`'s `stall` case: a TLS peer closes the connection on an
unanswered `RADCLI_REQUEST_SENDONLY` request and then never completes a new handshake; no
`radcli_ctx_dispatch()` call may take more than 200 ms while the request is retransmitted
and times out. Confirmed failing (2s, the synchronous reconnect) against the unfixed code.
[NET] positive, local — `tests/session-timeout.c`'s `drive()`: `*timeout_ms` is never -1 while its request is pending, on TCP, TLS and DTLS.
**Links:** REQ-GEN-SEC-003, REQ-DAE-NET-003, REQ-NET2-SEND-013, REQ-NET2-SEND-016, REQ-WATCHDOG-NET-001,
REQ-NET-NET-023

### REQ-NET2-NET-002 — validation completes before the application sees a request

**Requirement:** `radcli_ctx_dispatch()` MUST perform, in order, the source-address
check, Request Authenticator verification, Message-Authenticator verification when
that attribute is present, the Event-Timestamp freshness check, and duplicate
suppression, and MUST NOT invoke the registered `radcli_dae_handler` unless all of
them pass, so that an application never has to implement RADIUS validation itself,
and never receives a request object that has not fully passed validation
(strengthened over an app-called receive function, which could in principle be
called on a partially validated result: this API has no such public
entry point at all).
**Strength:** MUST
**Status:** DERIVED
**Source:** RFC 5176 §§2.3, 3, 6.3
**Acceptance:** [NET][SEC] negative, unit, local — `tests/dae-codec.c` sends a bad Request Authenticator, a bad Message-Authenticator, a stale Event-Timestamp, and a request from an unauthorized source (a second handle whose `dae-server` excludes the only address the test can send from) and confirms none reaches the handler and none gets a reply. `tests/dae-tests.sh` repeats the same checks end to end against `src/raddaeserver.c`, driven by `tests/dae-client.py`.
**Links:** dae.md's REQ-DAE-SEC-001 … REQ-DAE-SEC-005

### REQ-NET2-NET-003 — radcli_ctx_dispatch() on a TLS/DTLS ctx with no established session is a safe no-op for the session

**Requirement:** `radcli_ctx_dispatch()` MUST NOT read from or write to a
TLS/DTLS `ctx`'s session while none is established (never connected, or
every connection attempt so far failed), and MUST return `0` rather than
crash or report failure; `radcli_ctx_get_poll()` MUST report no descriptor
for it (`*nfds == 0`) unless a connection attempt is in progress, whose
descriptor it reports instead and which `radcli_ctx_dispatch()` advances
(REQ-NET2-NET-001). This holds even when a
`RADCLI_REQUEST_SENDONLY` request has already used `ctx`'s in-flight
registry.
**Strength:** MUST
**Status:** DERIVED
**Source:** lib/dae.c (`radcli_ctx_dispatch()`, `radcli_ctx_get_poll()`);
lib/sendserver.c (`radcli2_priv_sess_drain()`); lib/session.c
(`radcli2_priv_sess_try_recv()`, `sess_get_active_fd()`, REQ-NET-NET-019)
**Acceptance:** [NET] negative, unit, local — `tests/request.c`'s
refused-PSK-TLS-server case (REQ-NET-NET-019's acceptance).
**Links:** REQ-NET-NET-019, REQ-NET2-NET-001, REQ-NET2-SEND-012

### REQ-NET2-NET-004 — every record read from a TCP/TLS/DTLS session reaches what it belongs to, whichever call reads it

**Requirement:** Every record read from a TCP/TLS/DTLS `ctx`'s session — by a
blocking exchange (`radcli_request_perform()` with default flags,
`radcli_aaa()`, or the legacy `rc_auth()`/`rc_acct()`) or by
`radcli_ctx_dispatch()` — MUST be routed through one function,
`radcli2_priv_sess_route()` (RFC 6614 §2.1/§2.5, RFC 7360 §2.2: one
connection carries every packet type). On a TLS/DTLS session, a
Disconnect-/CoA-Request MUST go to the DAE pipeline (queued for
`radcli_ctx_dispatch()`'s handler, or answered with a 406 NAK when dynamic
authorization is off); a TCP session carries no server-initiated requests,
so there it matches nothing. A reply to an
in-flight `RADCLI_REQUEST_SENDONLY` request MUST resolve that request
(REQ-NET2-SEND-013/016/017) — never be discarded because another call
happened to read it. A blocking exchange MUST keep waiting for its own reply
after routing a record that is not (REQ-NET-NET-010). Anything that matches
nothing in flight is dropped. `radcli_ctx_dispatch()` reads every record
already available, but stops after a DAE request, so a burst of them
re-arms the caller's loop one per call; `radcli_ctx_get_poll()` reports a
zero timeout while GnuTLS holds a record no read has returned, since that
raises no `POLLIN`.
**Strength:** MUST
**Status:** DERIVED — fixes a bug: a blocking exchange discarded every
record other than its own reply, losing replies to in-flight
`RADCLI_REQUEST_SENDONLY` requests, and `radcli_ctx_dispatch()` read the
session through two paths (the request drain and the idle DAE poll), the
second of which dropped any reply it read.
**Source:** lib/sendserver.c (`radcli2_priv_sess_route()`,
`radcli2_priv_sess_drain()`, `radcli_transport_exchange()`); lib/session.c
(`radcli2_priv_sess_try_recv()`, `radcli2_priv_sess_pending()`); lib/dae.c
(`radcli_ctx_dispatch()`, `radcli_ctx_get_poll()`)
**Acceptance:** [NET] negative, local, no root —
`tests/request-tls-interleave-tests.sh` (peer: `tests/watchdog-aaa-server.py`)
sends a `RADCLI_REQUEST_SENDONLY` request with no retries, lets its reply
arrive, then performs a blocking request that reads it first; the async
request must still complete with its Access-Accept. Confirmed failing
(`RADCLI_TIMEOUT`) against the unfixed code. `tests/dae-radsec-stress-tests.sh`
covers DAE requests read by either path. `[UNDOCUMENTED-BY-TEST: the old
dispatch-internal race between the two readers was timing-dependent and is
covered by construction, not by a test.]`
**Links:** REQ-NET2-NET-001, REQ-NET2-NET-003, REQ-NET2-SEND-013,
REQ-NET2-SEND-016, REQ-NET-NET-010, REQ-DAE-SEC-015

### REQ-NET2-NET-005 — radcli_ctx_dispatch() never waits to send on a TCP/TLS/DTLS session; one bounded queue holds what cannot go out yet

**Requirement:** `radcli_ctx_dispatch()` MUST NOT wait for a TCP/TLS/DTLS
session to become writable, whatever it sends: a DAE reply, a
`RADCLI_REQUEST_SENDONLY` retransmit, or a watchdog. Each makes one
non-blocking attempt; what cannot go out at once waits in one per-session
queue, sent in order, which `radcli_ctx_dispatch()` flushes first
(non-blocking) and for which `radcli_ctx_get_poll()` asks for `POLLOUT`
while it is non-empty. The queue copies at most 8 records of its own (DAE
replies and watchdogs). A request's packet — a retransmit, or the first
transmission of a `RADCLI_REQUEST_SENDONLY_NONBLOCK` request (REQ-NET2-SEND-018) —
is queued by reference to its in-flight registry slot instead, at most
once per request, so it never finds the queue full; a retransmit falling
due while the request's packet is still queued is skipped, its timeout
running on. A request's packet leaves the queue when its slot is vacated
(reply, timeout, or `radcli_request_free()`). A record the backend has
partly accepted (GnuTLS's `GNUTLS_E_AGAIN`, or a short TCP write) MUST stay
at the head until it is sent in full — both resume only from the same data
passed again — so it is never dropped or overtaken; if its slot is vacated
meanwhile, the session keeps its own copy to finish it. A queued watchdog
counts as that round's attempt, so the watchdog is not due again until the
next interval. When the 8 copies are in use: a watchdog is skipped
(likewise counting as that round's attempt, REQ-NET2-SEND-010); a DAE reply
displaces the oldest queued DAE reply other than the head, or is dropped
itself if there is none (dae.md's REQ-DAE-SEC-013). A blocking exchange
may wait, as its contract allows: it first sends everything queued, then
its own request. A new connection attempt discards the queue, whose
records belong to the failed connection; a request's packet, a retransmit
or a watchdog sent while the attempt is in progress is queued for the new
connection, a DAE reply fails (its request arrived on the failed one).
**Strength:** MUST
**Status:** DERIVED — fixes a bug: a retransmit (and, over the shared
session, any send behind a deferred DAE reply) waited up to
`radius_timeout` for write room inside `radcli_ctx_dispatch()`, and the DAE
reply queue's overflow could drop a partly-sent record.
**Source:** lib/session.c (`radcli2_priv_sess_send_queued()`,
`radcli2_priv_sess_flush()`, `radcli2_priv_sess_unqueue()`, `sess_sendto()`,
`tcp_send()`, `attempt_begin()`); lib/dae.c
(`radcli_ctx_dispatch()`, `radcli_ctx_get_poll()`, `send_reply()`,
`radcli2_priv_dae_send_watchdog()`); lib/sendserver.c
(`radcli2_priv_reqreg_service_timeouts()`)
**Acceptance:** [NET] negative, local, no root —
`tests/radsec-send-backpressure-tests.sh` (peer:
`tests/radsec-backpressure-server.py --count 2000 --hold 10`): the peer
floods Disconnect-Requests and stops reading, so the DAE replies fill the
send window while a large `RADCLI_REQUEST_SENDONLY` request keeps
retransmitting; every `radcli_ctx_dispatch()` call must return within
500ms. Confirmed failing (2s, a retransmit waiting for write room) against
the unfixed code.
**Links:** REQ-NET2-NET-001, REQ-NET2-SEND-013, REQ-NET2-SEND-010,
REQ-NET2-SEND-018, REQ-DAE-SEC-013, REQ-WATCHDOG-NET-001

---

## SEND — packet construction

### REQ-NET2-SEND-008 — Access-Request uses a random Request Authenticator and carries Message-Authenticator

**Requirement:** For `RADCLI_CODE_ACCESS_REQUEST`, `radcli_request_perform()`
MUST fill the Request Authenticator with `rc_get_random_bytes()` output (not a
predictable value), encode attributes with `radcli_avp_encode()`
reserving `2 + MD5_DIGEST_SIZE` bytes, and append a Message-Authenticator
attribute via `add_msg_auth_attr()` before transmission — mirroring
`rc_send_server_ctx()`'s non-accounting path so the two share one proven
implementation of this framing, not a second copy. This mirroring extends to
*which* secret keys that HMAC: for a TLS/DTLS `authserver`, that MUST be the
RFC 6614/7360 fixed RadSec secret, exactly as `rc_send_server_ctx()` already
resolves it (`REQ-NET2-SEND-015`) — until fixed, `radcli_encode_request()`
used whatever secret was configured (empty, ordinarily) instead, a real
divergence this requirement's own text did not previously flag.
**Strength:** MUST
**Status:** DERIVED
**Source:** lib/request.c (`radcli_encode_request()`, non-accounting branch); cf.
lib/legacy/send.c (`rc_send_server_ctx()`'s equivalent branch)
**Acceptance:** [SEND] interoperability, root+FreeRADIUS —
`tests/request-freeradius.c`'s Access-Request/Access-Accept check (needs
Message-Authenticator to be accepted by a real FreeRADIUS server).
**Links:** REQ-NET-SEC-* (net.md's Message-Authenticator requirements), REQ-NET2-SEND-015

### REQ-NET2-SEND-009 — Accounting-Request Authenticator is MD5(header+zero-vector+attrs+secret)

**Requirement:** For `RADCLI_CODE_ACCOUNTING_REQUEST`,
`radcli_request_perform()` MUST encode attributes against an all-zero vector,
then compute the transmitted Request Authenticator as
`rc_md5_calc()` over the fully-assembled header+attributes followed by the
shared secret (secret truncated to `MAX_SECRET_LENGTH` if longer), per RFC
2866 — mirroring `rc_send_server_ctx()`'s accounting path.
**Strength:** MUST
**Status:** DERIVED
**Source:** lib/request.c (`radcli_encode_request()`, accounting branch); cf.
lib/legacy/send.c (`rc_send_server_ctx()`'s equivalent branch)
**Acceptance:** [SEND] interoperability, root+FreeRADIUS —
`tests/request-freeradius.c`'s Accounting-Request/Accounting-Response check
(a server that recomputes and rejects a mismatched Authenticator would fail
this test).

### REQ-NET2-SEND-010 — the request ID's source depends on whether the request shares a socket or session with other requests in flight

**Requirement:** `radcli_encode_request()` (lib/request.c, shared by every
call path: the blocking `flags == 0` path via `radcli_do_exchange()`/
`radcli_transport_exchange()`, `radcli_aaa()`, the watchdog, and
`RADCLI_REQUEST_SENDONLY`) takes the packet's `id` octet as a required
parameter and MUST use exactly the value passed — it does not draw one
itself, so each call site states where its `id` comes from:

- `RADCLI_REQUEST_SENDONLY` MUST pass the Identifier `ctx`'s in-flight
  registry reserved for it (REQ-NET2-SEND-016's LRU allocation), reserved
  *before* this call — never patched into the wire packet afterward, since
  `id` is itself covered by the Message-Authenticator HMAC.
- On a TCP/TLS/DTLS `ctx` whose registry exists (some `RADCLI_REQUEST_SENDONLY`
  request has used it), the blocking path, `radcli_aaa()` and the watchdog
  share one session with those requests, so they MUST also reserve their
  Identifier from the registry: a blocking request holds it until its
  exchange ends, a watchdog until its reply arrives or the next watchdog is
  sent. With every Identifier in flight, a blocking request MUST fail with
  `RADCLI_ERROR` without sending, and the watchdog MUST skip that send.
- Otherwise — UDP, where each blocking exchange has its own socket, or a
  TCP/TLS/DTLS `ctx` with no registry, so nothing else is in flight on the
  session — the `id` MUST be drawn from `rc_get_random_byte()`
  (lib/rc-random.c), never from `random()`/`rand()` (REQ-GEN-SEC-007).

Neither RFC 2865 §3 nor RFC 5080 requires the Identifier to be
unpredictable; RFC 5080 §2.1.1 recommends LRU (rotating, not random)
allocation and forbids reusing one still in flight. The legacy
`rc_auth()`/`rc_acct()` path keeps its caller-visible `SEND_DATA.seq_nbr`
(random by default) and does not reserve from the registry: interleaving it
with in-flight `RADCLI_REQUEST_SENDONLY` requests on one TCP/TLS/DTLS handle can
reuse an Identifier still in flight.
**Strength:** MUST
**Status:** DERIVED — extended 2026-10-02: the blocking path and watchdog
used a random Identifier even on a TLS/DTLS session shared with in-flight
`RADCLI_REQUEST_SENDONLY` requests, so it could equal one of theirs.
**Source:** lib/request.c (`radcli_encode_request()`, `radcli_do_exchange()`);
lib/sendserver.c (`radcli2_priv_reqreg_pick_id()`); lib/dae.c
(`radcli2_priv_dae_send_watchdog()`); RFC 2865 §3; RFC 5080 §2.1.1
**Acceptance:** [SEND] unit, local — a request performed with `flags == 0`
or via `radcli_aaa()` over UDP carries a `rc_get_random_byte()`-sourced
`id` (statistical/uniqueness testing `Needs-domain-check`). [SEND] unit,
local — a `RADCLI_REQUEST_SENDONLY` request's `id` on the wire equals the
Identifier the registry assigned it (REQ-NET2-SEND-016's acceptance).
[SEND] negative, local, no root — `tests/radsec-shared-ids-tests.sh` (peer:
`tests/watchdog-aaa-server.py`) fills a TLS `ctx`'s registry directly: with
one Identifier free a blocking request uses exactly that one; with none
free it fails without sending and a due watchdog is skipped; once one is
freed the watchdog uses exactly that one. Confirmed failing (a random
Identifier, and a request sent with none free) against the unfixed code.
**Links:** REQ-GEN-SEC-007, REQ-NET2-SEND-016, REQ-NET2-NET-004,
REQ-WATCHDOG-NET-001

### REQ-NET2-SEND-011 — a request may be performed at most once, regardless of flags

**Requirement:** `radcli_request_perform()` MUST return `RADCLI_ERROR`
immediately, without sending anything, if called on a request that has
already been performed (`r->performed` already set, regardless of which
`flags` value the prior call used) or if `r` is `NULL`. A caller needing a
retransmission with different content MUST construct a new
`radcli_request` via `radcli_request_new()`.
**Strength:** MUST
**Status:** DERIVED
**Source:** lib/request.c (`radcli_request_perform()` checks/sets
`r->performed` before branching on `flags`); contract restated in
`include/radcli/radcli2.h`'s doc comment ("May be called only once per
request")
**Acceptance:** [SEND] unit, local — `tests/request.c` calls
`radcli_request_perform(r, 0)` twice on the same request (second call
without network access available) and confirms the second returns
`RADCLI_ERROR` without hanging or crashing; a second test constructs a
request, calls `radcli_request_perform(r, RADCLI_REQUEST_SENDONLY)`, then
confirms both a second `radcli_request_perform(r, RADCLI_REQUEST_SENDONLY)`
call and a `radcli_request_perform(r, 0)` call on the same (now-performed)
request return `RADCLI_ERROR`.
**Links:** REQ-NET2-ERR-012, REQ-NET2-SEND-012

### REQ-NET2-SEND-012 — RADCLI_REQUEST_SENDONLY sends without blocking for a reply

**Requirement:** `radcli_request_perform(r, RADCLI_REQUEST_SENDONLY)` MUST
build the same wire packet the default (`flags == 0`) call would (shared
`radcli_encode_request()` helper, same Request/Accounting-Request
Authenticator and Message-Authenticator rules as
REQ-NET2-SEND-008/009/010), then call `radcli_transport_send_async()` — a
single transmission to the first resolved address only (no DNS-level
fail-over, unlike the default flags; only a later `radcli_ctx_dispatch()`
retransmits, REQ-NET2-SEND-013), leaving the socket open rather than
closing it immediately. It MUST return `RADCLI_OK` once the packet is
handed to the socket layer, `RADCLI_ERROR` on any earlier failure (name
resolution, packet encoding, or the send itself), and MUST NEVER return
`RADCLI_TIMEOUT` (`radcli_request_perform()` itself never blocks for a
reply under this flag). `r->reply_code` and `r->reply_attrs` MUST remain
unchanged until (and unless) a later `radcli_ctx_dispatch()` call resolves
`r` (see REQ-NET2-SEND-013). This flag serves two distinct caller
patterns without a second flag or a second entry point: fire-and-forget
(call `radcli_request_free()` without ever calling `radcli_ctx_dispatch()`
— see REQ-NET2-SEND-014) and poll-driven async request/reply (drive
`radcli_ctx_get_poll()`/`radcli_ctx_dispatch()` — REQ-NET2-NET-001 —
to completion, reading the outcome with `radcli_request_done()`).
On a TLS/DTLS `ctx` whose session is not yet established (or is marked for
restart), this call MUST establish it before transmitting, exactly as the
default flags do (REQ-NET-NET-005's deferred, first-use handshake) — it
MUST NOT fail merely because no earlier call happened to connect the
session first. `RADCLI_REQUEST_SENDONLY_NONBLOCK` (REQ-NET2-SEND-018) is the
exception: with it, the session is connected and the packet sent by later
`radcli_ctx_dispatch()` calls instead.
**Strength:** MUST
**Status:** DERIVED
**Source:** lib/request.c (`radcli_request_perform()`'s
`RADCLI_REQUEST_SENDONLY` branch calling `radcli_transport_send_async()`);
lib/sendserver.c's `radcli_transport_send_async()` (single address, `ctx`'s
persistent request socket left open and registered in `ctx`'s in-flight
registry rather than closed — REQ-NET2-SEND-016)
**Acceptance:** [SEND] unit, local — `tests/request.c` sends a
`RADCLI_REQUEST_SENDONLY` Accounting-Request to an unreachable address
(192.0.2.1, RFC 5737), used purely as fire-and-forget (freed without
calling `radcli_ctx_dispatch()`), and confirms `RADCLI_OK` is returned
promptly (no timeout wait). [SEND] positive, local —
`tests/request-tls-secret-tests.sh`'s `sendonly` mode issues
`RADCLI_REQUEST_SENDONLY` as a fresh TLS `ctx`'s first operation and
drives it to an Access-Accept via `radcli_ctx_get_poll()`/
`radcli_ctx_dispatch()`.
**Links:** REQ-NET-NET-005, REQ-NET2-SEND-008, REQ-NET2-SEND-009, REQ-NET2-SEND-010,
REQ-NET2-SEND-011, REQ-NET2-SEND-013, REQ-NET2-SEND-014

### REQ-NET2-SEND-013 — radcli_ctx_get_poll()/radcli_ctx_dispatch() drive a RADCLI_REQUEST_SENDONLY request's reply to completion; radcli_request_done() reads the outcome without I/O

**Requirement:** After `radcli_request_perform(r, RADCLI_REQUEST_SENDONLY)`
returns `RADCLI_OK`, `r` is registered in `ctx`'s in-flight request registry
(REQ-NET2-SEND-016) under a collision-free RADIUS Identifier, and is driven
to completion entirely by the caller's normal `radcli_ctx_get_poll()`/
`radcli_ctx_dispatch()` loop (REQ-NET2-NET-001) — there is no
per-request descriptor, poll-events, or timeout accessor: `r`'s retransmit/
timeout deadline is one of the inputs `radcli_ctx_get_poll()`'s `timeout_ms`
already folds in (REQ-NET2-NET-001), and `radcli_ctx_dispatch()` is what
performs the non-blocking I/O, never `r`'s own accessor, matching how a DAE
packet or a watchdog send is already driven through the same one call
(watchdog.md's REQ-WATCHDOG-NET-001). Each `radcli_ctx_dispatch()` call MUST
attempt at most one non-blocking read from `ctx`'s request socket per
registered slot, retransmitting to the same address (never a different one —
no DNS fail-over under SENDONLY, per REQ-NET2-SEND-012) up to `r`'s
configured retry count once its deadline has passed, before marking it
`RADCLI_TIMEOUT`; on a validated reply (matched to a registry slot by source
address and Identifier, REQ-NET2-SEND-016) it MUST decode it with the same
Response Authenticator / Message-Authenticator verification and
`radcli_avp_decode()` call the default (`flags == 0`) path uses, populate
`r->reply_code`/`r->reply_attrs` identically, and mark the slot `RADCLI_OK`.
`radcli_request_done(r)` MUST perform no I/O of its own: it MUST return
`RADCLI_AGAIN` while `r`'s registry slot is still unresolved — a caller may
poll it as often as it likes between `dispatch()` calls without side
effects — and, on the first call after the slot resolves, the terminal
result `radcli_ctx_dispatch()` recorded (`RADCLI_OK`/`RADCLI_TIMEOUT`/
`RADCLI_ERROR`), moving the decoded reply into `r` for
`radcli_request_code()`/`radcli_request_attrs()`. The terminal result is
reported once: every later call MUST return `RADCLI_ERROR`, while the reply
stays readable through those accessors. Calling `radcli_request_done()` on a
request never sent with `RADCLI_REQUEST_SENDONLY` MUST return
`RADCLI_ERROR` without touching `r->reply_code`/`r->reply_attrs`.
**Strength:** MUST
**Status:** DERIVED
**Source:** lib/request.c's `radcli_request_done()`; lib/dae.c's
`radcli_ctx_get_poll()`/`radcli_ctx_dispatch()`; lib/sendserver.c's
request-registry drain (replacing the old per-call socket) and shared `decode_reply()` helper (also used by
`radcli_transport_exchange()`'s blocking path, untouched by this change)
**Acceptance:** [SEND] unit, local — `tests/request.c` drives
`radcli_ctx_get_poll()`/`radcli_ctx_dispatch()` through a real `poll()` loop
against the unreachable 192.0.2.1 and confirms `radcli_request_done()`
eventually returns `RADCLI_TIMEOUT` (never spinning past a small iteration
bound), and that `radcli_request_done()` returns `RADCLI_ERROR` for a
request performed via the default (`flags == 0`) path. [SEND] interop,
root+FreeRADIUS — `tests/request-freeradius.c` drives the same loop against
a real server and confirms the decoded Access-Accept matches the
synchronous path's own result byte-for-byte (same `Framed-IP-Address`).
[SEND] unit, local — `tests/request-poll-multi.c` performs several
concurrent `RADCLI_REQUEST_SENDONLY` requests on one `ctx` and confirms all
resolve correctly while genuinely sharing one descriptor
(`radcli_ctx_get_poll()` reports the same fd throughout, not one per
request), and that a second `radcli_request_done()` after a request's
terminal result returns `RADCLI_ERROR`.
**Links:** REQ-NET2-SEND-012, REQ-NET2-SEND-016, REQ-NET2-NET-001,
REQ-WATCHDOG-NET-001, REQ-GEN-SEC-003

### REQ-NET2-SEND-014 — radcli_request_free() releases a still-pending RADCLI_REQUEST_SENDONLY exchange's registry slot

**Requirement:** `radcli_request_free(r)` MUST vacate `r`'s slot in `ctx`'s
in-flight request registry (REQ-NET2-SEND-016), freeing its Identifier for
reuse by a later `radcli_request_perform()`, if `radcli_request_done(r)`
never reached a terminal result for `r` (including never having been called
at all) — this MUST NOT leak the slot. Unlike before this change, `r`'s own
lifetime carries no socket of its own to close: `ctx`'s persistent request
socket (REQ-NET2-SEND-016) outlives any individual request and is released
only by `radcli_ctx_free()`. This is what makes fire-and-forget under
`RADCLI_REQUEST_SENDONLY` (REQ-NET2-SEND-012) just "perform() then free()",
with no separate close step for the caller to remember. A request that
never called `radcli_request_perform(r, RADCLI_REQUEST_SENDONLY)`, or whose
outcome already reached a terminal result, MUST be unaffected (no
double-release of an already-vacated slot). A packet of `r`'s still queued
on a TCP/TLS/DTLS session leaves the queue with the slot
(REQ-NET2-NET-005, REQ-NET2-SEND-018).
**Strength:** MUST
**Status:** DERIVED
**Source:** lib/request.c's `radcli_request_free()` calling into
lib/sendserver.c's registry-abort helper (replacing the old
`radcli_transport_async_abort()`, which used to close a private socket)
**Acceptance:** [SEND] unit, local — `tests/request.c`'s fire-and-forget
`RADCLI_REQUEST_SENDONLY` case calls `radcli_request_free()` without ever
calling `radcli_ctx_dispatch()`; the process exits cleanly, and a
follow-up request on the same `ctx` can reuse the same Identifier (proving
the slot, not just process exit, was actually vacated). [SEND] interop,
root+FreeRADIUS — `tests/request-freeradius.c`'s equivalent case, verified
server-side via the captured `radiusd` debug trace (REQ-NET2-SEND-012's
fire-and-forget acceptance note).
**Links:** REQ-NET2-SEND-012, REQ-NET2-SEND-016

### REQ-NET2-SEND-015 — `radcli_encode_request()` MUST use the RFC 6614/7360 fixed secret for a TLS/DTLS `radcli_ctx`

**Requirement:** `radcli_encode_request()` MUST resolve its effective secret
to `rh->so.static_secret` whenever `rh->so_type` is `RC_SOCKET_TLS` or
`RC_SOCKET_DTLS` and that field is set, overriding whatever secret its
caller passed in — before that secret is used for anything, since it feeds
both `radcli_avp_encode()`'s RFC 2865 §5.2 `User-Password` encryption and
`add_msg_auth_attr()`'s Message-Authenticator HMAC. This MUST hold
regardless of which of `radcli_encode_request()`'s two callers (blocking
`radcli_do_exchange()`, used by both `radcli_request_perform()` and
`radcli_aaa()`, or the `RADCLI_REQUEST_SENDONLY` path calling it directly)
is in use, and matches `REQ-CONFIG-CFG-019`'s already-established rule that
a TLS/DTLS `authserver`/`acctserver` carries no meaningful secret of its own
to resolve.
**Strength:** MUST
**Status:** DERIVED — fixes a bug, not a new feature: before this, both
`radcli_request_new()` (`r->secret`) and `radcli_aaa()` (`lib/aaa2.c`) fed
`radcli_encode_request()` whatever secret `servers->secret[0]` held (empty,
for an ordinarily-configured TLS/DTLS `authserver` with no inline secret —
the only form `rc_init_tls()` accepts outside PSK), so both the Access-
Request's own Message-Authenticator and its `User-Password` encryption were
silently keyed wrong for every TLS/DTLS radcli2-API request. The legacy
`rc_send_server_ctx()` path (`lib/legacy/send.c`) never had this bug: it
already applies this exact override *before* encoding, the same idiom
`lib/sendserver.c`'s `radcli_transport_exchange()`/
`radcli_transport_send_async()` apply too, just too late there to affect a
packet `radcli_encode_request()` already built.
**Source:** lib/request.c's `radcli_encode_request()`
**Acceptance:** [SEND] negative→positive, local — `tests/request-tls-secret.c`/
`tests/request-tls-secret-tests.sh`, against `tests/request-tls-secret-
server.py` (decodes the Access-Request's Message-Authenticator and
`User-Password` independently against the real RFC 6614 secret and reports
each on its own): confirmed failing (`msgauth=bad`, `password=bad`) against
the unfixed code, passing (`msgauth=ok`, `password=ok`) after. Its
`sendonly` mode repeats the check through the `RADCLI_REQUEST_SENDONLY`
caller.
**Links:** REQ-CONFIG-CFG-019, REQ-NET2-SEND-008

### REQ-NET2-SEND-016 — one ctx-owned socket serves every RADCLI_REQUEST_SENDONLY exchange, demultiplexed by a 256-slot Identifier registry

**Requirement:** A `radcli_ctx`'s UDP transport MUST open at most one
persistent, unconnected request socket, lazily on the first
`radcli_request_perform(r, RADCLI_REQUEST_SENDONLY)` call that needs one,
kept open for `ctx`'s own lifetime and closed only by `radcli_ctx_free()`.
This socket MUST serve both Access-Request and Accounting-Request traffic on
the same `ctx`: `plain_get_fd()` (`lib/config.c`) binds an ephemeral port
independent of destination, so only the destination address/port/secret
recorded per in-flight registry slot (below) distinguishes an Access-Request
bound for `authserver` from an Accounting-Request bound for `acctserver`. A
TCP/TLS/DTLS `ctx` needs no separate socket: it reuses its established session fd
(`sfuncs->get_active_fd()`), already carrying both request types per
`REQ-NET2-INIT-002`.

`radcli_request_perform()` MUST allocate each request a RADIUS Identifier
that does not collide with any other request in flight on the same `ctx`,
tracked in a fixed-size, `ctx`-owned in-flight registry of
`RADCLI_CTX_MAX_INFLIGHT` (256) slots — the RADIUS Identifier is one octet
(RFC 2865 §3), so 256 is a hard protocol ceiling, not a tunable, shared
across auth and acct traffic combined on one `ctx`. This registry is
instance state on `ctx`, not library-global or `static` (REQ-GEN-SEC-005
compliant), and mirrors dae.md's `RADCLI_DAE_SLOTS`/`struct radcli_dae_slot`
in shape. `radcli_request_perform(r, RADCLI_REQUEST_SENDONLY)` MUST return
`RADCLI_ERROR` without sending anything if no free Identifier/slot is
available.

Identifier allocation MUST use least-recently-used (LRU) selection among the
registry's currently-free slots, per RFC 5080 §2.1.1 ("Clients SHOULD
allocate Identifiers via a least-recently-used (LRU) method"), MUST NOT
reuse an Identifier still recorded as in flight (RFC 5080 §2.1.1's own MUST
NOT), and MUST NOT use `rc_get_random_byte()` or any other random source:
unlike the Request Authenticator (REQ-NET2-SEND-008/009) or the default
per-call `id` (REQ-NET2-SEND-010), neither RFC 2865 §3 nor RFC 5080 requires
the Identifier to be unpredictable, and LRU maximizes the time before reuse,
minimizing misattribution of a stale, delayed reply. A round-robin cursor
over the 256 slots, skipping occupied ones, satisfies both RFC 5080
constraints with O(1) amortized cost.

Because the socket is shared and unconnected, a reply is accepted only from
the destination recorded in `r`'s registry slot, and retransmissions go to
that destination, as for every UDP exchange (REQ-NET-NET-024).
**Strength:** MUST
**Status:** DERIVED
**Source:** lib/config.c (`plain_get_fd()`, ephemeral-port bind
independent of destination/type); lib/sendserver.c (`radcli_transport_send_async()`/registry
drain, replacing the old per-call `sfuncs->get_fd()`); lib/includes.h
(`struct rc_conf`'s `req_fd`/in-flight-registry fields); cf. lib/dae.c
(`RADCLI_DAE_SLOTS`/`struct radcli_dae_slot`, the precedent this mirrors)
**Acceptance:** [SEND] unit, local — `tests/request-poll-multi.c` performs
`RADCLI_CTX_MAX_INFLIGHT` concurrent `RADCLI_REQUEST_SENDONLY` requests on
one `ctx`, confirms `radcli_ctx_get_poll()` reports exactly one fd
throughout (not one per request), confirms one further
`radcli_request_perform()` fails with `RADCLI_ERROR` while all 256 slots
are occupied, and confirms a freed slot's Identifier becomes available
again once its request completes or is freed. The source check's acceptance
is REQ-NET-NET-024's. [SEND] unit, local — freeing a request
mid-sequence (vacating a slot out of order) and then performing several new
`RADCLI_REQUEST_SENDONLY` requests confirms the vacated slot's Identifier is
reused only after every other, longer-free slot has been (LRU order, not
lowest-available-first or random), and that no Identifier still recorded as
in flight is ever reassigned (RFC 5080 §2.1.1's MUST NOT).
**Links:** REQ-GEN-SEC-005, REQ-GEN-SEC-007, REQ-DAE-SEC-001, REQ-NET-NET-024,
REQ-NET2-SEND-010, REQ-NET2-SEND-013, REQ-NET2-SEND-014

**Scope:** this requirement, and REQ-NET2-SEND-013/014's rewrite above,
apply only to `radcli2`'s async surface (`radcli_request_*`,
`radcli_ctx_get_poll()`/`_dispatch()`). The legacy `libradcli` API
(`rc_auth()`/`rc_acct()`, lib/legacy/buildreq.c) and its blocking
`radcli_transport_exchange()` core (lib/sendserver.c) are unaffected: they
continue to open and close one socket per call, exactly as before.

### REQ-NET2-SEND-017 — WITHDRAWN — the request-registry drain discards a datagram shorter than the RADIUS header or than its own Length field

**Status:** WITHDRAWN — superseded by `net.md`'s `REQ-NET-ERR-005`, which now states the same
length rule once for every UDP/DTLS exchange, blocking and `RADCLI_REQUEST_SENDONLY` alike,
together with this requirement's rationale and acceptance. Kept here, WITHDRAWN rather than
deleted, per `README.md`'s ID-stability rule.
**Links:** REQ-NET-ERR-005

### REQ-NET2-SEND-018 — RADCLI_REQUEST_SENDONLY_NONBLOCK submits a request without waiting for the network

**Requirement:** `radcli_request_perform(r,
RADCLI_REQUEST_SENDONLY_NONBLOCK)` MUST reserve `r`'s Identifier and encode its
packet exactly as `RADCLI_REQUEST_SENDONLY` does (REQ-NET2-SEND-012/016),
then make one non-blocking attempt to send it, and MUST NOT wait for the
network. On a TCP/TLS/DTLS `ctx` whose session is not established, is
connecting, or cannot take the packet at once, the packet MUST be queued
on the session (REQ-NET2-NET-005), beginning a connection attempt if
none is in progress (REQ-NET-NET-023), and sent by a later
`radcli_ctx_dispatch()`. On UDP, a send the socket refuses with `EAGAIN`
counts as a lost packet. Either way `r`'s timeout runs from this call and
its outcome is read with `radcli_request_done()` (REQ-NET2-SEND-013). A
packet whose connection fails before it goes out is lost with that
connection: it is sent again over the next one at its deadline, like any
retransmission (REQ-NET-NET-022), and `r` ends in `RADCLI_TIMEOUT` once
its retries are exhausted. The call returns `RADCLI_ERROR` only for what
fails before the packet is sent or queued: no free Identifier, encoding,
name resolution, a connection attempt that cannot begin, or a send error
on an established connection. Name resolution is the one wait that
remains (REQ-NET2-NET-001).

`radcli_request_free()` on such a request MUST remove its packet from the
session's queue if it is still there, so a request freed before its first
`radcli_ctx_dispatch()` is never sent; a packet the backend has partly
accepted is still sent in full (REQ-NET2-NET-005), and its reply is
ignored.

The flag's value MUST include `RADCLI_REQUEST_SENDONLY`'s bit, so that a
library predating the flag runs the request as `RADCLI_REQUEST_SENDONLY`
rather than as a blocking exchange, whose outcome `radcli_request_done()`
could not report.
**Strength:** MUST
**Status:** DERIVED — addresses #147: `RADCLI_REQUEST_SENDONLY` waits for
the TCP connect, the TLS/DTLS handshake, and for write room on a congested
session; an event-loop application had no way to submit a request without
those waits.
**Source:** include/radcli/radcli2.h (`RADCLI_REQUEST_SENDONLY_NONBLOCK`);
lib/request.c (`radcli_request_perform()`); lib/sendserver.c
(`radcli_transport_send_async()`, `radcli2_priv_reqreg_release()`,
`radcli2_priv_reqreg_service_timeouts()`); lib/session.c
(`radcli2_priv_sess_send_queued()`, `radcli2_priv_sess_unqueue()`)
**Acceptance:** [SEND] negative, unit, local — `tests/request.c`: the
flag's value includes `RADCLI_REQUEST_SENDONLY`'s bit, and
`RADCLI_REQUEST_SENDONLY_NONBLOCK` to the unreachable 192.0.2.1 returns `RADCLI_OK` and is driven to `RADCLI_TIMEOUT`. [NET]
negative, local, no root — `tests/session-timeout-tests.sh`'s
`nonblock-mute` case: a TLS peer accepts the TCP connection and never
answers the handshake; `radcli_request_perform()` and every
`radcli_ctx_dispatch()` call must return within 200 ms and the request
must end in `RADCLI_TIMEOUT`. [SEND] positive, local, no root — its
`nonblock-burst` case, over TCP and TLS: 20 requests submitted before the
connection is established, 5 of them freed before the first
`radcli_ctx_dispatch()`; the other 15 must succeed and the peer must
receive exactly 15. Both confirmed failing against the code before this
flag existed. [NET] negative, local, no root —
`tests/nonblock-backpressure-tests.sh`'s `hold` case, over TCP and TLS:
the peer stops reading and both socket buffers are shrunk, so large
requests fill the send window; every `radcli_request_perform()` and
`radcli_ctx_dispatch()` call must return within 200 ms,
`radcli_ctx_get_poll()` must ask for `POLLOUT` (packets are queued), and
once the peer reads again it must receive every packet intact and in
order, each request completing with its own reply. Its `cancel` case: the
same requests are all freed while the window is full, and every
Identifier is then reused by new requests that overwrite their slots'
packets; the peer must receive an intact, contiguous prefix of the freed
requests followed by every new one, never a freed request that had not
started (some must not arrive), and every new request must complete with
its own reply even though the freed packet's reply arrives under a reused
Identifier.
**Links:** REQ-NET2-NET-001, REQ-NET2-NET-005, REQ-NET2-SEND-012,
REQ-NET2-SEND-013, REQ-NET2-SEND-014, REQ-NET2-SEND-016, REQ-NET-NET-022,
REQ-NET-NET-023

### REQ-NET2-SEND-019 — radcli_request_perform() rejects flags it does not define

**Requirement:** `radcli_request_perform(r, flags)` with `flags` other than
`RADCLI_REQUEST_NONE`, `RADCLI_REQUEST_SENDONLY` or
`RADCLI_REQUEST_SENDONLY_NONBLOCK` MUST log an error and return
`RADCLI_ERROR`, leaving `r` unperformed, so that a flag this library does
not know fails instead of running as a different kind of request.
**Strength:** MUST
**Status:** DERIVED
**Source:** lib/request.c (`radcli_request_perform()`)
**Acceptance:** [SEND] negative, unit, local — `tests/request.c`: bit 1 alone
and an undefined bit each return `RADCLI_ERROR`, after which
`RADCLI_REQUEST_SENDONLY_NONBLOCK` on the same `r` returns `RADCLI_OK`.
Confirmed failing (`RADCLI_TIMEOUT`, a blocking exchange) against the code
before this check existed.
**Links:** REQ-NET2-SEND-012, REQ-NET2-SEND-018

### REQ-NET2-SEND-020 — a request is encoded with the secret from the `servers` file when its server entry carries none

**Requirement:** When the server entry a request is sent to has no secret
of its own (no inline `host:port:secret`, no `secret` option, no
`radcli_ctx_set_secret()` call) and the transport has no fixed RadSec secret
(`REQ-NET2-SEND-015`), `radcli_request_perform()` in every mode and every
`radcli_aaa()` attempt MUST resolve that server's secret from the `servers`
credentials file (`REQ-CONFIG-CFG-018`) *before* `radcli_encode_request()`
builds the packet, so that User-Password, the Accounting-Request
Authenticator and Message-Authenticator are keyed with the same secret the
reply is later verified and decoded with. A server the `servers` file has no
entry for MUST fail the request with `RADCLI_ERROR` before anything is sent.
The application MUST NOT need to look up, or know how, the secret was
configured: `radcli_ctx_read_config()` alone is enough, as
`REQ-CONFIG2-SECRET-005` promises for a legacy config file.
**Strength:** MUST
**Status:** DERIVED — fixes a bug: the `servers` file was consulted only
inside `radcli_transport_exchange()`/`radcli_transport_send_async()`, after
the packet had already been encoded with an empty secret, so a server
verifying the request discarded it. The legacy `rc_send_server_ctx()`
(`lib/legacy/send.c`) resolves the secret before encoding and never had
this bug.
**Source:** lib/request.c (`radcli_do_exchange()`, `radcli_request_perform()`'s
`RADCLI_REQUEST_SENDONLY` branch)
**Acceptance:** [SEND] negative→positive, local —
`tests/request-servers-file-tests.sh`, against `tests/radius-server.py
--verify-request` (discards a request whose Message-Authenticator or
Accounting-Request Authenticator does not verify): with a config whose
secret comes only from a `servers` file, an Access-Request and an
Accounting-Request each return `RADCLI_OK` through blocking
`radcli_request_perform()`, `RADCLI_REQUEST_SENDONLY` and `radcli_aaa()`;
confirmed failing (peer discards, client times out) against the unfixed
code. Each Access-Accept carries a salt-encrypted Tunnel-Password
(`--reply-tunnel-password`) that must decrypt to its plaintext, so the reply
is decoded with the resolved secret too. [SEND] fail-over, local — with the
first of two servers a `--verify-request --no-reply` peer, `radcli_aaa()`
succeeds on the second, and neither peer reports an unverified request.
[SEND] negative — the same config with a wrong secret in the `servers` file
returns `RADCLI_TIMEOUT` in every mode, and the peer reports the request as
unverified; with a `servers` file that has no entries, every mode returns
`RADCLI_ERROR` and the peer receives nothing.
**Links:** REQ-CONFIG-CFG-018, REQ-CONFIG2-SECRET-005, REQ-NET2-SEND-015,
REQ-NET2-AAA-008

### REQ-NET2-SEND-021 — a request carries the configured NAS identity unless the caller supplied its own, and is refused without any

**Requirement:** `radcli_request_new()` and `radcli_aaa()` MUST build the
attributes they send from the caller's `send` list as follows:
- If `send` carries none of NAS-IP-Address, NAS-IPv6-Address or
  NAS-Identifier, the configured `nas-ip` MUST be added, as NAS-IP-Address
  for an IPv4 address or NAS-IPv6-Address for an IPv6 one, and the
  configured `nas-identifier` MUST be added as NAS-Identifier, each only if
  configured, unless the context was created with
  `RADCLI_CTX_NO_NAS_DEFAULTS` (`REQ-NET2-SEND-022`).
- If `send` carries any of them, no configured value MUST be added, and the
  caller's attributes MUST be sent unchanged: the application's NAS
  identity always overrides the configuration as a whole.
- If the resulting attributes carry none of NAS-IP-Address,
  NAS-IPv6-Address or NAS-Identifier, the request MUST be refused before
  anything is sent, with a `LOG_ERR` message: `radcli_request_new()`
  returns `NULL`, and `radcli_aaa()` returns `RADCLI_ERROR` without trying
  any server. RFC 2865 §4.1 (Access-Request), RFC 2866 §4.1
  (Accounting-Request) and RFC 3162 §2.1 (NAS-IPv6-Address) require one of
  them in every request these functions send.

Unlike the legacy `rc_send_server_ctx()` (`lib/legacy/send.c`), radcli
never substitutes its own source address when nothing is configured or
supplied: the address a NAS sends from is often not the one its server
knows it by (NAT, containers, a proxy), so only the application or its
configuration can name it.
**Strength:** MUST
**Status:** DERIVED — adds the `nas-ip`/`nas-identifier` request handling
the legacy API always had, with the caller's attributes taking precedence
instead of being replaced, and refuses requests that RFC 2865/2866 forbid.
**Source:** lib/request.c (`radcli2_priv_request_attrs()`, called by
`radcli_request_new()`), lib/aaa2.c (`radcli_aaa()`)
**Acceptance:** [SEND] positive, local — `tests/request-nas-attrs-tests.sh`,
against `tests/radius-server.py --log-nas-attrs`, for an Access-Request and
an Accounting-Request through blocking `radcli_request_perform()`,
`RADCLI_REQUEST_SENDONLY` and `radcli_aaa()`: a configured IPv4 `nas-ip`
reaches the peer as NAS-IP-Address, an IPv6 one as NAS-IPv6-Address, and a
configured `nas-identifier` as NAS-Identifier, and both together when both
are configured; with both configured, a caller-supplied NAS-IP-Address or
NAS-Identifier alone reaches the peer, with no configured value added, and
a caller-supplied NAS-IPv6-Address suppresses a configured IPv4 `nas-ip`.
[SEND] negative, local — with neither option configured and no NAS
attribute supplied, every mode returns `RADCLI_ERROR` (`radcli_request_new()`
returns `NULL`) and the peer receives nothing; with no option configured, a
caller-supplied NAS-Identifier alone is enough and is sent unchanged.
Confirmed failing against the code before this requirement existed.
**Links:** REQ-CONFIG-CFG-013, REQ-DAE-SEC-018, REQ-NET2-INIT-001,
REQ-NET2-AAA-001, REQ-NET2-SEND-022

### REQ-NET2-SEND-022 — `RADCLI_CTX_NO_NAS_DEFAULTS` leaves the NAS identity entirely to the application

**Requirement:** For a context created by `radcli_ctx_new()` or
`radcli_ctx_read_config()` with `RADCLI_CTX_NO_NAS_DEFAULTS` in `flags`,
`radcli_request_new()` and `radcli_aaa()` MUST NOT add the configured
`nas-ip` or `nas-identifier` to any request, so the NAS identity on the wire
is only ever what the application put in `send`. The refusal of a request
carrying none of NAS-IP-Address, NAS-IPv6-Address or NAS-Identifier
(`REQ-NET2-SEND-021`) MUST still apply, so an application that forgets the
attribute gets an error rather than a request RFC 2865 §4.1 or RFC 2866 §4.1
forbids. The flag does not affect how `nas-ip` is validated
(`REQ-CONFIG-CFG-013`) or the DAE NAS-Identifier check
(`REQ-DAE-SEC-018`), which keep using the configured values.
**Strength:** MUST
**Status:** DERIVED
**Source:** lib/config2.c (`radcli_ctx_new()`, `radcli_ctx_read_config()`),
lib/request.c (`radcli2_priv_request_attrs()`)
**Acceptance:** [SEND] negative, local — `tests/request-nas-attrs-tests.sh`,
with `nas-ip` and `nas-identifier` both configured and the context read with
`RADCLI_CTX_NO_NAS_DEFAULTS`: a request with no NAS attribute returns
`RADCLI_ERROR` in every mode (blocking, `RADCLI_REQUEST_SENDONLY`,
`radcli_aaa()`) and the peer receives nothing. [SEND] positive, local — the
same context with a caller-supplied NAS-Identifier sends only that
attribute. [INIT] positive, unit — `tests/ctx.c`: `radcli_ctx_new()`
accepts the flag.
**Links:** REQ-NET2-SEND-021, REQ-CONFIG2-INIT-001, REQ-CONFIG2-INIT-002

---

## RECV — reply handling and accessors

### REQ-NET2-RECV-012 — RADCLI_OK covers OK/REJECT/CHALLENGE; the reply code, not the RADCLI_* result, distinguishes them

**Requirement:** `radcli_request_perform()` MUST map
`radcli_transport_exchange()`'s `OK_RC`, `REJECT_RC`, and `CHALLENGE_RC`
outcomes all to `RADCLI_OK` (a validated reply was received — Response
Authenticator and, for AUTH, Message-Authenticator already verified inside
`radcli_transport_exchange()`); the caller MUST consult
`radcli_request_code()` (e.g. `RADCLI_CODE_ACCESS_REJECT`) to distinguish an
accept from a reject or challenge, not the `radcli_result` return value.
**Strength:** MUST
**Status:** DERIVED
**Source:** lib/request.c (`radcli_request_perform()`, result mapping)
**Acceptance:** [RECV] interoperability, root+FreeRADIUS —
`tests/request-freeradius.c` checks `radcli_request_perform()` returns
`RADCLI_OK` and `radcli_request_code()` reports `RADCLI_CODE_ACCESS_ACCEPT`
for a valid user, and (per this requirement, not currently exercised by that
test) would also return `RADCLI_OK` with `RADCLI_CODE_ACCESS_REJECT` for an
invalid one. `[UNDOCUMENTED-BY-TEST: the reject/challenge branches of this
mapping have no test coverage in this commit.]`

### REQ-NET2-RECV-013 — TIMEOUT_RC and every other transport outcome map to RADCLI_TIMEOUT / RADCLI_ERROR respectively

**Requirement:** `radcli_request_perform()` MUST return `RADCLI_TIMEOUT` if
`radcli_transport_exchange()` returns `TIMEOUT_RC` (no reply from any address
the server name resolved to), and `RADCLI_ERROR` for every other outcome
(including a `radcli_avp_decode()` failure on an otherwise-validated reply).
**Strength:** MUST
**Status:** DERIVED
**Source:** lib/request.c (`radcli_request_perform()`, result mapping)
**Acceptance:** [RECV] unit/integration — point the request at an
unreachable/black-holed address with a short timeout and confirm
`RADCLI_TIMEOUT`; `[UNDOCUMENTED-BY-TEST: not exercised by the current test
suite, which only reaches the success path against a live FreeRADIUS.]`

### REQ-NET2-RECV-014 — reply attributes are decoded with the request's own vector and secret

**Requirement:** When the reply carries a non-empty attribute region
(`recv_len > 0`), `radcli_request_perform()` MUST decode it with
`radcli_avp_decode()` using the *request's* Request Authenticator (the same
`vector` used to build the outgoing packet, per REQ-NET2-SEND-008/009 — never
the reply's own bytes) and the request's shared secret, matching RFC 2865's
requirement for decrypting salt-encrypted attributes (e.g. Tunnel-Password)
against the original request authenticator.
**Strength:** MUST
**Status:** DERIVED
**Source:** lib/request.c (`radcli_request_perform()`'s `radcli_avp_decode()` call)
**Acceptance:** [RECV] interoperability, root+FreeRADIUS —
`tests/request-freeradius.c`'s Framed-IP-Address decode check confirms
successful decoding against a live server's reply; a salt-encrypted attribute
is not currently exercised. `[UNDOCUMENTED-BY-TEST]`

### REQ-NET2-RECV-015 — accessors are safe on an unperformed or NULL request; code defaults to 0

**Requirement:** `radcli_request_code()` MUST return `0` if `r` is `NULL`, or
unless `r`'s outcome was `RADCLI_OK` — returned by `radcli_request_perform()`
or, for `RADCLI_REQUEST_SENDONLY`, by `radcli_request_done()`. A reply that
was received but rejected (e.g. an unrecognised reply code) MUST NOT have
its code reported.
`radcli_request_attrs()` MUST return `NULL` if `r` is `NULL` or carries no
decoded reply attributes. `radcli_request_server()` MUST return a non-NULL
empty string (never `NULL`) if `r` is `NULL`, and the configured server name
otherwise, valid even before `radcli_request_perform()` is called.
**Strength:** MUST
**Status:** DERIVED
**Source:** lib/request.c (`radcli_request_code()`, `radcli_request_attrs()`,
`radcli_request_server()`)
**Acceptance:** [RECV] unit, local — `tests/request.c` calls all three
accessors on a freshly-constructed, not-yet-performed request and on `NULL`,
confirming the defaults above (including that `radcli_request_server()`
never returns `NULL`). [RECV] negative, local, no root —
`tests/request-reply-code-tests.sh` (peer: `tests/radius-server.py
--reply-code 42`) fails a request through `radcli_request_perform()` and
through `radcli_request_done()` with a correctly authenticated reply of an
unrecognised code, and confirms `radcli_request_code()` returns `0` after
each; confirmed failing (`42`) against the unfixed code.

### REQ-NET2-RECV-016 — RADCLI_OK is the only success value; every other `radcli_result`, present or future, is failure

**Requirement:** `RADCLI_OK` MUST be `0`; every other `radcli_result` value
MUST be negative. Callers, tests, and library code MUST decide success by
testing `result == RADCLI_OK`, never by testing for the absence of one
specific non-OK value (e.g. `!= RADCLI_ERROR`) and treating anything else as
success -- that pattern silently treats an unhandled outcome (such as
`RADCLI_TIMEOUT`, or any outcome added later) as a validated reply. This
also means a future outcome can be added as a new negative value without
turning a caller's existing `!= RADCLI_OK` check into a security regression.
**Strength:** MUST
**Status:** DERIVED
**Source:** include/radcli/radcli2.h (`radcli_result` enum)
**Acceptance:** [RECV] unit, local — `tests/request.c` and `tests/aaa2.c`
already test each outcome by comparing against its own named constant
(`== RADCLI_OK`, `!= RADCLI_TIMEOUT`, `!= RADCLI_ERROR`), never a numeric
literal or an inverted single-value check; `src/radexample.c` demonstrates
the sanctioned caller pattern (`radcli_request_perform(r) == RADCLI_OK`).
`[UNDOCUMENTED-BY-TEST: no test exercises a caller that gets this wrong --
the requirement is enforced by convention and code review, not a runtime
check.]`

---

## ERR — rejection and failure-mapping contracts

### REQ-NET2-ERR-010 — construction failures are uniformly NULL, with no partial/leaked allocation

**Requirement:** Every `radcli_request_new()` failure path (invalid `ctx`,
invalid `code`, no server configured, attribute-copy failure, or the request
object's own `calloc()` failure) MUST return `NULL` and MUST NOT leak the
partially-built `send_copy` list.
**Strength:** MUST
**Status:** DERIVED
**Source:** lib/request.c (`radcli_request_new()`; every early return frees
`send_copy` before it, if allocated)
**Acceptance:** [ERR] would require fault-injecting `calloc()`/`radcli_avp_add_bytes()`
to exercise the leak-free property directly; `Needs-domain-check` per
`REQ-AVP2-ERR-008`'s precedent (same open question, same project).
**Links:** REQ-NET2-INIT-001, REQ-NET2-INIT-004, REQ-NET2-INIT-005

### REQ-NET2-ERR-011 — packet encoding overflow (RC_MAX_PACKET_LEN) fails the perform call before any I/O

**Requirement:** If `radcli_avp_encode()` returns a negative
(overflow/refusal) result for either request type, `radcli_request_perform()`
MUST return `RADCLI_ERROR` without calling `radcli_transport_exchange()` (no
packet is sent).
**Strength:** MUST
**Status:** DERIVED
**Source:** lib/request.c (`radcli_encode_request()`'s checks of
`radcli_avp_encode()`'s result)
**Acceptance:** [ERR] unit, local — construct a request whose attributes
exceed `RC_MAX_PACKET_LEN` once encoded (e.g. a large binary attribute
repeated many times) and confirm `radcli_request_perform()` returns
`RADCLI_ERROR` with no observable network I/O.

### REQ-NET2-ERR-012 — a double-send or NULL-request perform is RADCLI_ERROR, not undefined behavior

**Requirement:** See REQ-NET2-SEND-011; restated here as the ERR-category
contract: `radcli_request_perform(NULL, flags)` for any `flags`, and a
second `radcli_request_perform()` call on the same request regardless of
which `flags` value either call used, MUST both return `RADCLI_ERROR`
deterministically, never crash or resend.
**Strength:** MUST
**Status:** DERIVED
**Source:** lib/request.c (`radcli_request_perform()`)
**Acceptance:** [ERR] unit, local — same tests as REQ-NET2-SEND-011's
acceptance criteria; listed separately here because it is also the
NULL-safety/no-UB contract `REQ-GEN-MEM-002`-style requirements care about.
**Links:** REQ-NET2-SEND-011, REQ-NET2-SEND-012, REQ-GEN-MEM-002

---

## AAA — radcli_aaa() autofill and multi-server fail-over

`radcli_aaa()` (`lib/aaa2.c`) is the new API's counterpart to `radcli.h`'s
`rc_aaa()`/`rc_aaa_ctx()` (`attrs.md`): unlike `radcli_request_new()`, which
uses only the first configured server (`REQ-NET2-INIT-003`), it tries every
configured `"authserver"`/`"acctserver"` entry in order, and autofills
Acct-Delay-Time the way `rc_fill_acct_pairs()` does (unlike the legacy
`rc_aaa()`, it has no NAS-Port autofill -- callers add that attribute to
`send` themselves, like any other; the NAS identity attributes are
handled exactly as for `radcli_request_new()`, `REQ-NET2-SEND-021`). It calls
`radcli_do_exchange()` — the packet-build/transport-exchange primitive
`radcli_request_perform()` is itself built from,
factored out of `lib/request.c` for this purpose — directly, once per server
attempted, rather than going through `radcli_request_new()`, so it shares the
exact Response Authenticator / Message-Authenticator wire logic instead of a
second copy of it.

### REQ-NET2-AAA-001 — radcli_aaa validates ctx, send, and code before touching configuration

**Requirement:** `radcli_aaa()` MUST return `RADCLI_ERROR` without side
effects if `ctx` or `send` is `NULL`, or if `code` is neither
`RADCLI_CODE_ACCESS_REQUEST` nor `RADCLI_CODE_ACCOUNTING_REQUEST` — the same
validation `radcli_request_new()` performs (`REQ-NET2-INIT-001`).
**Strength:** MUST
**Status:** DERIVED
**Source:** lib/aaa2.c (`radcli_aaa()`, top of function)
**Acceptance:** [AAA] unit, local — `tests/aaa2.c` calls `radcli_aaa()` with
a `NULL` ctx, a `NULL` send, and an invalid code, confirming `RADCLI_ERROR`
in each case.

### REQ-NET2-AAA-002 — server/type selection matches radcli_request_new()'s TCP/TLS/DTLS rule

**Requirement:** `radcli_aaa()` MUST select `"authserver"`/`AUTH` when `code`
is `RADCLI_CODE_ACCESS_REQUEST` or the handle's transport is
`RC_SOCKET_TCP`/`RC_SOCKET_TLS`/`RC_SOCKET_DTLS`, and `"acctserver"`/`ACCT` otherwise — the
same rule as `REQ-NET2-INIT-002` — and MUST return `RADCLI_ERROR` if the
selected option has no configured entries.
**Strength:** MUST
**Status:** DERIVED
**Source:** lib/aaa2.c (`radcli_aaa()`, server/type selection)
**Acceptance:** [AAA] unit, local — `tests/aaa2.c` confirms `RADCLI_ERROR`
with no `"authserver"` configured at all.
**Links:** REQ-NET2-INIT-002

### REQ-NET2-AAA-003 — every configured server is tried in order on timeout/unreachable, unlike radcli_request_new()

**Requirement:** Unlike `radcli_request_new()` (`REQ-NET2-INIT-003`),
`radcli_aaa()` MUST attempt every configured entry of the selected server
list in order, advancing to the next only when the current attempt's
`radcli_do_exchange()` result is a timeout or network-unreachable condition,
and MUST return `RADCLI_TIMEOUT` only once every configured entry has been
tried and none produced a validated reply. When every entry has failed this
way, the result reflects the last entry tried: `RADCLI_TIMEOUT` if it timed
out, `RADCLI_ERROR` if its network was unreachable (a local routing failure,
not a silent server).
**Strength:** MUST
**Status:** DERIVED
**Source:** lib/aaa2.c (`radcli_aaa()`, the server retry loop)
**Acceptance:** [AAA] unit, local — `tests/aaa2.c` configures two
unreachable `TEST-NET` (RFC 5737) authservers with a 1s timeout and 0
retries, and confirms `radcli_aaa()` takes roughly 2s (both tried) and
returns `RADCLI_TIMEOUT`, versus roughly 1s for a single configured entry.
`[UNDOCUMENTED-BY-TEST: the unreachable-network outcome needs a host with no
route to the server and is not exercised locally.]`

### REQ-NET2-AAA-005 — Acct-Delay-Time is recomputed fresh on every attempt, accumulating real elapsed time across fail-over

**Requirement:** For `RADCLI_CODE_ACCOUNTING_REQUEST`, `radcli_aaa()` MUST
add an `Acct-Delay-Time` (`PW_ACCT_DELAY_TIME`) attribute to every attempt,
valued as the elapsed time since the *first* attempt (not reset on
fail-over to the next server), folding in any `Acct-Delay-Time` already
present in the caller's `send` as an initial offset to that starting point
— mirroring `rc_fill_acct_pairs()`'s (`lib/buildreq.c`) semantics for the
legacy API. Any `Acct-Delay-Time` in the caller's `send` is not itself
copied onto the wire; the freshly computed value replaces it.
**Strength:** MUST
**Status:** DERIVED
**Source:** lib/aaa2.c (`radcli_aaa()`'s `start_time` computation,
`build_attempt()`)
**Acceptance:** [AAA] unit, local — `tests/aaa2.c` exercises the
`RADCLI_CODE_ACCOUNTING_REQUEST` path against an unreachable acctserver and
confirms it completes within one timeout with no crash; verifying the exact
wire value needs a real or mock RADIUS server decoding the request (as
`tests/request-freeradius.c` does for `radcli_request_perform()`), not
currently exercised locally. `[UNDOCUMENTED-BY-TEST: wire-level value not
verified]`

### REQ-NET2-AAA-006 — a successful attempt's reply code and decoded attributes are returned via out-parameters, both optional

**Requirement:** On `RADCLI_OK`, `radcli_aaa()` MUST write the final reply's
RADIUS code to `*out_code` if `out_code` is non-`NULL`, and the decoded
reply attributes (or `NULL` if the reply carried none) to `*out_attrs` if
`out_attrs` is non-`NULL`; if `out_attrs` is `NULL`, any decoded attributes
MUST be freed internally rather than leaked. Both output parameters MUST be
independently optional.
**Strength:** MUST
**Status:** DERIVED
**Source:** lib/aaa2.c (`radcli_aaa()`, success path)
**Acceptance:** [AAA] `Needs-domain-check` — needs a real/mock server reply
to exercise the success path at all; not currently exercised locally, same
as `net2.md`'s existing `[UNDOCUMENTED-BY-TEST]` RECV-category notes.
`[UNDOCUMENTED-BY-TEST]`

### REQ-NET2-AAA-008 — radcli_aaa() decodes a reply with the secret its request was built with

**Requirement:** `radcli_aaa()` MUST decode each attempt's reply
(`radcli_avp_decode()`) with the same effective secret
`radcli_encode_request()` used to build that attempt's request — for a
TLS/DTLS `ctx`, the RFC 6614 SS2.3/RFC 7360 SS3.2 fixed RadSec secret
(`REQ-NET2-SEND-015`), not the server entry's configured secret — so that
salt-encrypted reply attributes (RFC 2868 SS3.5 Tunnel-Password, RFC 2548
MS-MPPE-*-Key) decrypt correctly, as `REQ-NET2-RECV-014` already requires
of `radcli_request_perform()`.
**Strength:** MUST
**Status:** DERIVED — fixes a bug: `radcli_aaa()` decoded with
`servers->secret[]` (empty for an ordinarily configured TLS `authserver`),
so salt-encrypted reply attributes were silently dropped or garbled.
**Source:** lib/aaa2.c (`radcli_aaa()`, success path); lib/request.c
(`radcli_encode_request()`)
**Acceptance:** [AAA] interoperability, local —
`tests/request-tls-secret-tests.sh`'s `aaa` mode: the peer returns a
salt-encrypted Tunnel-Password keyed with the fixed secret and
`radcli_aaa()`'s decoded reply must carry its plaintext; confirmed failing
(attribute missing) against the unfixed code.
**Links:** REQ-NET2-SEND-015, REQ-NET2-RECV-014, REQ-NET2-AAA-006

### REQ-NET2-AAA-007 — `radius_timeout <= 0` / `radius_retries < 0` MUST be rejected before `radcli_aaa()`'s first attempt, matching the config-file path's check — WITHDRAWN

**Status:** WITHDRAWN — superseded by `REQ-CONFIG2-CFG-004`, same reasoning
as `REQ-NET2-INIT-008`: `radcli_ctx_apply()` itself now rejects an invalid
`radius_timeout`/`radius_retries`, so no `radcli_ctx` reaching `radcli_aaa()`
can carry one, making a duplicate check at the top of `radcli_aaa()`
unreachable dead code. `tests/aaa2.c`'s acct-only `ctx3` (which sets only
`RADCLI_OPT_ACCTSERVER`, no `RADCLI_OPT_AUTHSERVER`) needed an explicit
dummy `authserver` added to keep passing `radcli_ctx_apply()`'s
authserver-or-DAE-listener check — unlike the DAE-only tests, an
accounting-only client context has no DAE listener alternative to satisfy
it instead, and `REQ-CONFIG2-CFG-004`'s requirement is unconditional on
`authserver` for a non-DAE context.
**Links:** REQ-CONFIG2-CFG-004, REQ-NET2-INIT-008, REQ-NET2-AAA-001,
REQ-NET2-AAA-002, REQ-CONFIG-CFG-010
