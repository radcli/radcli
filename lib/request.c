/*
 * Copyright (C) 2026 Nikos Mavrogiannopoulos
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/** @file request.c
 * @brief radcli2.h's single-server request/reply entry point.
 */

/* radcli2.h's request/reply entry point (radcli_request_new()/_perform()/
 * etc.): builds a wire packet with radcli_avp_encode(), sends it with the
 * same radcli_transport_exchange() rc_send_server_ctx() uses (so failover,
 * retries, Response Authenticator, and Message-Authenticator/Blast-RADIUS
 * verification are exactly the code already proven against rc_send_server_ctx(),
 * not a second copy), and decodes the reply with radcli_avp_decode().
 *
 * Uses only the first configured server for the request's type, by design:
 * the new API carries one
 * server per context, redundancy delegated to DNS/address-level fail-over
 * (already inside radcli_transport_exchange()) rather than a configured
 * list of distinct servers each with its own secret -- that remains
 * rc_auth()/rc_acct()'s job alone. radcli_request_new() logs a warning,
 * not an error, if more than one entry is configured. */

#include <config.h>
#include <includes.h>
#include <radcli/radcli.h>
#include <radcli/radcli2.h>
#include "avp.h"
#include "util.h"
#include "options.h"
#include "rc-crypto.h"
#include "rc-random.h"

struct radcli_request_st {
	rc_handle *rh;
	uint8_t code;
	radcli_avp_list *send;
	char server[AUTH_ID_LEN + 1];
	uint16_t svc_port;
	char secret[MAX_SECRET_LENGTH + 1];
	int timeout_ms;
	int retries;
	rc_type type;

	int performed;
	uint8_t reply_code;
	radcli_avp_list *reply_attrs;

	/* Set by radcli_request_perform(r, RADCLI_REQUEST_SENDONLY); driven to
	 * completion by radcli_ctx_get_poll()/radcli_ctx_dispatch() (lib/dae.c),
	 * read back with radcli_request_done(). See lib/includes.h's struct
	 * radcli_async_send_st. */
	struct radcli_async_send_st async;
};

/*- Tell whether list carries a NAS-IP-Address, NAS-IPv6-Address or NAS-Identifier.
 *
 * @param rh a handle to parsed configuration.
 * @param list the attributes to search.
 * @return 1 if any is present, 0 otherwise.
 -*/
static int has_nas_identity(rc_handle *rh, const radcli_avp_list *list)
{
	if (radcli_avp_get_by_num(list, rh, PW_NAS_IP_ADDRESS, 0, 0) != NULL)
		return 1;
	if (radcli_avp_get_by_num(list, rh, PW_NAS_IPV6_ADDRESS, 0, 0) != NULL)
		return 1;
	if (radcli_avp_get_by_num(list, rh, PW_NAS_IDENTIFIER, 0, 0) != NULL)
		return 1;
	return 0;
}

/*- Append the configured nas-ip, as NAS-IPv6-Address for an IPv6 address (RFC 3162 SS2.1).
 *
 * @param rh a handle whose nas-ip is set.
 * @param list the attributes to append to.
 * @return 0 on success, -1 on failure.
 -*/
static int add_nas_ip(rc_handle *rh, radcli_avp_list *list)
{
	if (rh->nas_addr.ss_family == AF_INET)
		return radcli_avp_add_ip4_by_num(list, rh, PW_NAS_IP_ADDRESS, 0,
						 ((struct sockaddr_in *)&rh->nas_addr)->sin_addr);
	return radcli_avp_add_ip6_by_num(list, rh, PW_NAS_IPV6_ADDRESS, 0,
					 &((struct sockaddr_in6 *)&rh->nas_addr)->sin6_addr, 0);
}

/*- Copy send for one request, adding the configured NAS identity if it has none (REQ-NET2-SEND-021).
 *
 * Any NAS attribute the caller supplied replaces the whole configured
 * identity, and RADCLI_CTX_NO_NAS_DEFAULTS turns the configured one off
 * (REQ-NET2-SEND-022). A request left with no NAS-IP-Address, NAS-IPv6-Address or
 * NAS-Identifier is refused, as RFC 2865 SS4.1, RFC 2866 SS4.1 and
 * RFC 3162 SS2.1 require one of them.
 *
 * @param rh a handle to parsed configuration.
 * @param func the public function name to log errors under.
 * @param send the caller's attributes; not modified.
 * @param skip an attribute not to copy, or NULL.
 * @return a new list, or NULL on allocation failure or with no NAS identity.
 -*/
radcli_avp_list *radcli2_priv_request_attrs(rc_handle *rh, const char *func,
					    const radcli_avp_list *send,
					    const radcli_attr_def *skip)
{
	radcli_avp_list *out;
	radcli_avp_iter it;
	const radcli_avp *a;
	const char *nas_id;

	out = radcli_avp_list_new();
	if (out == NULL)
		return NULL;

	it = radcli_avp_list_iter(send);
	while ((a = radcli_avp_iter_next(&it)) != NULL) {
		const void *data;
		size_t len;

		if (skip != NULL && radcli_avp_def(a) == skip)
			continue;

		if (radcli_avp_get_bytes(a, &data, &len) != 0 ||
		    radcli_avp_add_bytes(out, radcli_avp_def(a), data, len) != 0)
			goto fail;
	}

	if (has_nas_identity(rh, out))
		return out;

	if (rh->no_nas_defaults) {
		rc_log(LOG_ERR, "%s: the request has no NAS-IP-Address, NAS-IPv6-Address "
		       "or NAS-Identifier (RFC 2865 SS4.1, RFC 2866 SS4.1), and "
		       "RADCLI_CTX_NO_NAS_DEFAULTS leaves adding one to the application", func);
		goto fail;
	}

	if (rh->nas_addr_set && add_nas_ip(rh, out) != 0) {
		rc_log(LOG_ERR, "%s: cannot add the configured nas-ip", func);
		goto fail;
	}

	nas_id = rc_conf_str_id(rh, OPT_NAS_IDENTIFIER);
	if (nas_id != NULL &&
	    radcli_avp_add_str_by_num(out, rh, PW_NAS_IDENTIFIER, 0, nas_id) != 0) {
		rc_log(LOG_ERR, "%s: cannot add the configured nas-identifier", func);
		goto fail;
	}

	if (!has_nas_identity(rh, out)) {
		rc_log(LOG_ERR, "%s: the request has no NAS-IP-Address, NAS-IPv6-Address "
		       "or NAS-Identifier (RFC 2865 SS4.1, RFC 2866 SS4.1); configure "
		       "nas-ip or nas-identifier, or add one to the request", func);
		goto fail;
	}

	return out;

 fail:
	radcli_avp_list_free(out);
	return NULL;
}

/** @brief Create a request to send.
 *
 * Reads the destination server, its shared secret, and the timeout/retry
 * counts from ctx's configuration -- the same "authserver"/"acctserver",
 * "radius_timeout", and "radius_retries" settings rc_auth()/rc_acct()
 * (radcli.h) use. Unlike rc_auth()/rc_acct(), which fail over across every
 * configured entry, this uses only the first: the new API carries one
 * server per context, with redundancy delegated to DNS (several A/AAAA
 * records for one name, tried in order within the request's timeout by
 * radcli_transport_exchange()) rather than a configured list of distinct
 * servers. A warning is logged, not an error, if more than one entry is
 * configured, so a caller migrating one entry point at a time from the
 * legacy API isn't broken by the leftover entries.
 *
 * When send has no NAS-IP-Address, NAS-IPv6-Address or NAS-Identifier, the
 * request carries the configured "nas-ip" (as NAS-IP-Address or
 * NAS-IPv6-Address) and "nas-identifier" (as NAS-Identifier); when send has
 * any of them, nothing configured is added; with #RADCLI_CTX_NO_NAS_DEFAULTS
 * set on ctx, nothing configured is ever added. Since RFC 2865 and RFC 2866
 * require one of these attributes in every Access-Request and
 * Accounting-Request, the request is refused when neither the
 * configuration nor send provides any.
 *
 * @param ctx a context with configuration loaded.
 * @param code RADCLI_CODE_ACCESS_REQUEST or RADCLI_CODE_ACCOUNTING_REQUEST.
 * @param send the attributes to send; copied in -- send may be freed or
 *  reused by the caller immediately after this call returns.
 * @return the new request, or NULL on allocation failure, an invalid code,
 *  if ctx has no server configured for that code's type, or if the request
 *  would carry no NAS-IP-Address, NAS-IPv6-Address or NAS-Identifier.
 */
radcli_request *radcli_request_new(radcli_ctx *ctx, radcli_code code, const radcli_avp_list *send)
{
	rc_handle *rh = (rc_handle *)ctx;
	struct radcli_request_st *r;
	SERVER *servers;
	const char *optname;
	rc_option_id optid;
	rc_type type;
	radcli_avp_list *send_copy;

	if (rh == NULL)
		return NULL;

	if (code != RADCLI_CODE_ACCESS_REQUEST && code != RADCLI_CODE_ACCOUNTING_REQUEST) {
		rc_log(LOG_ERR, "radcli_request_new: code must be RADCLI_CODE_ACCESS_REQUEST "
		    "or RADCLI_CODE_ACCOUNTING_REQUEST");
		return NULL;
	}

	/* Matches rc_select_aaa_server()'s (lib/buildreq.c) rule: an
	 * Accounting-Request goes to authserver, not acctserver, over
	 * TCP/TLS/DTLS, which carry both request types over one connection. */
	if (RC_USES_SESSION(rh) || code == RADCLI_CODE_ACCESS_REQUEST) {
		optname = "authserver";
		optid = OPT_AUTHSERVER;
		type = AUTH;
	} else {
		optname = "acctserver";
		optid = OPT_ACCTSERVER;
		type = ACCT;
	}

	servers = rc_conf_srv_id(rh, optid);
	if (servers == NULL || servers->max == 0) {
		rc_log(LOG_ERR, "radcli_request_new: no %s configured", optname);
		return NULL;
	}
	/* By design, the new API carries one server per handle, redundancy
	 * delegated to DNS/address-level
	 * fail-over (already inside radcli_transport_exchange()), not a
	 * second, per-server-list failover loop -- that job is rc_auth()/
	 * rc_acct()'s alone. Only the first configured entry is ever used;
	 * this only warns, rather than rejecting outright, so a caller
	 * migrating a legacy multi-server config one entry point at a time
	 * isn't broken by the leftover entries. */
	if (servers->max > 1)
		rc_log(LOG_WARNING, "radcli_request_new: %d %s entries configured; "
		    "the new API uses only the first (%s) -- redundancy is "
		    "address-level (DNS), not server-list-level",
		    servers->max, optname, servers->name[0]);

	/* Copied in -- radcli2.h documents that "send" may be freed or reused
	 * by the caller immediately after this call returns; only aliasing
	 * the caller's pointer here would make that a use-after-free the
	 * first time radcli_request_perform() later reads it. */
	send_copy = radcli2_priv_request_attrs(rh, "radcli_request_new", send, NULL);
	if (send_copy == NULL)
		return NULL;

	r = calloc(1, sizeof(*r));
	if (r == NULL) {
		radcli_avp_list_free(send_copy);
		return NULL;
	}

	r->type = type;

	strlcpy(r->server, servers->name[0], sizeof(r->server));
	r->svc_port = servers->port[0];
	if (servers->secret[0] != NULL)
		strlcpy(r->secret, servers->secret[0], sizeof(r->secret));

	r->timeout_ms = rc_timeout_sec_to_ms(rc_conf_int_id(rh, OPT_RADIUS_TIMEOUT));
	r->retries = rc_conf_int_id(rh, OPT_RADIUS_RETRIES);

	r->rh = rh;
	r->code = (uint8_t)code;
	r->send = send_copy;

	return r;
}

/** @brief Override the timeout and retry count of one request.
 *
 * Replaces, for r only, the "radius_timeout" and "radius_retries" values
 * radcli_request_new() read from the context; the context and its other
 * requests are unaffected. They apply to every radcli_request_perform()
 * mode as the configured values would, counted from that call. Establishing
 * the context's shared TCP/TLS/DTLS connection still uses the configured
 * "radius_timeout".
 *
 * @param r a request from radcli_request_new(), not yet performed.
 * @param timeout_ms milliseconds to wait for a reply per attempt; must be
 *  > 0.
 * @param retries retransmissions after the first send; must be >= 0.
 * @return 0 on success, -1 if r is NULL or already performed, or a value
 *  is out of range.
 */
int radcli_request_set_timeout(radcli_request *r, int timeout_ms, int retries)
{
	if (r == NULL || r->performed || timeout_ms <= 0 || retries < 0)
		return -1;

	r->timeout_ms = timeout_ms;
	r->retries = retries;
	return 0;
}

/*- Builds a wire packet for (code, send) into send_buffer (capacity
 * RC_BUFFER_LEN): Request Authenticator (or the Accounting-Request
 * zero-vector/trailing-MD5 variant), and -- for any code other than
 * Accounting-Request -- a Message-Authenticator via add_msg_auth_attr().
 * Factored out of radcli_do_exchange() so radcli_request_perform()'s
 * RADCLI_REQUEST_SENDONLY path (which hands the packet to
 * radcli_transport_send_async() instead of radcli_transport_exchange())
 * builds the exact same Response Authenticator / Message-Authenticator wire
 * logic, not a second copy -- and shared, too, by lib/dae.c's
 * radcli2_priv_dae_send_watchdog() (RFC 5997 Status-Server over an
 * established RadSec session). send may be an empty list (Status-Server
 * needs no attributes but Message-Authenticator) but not NULL --
 * radcli_avp_encode() rejects that outright. For a TLS/DTLS rh, secret is
 * overridden with the RFC 6614/7360 fixed RadSec secret before it is used
 * for anything (REQ-NET2-SEND-015) -- the caller's resolved secret is
 * irrelevant for that transport regardless of what it is.
 *
 * @param rh a handle to parsed configuration.
 * @param code the RADIUS packet code to send.
 * @param send the attributes to encode; must not be NULL.
 * @param secret the shared secret (overridden for TLS/DTLS, see above).
 * @param send_buffer destination, capacity RC_BUFFER_LEN.
 * @param id the packet's Identifier, always supplied by the caller -- this
 *  function does not draw one itself, so every call site states explicitly
 *  where its id comes from (REQ-NET2-SEND-010): the in-flight registry's
 *  reservation for RADCLI_REQUEST_SENDONLY, radcli2_priv_reqreg_pick_id()
 *  for blocking requests and the watchdog -- always before this call, never
 *  patched into the wire packet afterward, since id is itself covered by
 *  the Message-Authenticator HMAC.
 * @param vector_out set to the request authenticator vector used.
 * @param out_len set to the total encoded length, including the appended
 *  Message-Authenticator attribute.
 * @return 0 on success, -1 on encoding failure.
 -*/
int radcli_encode_request(rc_handle *rh, uint8_t code, const radcli_avp_list *send,
			  char secret[MAX_SECRET_LENGTH + 1],
			  uint8_t send_buffer[RC_BUFFER_LEN], uint8_t id,
			  unsigned char vector_out[AUTH_VECTOR_LEN], int *out_len)
{
	AUTH_HDR *auth = (AUTH_HDR *)send_buffer;
	int encoded_len, total_length;

	/* RFC 6614 SS2.3/RFC 7360 SS3.2 fix the RadSec shared secret; whatever
	 * the caller resolved from authserver/acctserver's configured secret
	 * (empty, ordinarily -- REQ-CONFIG-CFG-019) is not it. Overriding here,
	 * before secret is used for anything below, is the same override
	 * lib/legacy/send.c's rc_send_server_ctx() and lib/sendserver.c's
	 * radcli_transport_exchange()/radcli_transport_send_async() already
	 * apply -- those three just apply it too late to affect an already-
	 * encoded packet, since encoding (this function) always runs first. */
	if (rh->so.static_secret)
		strlcpy(secret, rh->so.static_secret, MAX_SECRET_LENGTH + 1);

	auth->code = code;
	auth->id = id;

	if (code == RADCLI_CODE_ACCOUNTING_REQUEST) {
		size_t secretlen;
		uint16_t tlen;

		memset(vector_out, 0, AUTH_VECTOR_LEN);
		memcpy(auth->vector, vector_out, AUTH_VECTOR_LEN);

		encoded_len = radcli_avp_encode(rh, send, secret, vector_out,
						send_buffer + AUTH_HDR_LEN,
						RC_MAX_PACKET_LEN - AUTH_HDR_LEN, NULL);
		if (encoded_len < 0)
			return -1;
		total_length = AUTH_HDR_LEN + encoded_len;

		tlen = htons((uint16_t)total_length);
		memcpy(&auth->length, &tlen, sizeof(tlen));

		secretlen = rc_secret_len(secret);
		memcpy(send_buffer + total_length, secret, secretlen);
		rc_md5_calc(vector_out, send_buffer, (size_t)total_length + secretlen);
		memcpy(auth->vector, vector_out, AUTH_VECTOR_LEN);
	} else {
		rc_get_random_bytes(vector_out, AUTH_VECTOR_LEN);
		memcpy(auth->vector, vector_out, AUTH_VECTOR_LEN);

		/* Leave 2+MD5_DIGEST_SIZE bytes for Message-Authenticator (added below). */
		encoded_len = radcli_avp_encode(rh, send, secret, vector_out,
						send_buffer + AUTH_HDR_LEN,
						RC_MAX_PACKET_LEN - AUTH_HDR_LEN - (2 + MD5_DIGEST_SIZE), NULL);
		if (encoded_len < 0)
			return -1;
		total_length = AUTH_HDR_LEN + encoded_len;

		total_length = add_msg_auth_attr(rh, secret, auth, total_length);
		auth->length = htons((uint16_t)total_length);
	}

	*out_len = total_length;
	return 0;
}

/*- Fill an empty secret from the "servers" file before the packet is encoded.
 *
 * The transport resolves it too, but only after encoding (REQ-NET2-SEND-020).
 *
 * @param rh a handle to parsed configuration.
 * @param server the server the request is sent to.
 * @param type AUTH or ACCT.
 * @param secret the server entry's secret; filled in place when empty.
 * @return 0 on success, -1 if the server has no secret anywhere.
 -*/
static int resolve_secret(rc_handle *rh, const char *server, rc_type type,
			  char secret[MAX_SECRET_LENGTH + 1])
{
	struct addrinfo *info;

	if (secret[0] != '\0' || rh->so.static_secret != NULL)
		return 0;
	if (radcli2_priv_find_server_addr(rh, server, &info, secret, type) != 0) {
		rc_log(LOG_ERR, "no secret found for server %s", server);
		return -1;
	}
	freeaddrinfo(info);
	return 0;
}

/*- Builds a wire packet for (code, send) and hands it to
 * radcli_transport_exchange() against (server, svc_port, secret). Shared by
 * radcli_request_perform() and lib/aaa2.c's radcli_aaa(), so both build the
 * exact same Response Authenticator / Message-Authenticator wire logic
 * instead of two independently-written copies of security-sensitive code.
 *
 * @param rh a handle to parsed configuration.
 * @param code the RADIUS packet code to send.
 * @param send the attributes to encode.
 * @param server the server to resolve and contact.
 * @param svc_port overrides the resolved port when non-zero.
 * @param secret the shared secret; filled from the "servers" file when empty.
 * @param timeout_ms per-attempt reply wait, in milliseconds.
 * @param retries additional retransmit attempts after the first.
 * @param no_wait nonzero to send once and return without waiting for a
 *  reply.
 * @param type AUTH or ACCT.
 * @param recv_buffer filled with the reply's attributes on a terminal
 *  result.
 * @param recv_buffer_cap recv_buffer's capacity in bytes.
 * @param recv_len set to the number of attribute bytes written to
 *  recv_buffer.
 * @param vector_out set to the Request Authenticator vector used, for the
 *  caller to decode the reply against.
 * @param out_reply_code if non-NULL, set to the reply's RADIUS code on a
 *  terminal result.
 * @return whatever radcli_transport_exchange() itself returns.
 -*/
int radcli_do_exchange(rc_handle *rh, uint8_t code, const radcli_avp_list *send,
		       char *server, uint16_t svc_port, char secret[MAX_SECRET_LENGTH + 1],
		       int timeout_ms, int retries, int no_wait, rc_type type,
		       uint8_t *recv_buffer, size_t recv_buffer_cap, size_t *recv_len,
		       unsigned char vector_out[AUTH_VECTOR_LEN], uint8_t *out_reply_code)
{
	uint8_t send_buffer[RC_BUFFER_LEN];
	int total_length;
	uint8_t id;
	int slot;
	int result;

	if (resolve_secret(rh, server, type, secret) != 0)
		return ERROR_RC;

	if (radcli2_priv_reqreg_pick_id(rh, &id, &slot) != 0)
		return ERROR_RC;

	if (radcli_encode_request(rh, code, send, secret, send_buffer, id,
				  vector_out, &total_length) < 0) {
		radcli2_priv_reqreg_release(rh, slot);
		return ERROR_RC;
	}

	result = radcli_transport_exchange(rh, NULL, server, svc_port,
					   secret, 0, timeout_ms, retries, no_wait, type,
					   send_buffer, total_length,
					   recv_buffer, recv_buffer_cap, recv_len, out_reply_code);
	radcli2_priv_reqreg_release(rh, slot);
	return result;
}

/** @brief Send a request, optionally waiting for the reply.
 *
 * By default (flags == RADCLI_REQUEST_NONE), sends r and waits for the
 * reply. With RADCLI_REQUEST_SENDONLY, sends r and returns once the packet
 * is handed to the network, without blocking for a reply -- either as a
 * pure fire-and-forget notification whose outcome the caller does not act
 * on (call radcli_request_free() without ever calling
 * radcli_ctx_dispatch(); radcli.h's rc_acct_async() is the equivalent call
 * in the legacy API), or to read the reply later via radcli_request_done(),
 * driven by the caller's own radcli_ctx_get_poll()/radcli_ctx_dispatch()
 * loop, which also retransmits r. RADCLI_REQUEST_SENDONLY_NONBLOCK is the
 * same except that it never waits for the network: what cannot go out at
 * once, including while a TCP/TLS/DTLS session connects, is queued for
 * radcli_ctx_dispatch() to send. Its timeout and retries run from this
 * call, so they can expire while the packet is still queued; name
 * resolution may still block.
 *
 * May be called only once per request; construct a new radcli_request for
 * a retransmission with different content.
 *
 * @param r a request from radcli_request_new().
 * @param flags a bitwise OR of #radcli_request_flags.
 * @return with RADCLI_REQUEST_NONE: RADCLI_OK if a validated reply was
 *  received (see radcli_request_code() for which one), RADCLI_TIMEOUT if
 *  none of the server's addresses replied, or RADCLI_ERROR on failure.
 *  With RADCLI_REQUEST_SENDONLY: RADCLI_OK once the packet is handed to
 *  the network, RADCLI_ERROR on failure (e.g. name resolution or encoding
 *  failed); never RADCLI_TIMEOUT. With RADCLI_REQUEST_SENDONLY_NONBLOCK: the
 *  same, except that RADCLI_OK also covers a packet that was queued. Any
 *  other flags: RADCLI_ERROR, leaving r unperformed.
 */
int radcli_request_perform(radcli_request *r, unsigned flags)
{
	uint8_t recv_buffer[RC_BUFFER_LEN];
	unsigned char vector[AUTH_VECTOR_LEN];
	size_t recv_len = 0;
	uint8_t reply_code = 0;
	int result;

	if (r == NULL || r->performed)
		return RADCLI_ERROR;
	if (flags != RADCLI_REQUEST_NONE && flags != RADCLI_REQUEST_SENDONLY &&
	    flags != RADCLI_REQUEST_SENDONLY_NONBLOCK) {
		rc_log(LOG_ERR, "invalid flags 0x%x", flags); /* REQ-NET2-SEND-019 */
		return RADCLI_ERROR;
	}
	r->performed = 1;

	if (flags & RADCLI_REQUEST_SENDONLY) {
		uint8_t send_buffer[RC_BUFFER_LEN];
		int send_len;
		uint8_t id;
		int slot;

		if (resolve_secret(r->rh, r->server, r->type, r->secret) != 0)
			return RADCLI_ERROR;

		/* Reserve the Identifier before encoding: it is itself covered
		 * by the Message-Authenticator HMAC below, so it cannot be
		 * patched in afterward (REQ-NET2-SEND-016). */
		slot = radcli2_priv_reqreg_reserve(r->rh, &r->async, &id);
		if (slot < 0)
			return RADCLI_ERROR;

		if (radcli_encode_request(r->rh, r->code, r->send, r->secret,
					  send_buffer, id, vector, &send_len) < 0) {
			radcli2_priv_reqreg_release(r->rh, slot);
			return RADCLI_ERROR;
		}

		result = radcli_transport_send_async(r->rh, slot, r->server, r->svc_port, r->secret,
						     r->type, send_buffer, send_len, r->timeout_ms, r->retries,
						     (flags & RADCLI_REQUEST_SENDONLY_NONBLOCK) ==
						     RADCLI_REQUEST_SENDONLY_NONBLOCK, &r->async);
		if (result != OK_RC) {
			radcli2_priv_reqreg_release(r->rh, slot);
			return RADCLI_ERROR;
		}
		return RADCLI_OK;
	}

	result = radcli_do_exchange(r->rh, r->code, r->send, r->server, r->svc_port, r->secret,
				    r->timeout_ms, r->retries, 0, r->type,
				    recv_buffer, sizeof(recv_buffer), &recv_len, vector, &reply_code);

	/* reply_code is set even for a reply that is then rejected; only a
	 * RADCLI_OK outcome reports it (REQ-NET2-RECV-015). */
	switch (result) {
	case OK_RC:
	case REJECT_RC:
	case CHALLENGE_RC:
		if (recv_len > 0) {
			if (radcli_avp_decode(r->rh, r->secret, vector, recv_buffer, recv_len, 0,
					      &r->reply_attrs) != 0)
				return RADCLI_ERROR;
		}
		r->reply_code = reply_code;
		return RADCLI_OK;
	case TIMEOUT_RC:
		return RADCLI_TIMEOUT;
	default:
		return RADCLI_ERROR;
	}
}

/** @brief Report r's outcome once radcli_ctx_dispatch() has resolved it --
 *  a pure state query, performing no I/O of its own.
 *
 * r shares ctx's request socket or session with every other in-flight
 * RADCLI_REQUEST_SENDONLY/RADCLI_REQUEST_SENDONLY_NONBLOCK request, and
 * radcli_ctx_dispatch() is what actually drives it to completion (sending
 * it if queued, draining replies, retransmitting, expiring on timeout) --
 * this call never performs I/O itself, so polling it any number of times
 * between radcli_ctx_dispatch() calls is free. The terminal result is
 * reported once; the reply then stays readable with
 * radcli_request_code()/_attrs().
 *
 * @param r a request radcli_request_perform() returned RADCLI_OK for, with
 *  RADCLI_REQUEST_SENDONLY or RADCLI_REQUEST_SENDONLY_NONBLOCK.
 * @return RADCLI_AGAIN if still waiting (call radcli_ctx_get_poll()/
 *  radcli_ctx_dispatch() and try again), RADCLI_OK if a validated reply was
 *  received (read it with radcli_request_code()/_attrs(), same as
 *  radcli_request_perform()), RADCLI_TIMEOUT if retries are exhausted, or
 *  RADCLI_ERROR on failure, if r was never sent with
 *  RADCLI_REQUEST_SENDONLY or RADCLI_REQUEST_SENDONLY_NONBLOCK, or if its
 *  terminal result was already returned.
 */
int radcli_request_done(radcli_request *r)
{
	if (r == NULL || !r->async.active)
		return RADCLI_ERROR;
	if (!r->async.delivered)
		return RADCLI_AGAIN;

	r->reply_attrs = r->async.reply_attrs;
	r->async.reply_attrs = NULL; /* ownership moved to r */
	r->async.active = 0;

	switch (r->async.result) {
	case OK_RC:
	case REJECT_RC:
	case CHALLENGE_RC:
		r->reply_code = r->async.reply_code; /* REQ-NET2-RECV-015 */
		return RADCLI_OK;
	case TIMEOUT_RC:
		return RADCLI_TIMEOUT;
	default:
		return RADCLI_ERROR;
	}
}

/** @brief Return the reply's RADIUS code.
 * @param r a request radcli_request_perform() returned RADCLI_OK for.
 * @return the code (e.g. RADCLI_CODE_ACCESS_ACCEPT), or 0 if r has not yet
 *  been successfully performed.
 */
radcli_code radcli_request_code(const radcli_request *r)
{
	if (r == NULL || !r->performed)
		return 0;
	return (radcli_code)r->reply_code;
}

/** @brief Return the reply's decoded attributes.
 * @param r a request radcli_request_perform() returned RADCLI_OK for.
 * @return the attribute list, owned by r and valid for its lifetime; NULL
 *  if r has not yet been successfully performed, or the reply carried no
 *  attributes.
 */
const radcli_avp_list *radcli_request_attrs(const radcli_request *r)
{
	if (r == NULL)
		return NULL;
	return r->reply_attrs;
}

/** @brief Return the name of the server a request was (or will be) sent to.
 * @param r a request from radcli_request_new().
 * @return the server name, valid for r's lifetime; never NULL.
 */
const char *radcli_request_server(const radcli_request *r)
{
	static const char empty[] = "";

	if (r == NULL)
		return empty;
	return r->server;
}

/** @brief Release a request.
 *
 * If r was sent with RADCLI_REQUEST_SENDONLY and radcli_request_done()
 * never reached a terminal result (the fire-and-forget case: nothing ever
 * drives it via radcli_ctx_dispatch() at all), releases r's still-reserved
 * registry slot first -- this is what makes fire-and-forget just
 * "perform() then free()", with no separate close step for the caller to
 * remember. A RADCLI_REQUEST_SENDONLY_NONBLOCK packet radcli_ctx_dispatch() has not
 * yet started sending is dropped, never sent.
 *
 * @param r a request from radcli_request_new(); NULL is accepted and ignored.
 */
void radcli_request_free(radcli_request *r)
{
	if (r == NULL)
		return;
	radcli_transport_async_abort(&r->async);
	radcli_avp_list_free(r->send);
	radcli_avp_list_free(r->reply_attrs);
	memset(r->secret, 0, sizeof(r->secret));
	free(r);
}
