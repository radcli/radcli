/*
 * Copyright (c) 2026, Nikos Mavrogiannopoulos.  All rights reserved.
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
 *
 * Client for tests/request-servers-file-tests.sh (REQ-NET2-SEND-020): sends
 * one Access-Request or Accounting-Request through the radcli2 API, with a
 * config file read as-is, and exits 0 only if the request ended with the
 * expected result. Whether the request was keyed with the right secret is
 * decided by the peer (tests/radius-server.py --verify-request), which
 * discards it otherwise. An accepted Access-Request must also carry the
 * peer's Tunnel-Password (--reply-tunnel-password), decrypted to
 * TUNNEL_PASSWORD, so the reply was decoded with the same secret.
 *
 * usage: request-servers-file <config> <blocking|sendonly|aaa> <auth|acct>
 *                             <ok|error|timeout>
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <poll.h>

#include <radcli/radcli.h>
#include <radcli/radcli2.h>

/* Must match the --reply-tunnel-password value
 * tests/request-servers-file-tests.sh gives the peer. */
#define TUNNEL_PASSWORD "tunnel-secret"

static int wait_sendonly(radcli_ctx *ctx, radcli_request *r)
{
	int rc, iterations = 0;

	while ((rc = radcli_request_done(r)) == RADCLI_AGAIN) {
		struct pollfd pfds[RADCLI_CTX_MAX_POLLFDS];
		size_t nfds;
		int timeout_ms;

		if (++iterations > 100) {
			fprintf(stderr, "radcli_request_done() never left RADCLI_AGAIN\n");
			return RADCLI_ERROR;
		}
		if (radcli_ctx_get_poll(ctx, pfds, RADCLI_CTX_MAX_POLLFDS, &nfds,
					&timeout_ms) != 0 ||
		    poll(pfds, (nfds_t)nfds, timeout_ms) < 0 ||
		    radcli_ctx_dispatch(ctx) != 0) {
			fprintf(stderr, "poll loop failed\n");
			return RADCLI_ERROR;
		}
	}
	return rc;
}

static int check_tunnel_password(const radcli_avp_list *attrs, const radcli_ctx *ctx)
{
	const void *val;
	size_t len;

	if (radcli_avp_get_bytes_by_num(attrs, ctx, PW_TUNNEL_PASSWORD, 0, &val, &len) != 0) {
		fprintf(stderr, "no Tunnel-Password in the decoded reply\n");
		return -1;
	}
	if (len != strlen(TUNNEL_PASSWORD) || memcmp(val, TUNNEL_PASSWORD, len) != 0) {
		fprintf(stderr, "Tunnel-Password decrypted to the wrong value\n");
		return -1;
	}
	return 0;
}

static int parse_expected(const char *s, int *out)
{
	if (strcmp(s, "ok") == 0)
		*out = RADCLI_OK;
	else if (strcmp(s, "error") == 0)
		*out = RADCLI_ERROR;
	else if (strcmp(s, "timeout") == 0)
		*out = RADCLI_TIMEOUT;
	else
		return -1;
	return 0;
}

int main(int argc, char **argv)
{
	radcli_ctx *ctx;
	radcli_avp_list *send;
	radcli_code code, expected, reply_code = 0;
	const char *mode;
	int rc, expected_rc, decoded = 0;

	if (argc != 5 || (strcmp(argv[3], "auth") != 0 && strcmp(argv[3], "acct") != 0) ||
	    parse_expected(argv[4], &expected_rc) != 0) {
		fprintf(stderr, "usage: %s <config> <blocking|sendonly|aaa> <auth|acct> "
			"<ok|error|timeout>\n", argv[0]);
		return 2;
	}
	mode = argv[2];
	if (strcmp(argv[3], "auth") == 0) {
		code = RADCLI_CODE_ACCESS_REQUEST;
		expected = RADCLI_CODE_ACCESS_ACCEPT;
	} else {
		code = RADCLI_CODE_ACCOUNTING_REQUEST;
		expected = RADCLI_CODE_ACCOUNTING_RESPONSE;
	}

	ctx = radcli_ctx_read_config(argv[1], 0);
	if (ctx == NULL) {
		fprintf(stderr, "radcli_ctx_read_config(%s) failed\n", argv[1]);
		return 1;
	}

	send = radcli_avp_list_new();
	if (send == NULL ||
	    radcli_avp_add_str_by_num(send, ctx, PW_USER_NAME, 0, "servers-file") != 0) {
		fprintf(stderr, "building the request failed\n");
		return 1;
	}
	if (code == RADCLI_CODE_ACCESS_REQUEST)
		rc = radcli_avp_add_str_by_num(send, ctx, PW_USER_PASSWORD, 0, "test");
	else
		rc = radcli_avp_add_uint32_by_num(send, ctx, PW_ACCT_STATUS_TYPE, 0,
						  PW_STATUS_START);
	if (rc != 0) {
		fprintf(stderr, "building the request failed\n");
		return 1;
	}

	if (strcmp(mode, "aaa") == 0) {
		radcli_avp_list *reply = NULL;

		rc = radcli_aaa(ctx, code, send, &reply_code, &reply);
		if (rc == RADCLI_OK && reply_code == RADCLI_CODE_ACCESS_ACCEPT)
			decoded = check_tunnel_password(reply, ctx) == 0;
		radcli_avp_list_free(reply);
	} else {
		radcli_request *r = radcli_request_new(ctx, code, send);

		if (r == NULL) {
			fprintf(stderr, "radcli_request_new() failed\n");
			return 1;
		}
		if (strcmp(mode, "sendonly") == 0) {
			rc = radcli_request_perform(r, RADCLI_REQUEST_SENDONLY);
			if (rc == RADCLI_OK)
				rc = wait_sendonly(ctx, r);
		} else {
			rc = radcli_request_perform(r, RADCLI_REQUEST_NONE);
		}
		reply_code = radcli_request_code(r);
		if (rc == RADCLI_OK && reply_code == RADCLI_CODE_ACCESS_ACCEPT)
			decoded = check_tunnel_password(radcli_request_attrs(r), ctx) == 0;
		radcli_request_free(r);
	}
	radcli_avp_list_free(send);
	radcli_ctx_free(ctx);

	if (rc != expected_rc) {
		fprintf(stderr, "%s %s: result %d; expected %d (%s)\n",
			mode, argv[3], rc, expected_rc, argv[4]);
		return 1;
	}
	if (expected_rc == RADCLI_OK) {
		if (reply_code != expected) {
			fprintf(stderr, "%s %s: reply code %d; expected %d\n",
				mode, argv[3], (int)reply_code, (int)expected);
			return 1;
		}
		if (code == RADCLI_CODE_ACCESS_REQUEST && !decoded)
			return 1;
	}
	printf("%s %s: ended with the expected result (%s)\n", mode, argv[3], argv[4]);
	return 0;
}
