#!/bin/bash

# Copyright (C) 2026 Nikos Mavrogiannopoulos
#
# License: BSD

srcdir="${srcdir:-.}"

echo "===== radcli2 requests carry a NAS identity ====="
echo " Every radcli2 request path must add the configured nas-ip and"
echo " nas-identifier unless the caller supplied its own NAS attribute, and"
echo " must refuse a request that carries none (REQ-NET2-SEND-021)."
echo " RADCLI_CTX_NO_NAS_DEFAULTS turns the adding off (REQ-NET2-SEND-022)."
echo "================================================="

if ! python3 -c '' 2>/dev/null; then
	echo "This test requires python3"
	exit 77
fi

. ${srcdir}/common.sh

PID=$$
TMPFILE=tmp$$.out
LOG=radius-server-nas-attrs-$PID.log
CONF_PREFIX=radiusclient-nas-attrs-$PID
SRVPID=""

eval "$GETPORT"

function finish {
	test -n "${SRVPID}" && kill ${SRVPID} >/dev/null 2>&1
	rm -f $TMPFILE $LOG ${CONF_PREFIX}-*.conf
}
trap finish EXIT

function wait_for_port {
	for i in 1 2 3 4 5 6 7 8; do
		check_if_port_in_use $1 && return 0
		sleep 0.5
	done
	return 1
}

python3 ${srcdir}/radius-server.py --port ${PORT} --secret testing123 \
	--verify-request --log-nas-attrs >$LOG 2>&1 &
SRVPID=$!
wait_for_port ${PORT} || { echo "[ FAIL ] the peer did not start"; exit 1; }

# make_conf NAME [OPTION-LINE...]
function make_conf {
	local name=$1
	shift
	{
		echo "authserver      127.0.0.1:${PORT}:testing123"
		echo "acctserver      127.0.0.1:${PORT}:testing123"
		echo "radius_timeout  1"
		echo "radius_retries  1"
		for line in "$@"; do
			echo "$line"
		done
	} >${CONF_PREFIX}-$name.conf
}

make_conf none
make_conf ip4 "nas-ip 10.0.0.5"
make_conf ip6 "nas-ip 2001:db8::5"
make_conf id "nas-identifier conf-nas"
make_conf both "nas-ip 10.0.0.5" "nas-identifier conf-nas"

MODES="blocking sendonly aaa"
FAILED=0

# expect_nas CONF CALLER-NAS EXPECTED-NAS-LOG [nodefaults]
# Runs every mode and request type, and checks that the peer logged exactly
# EXPECTED-NAS-LOG ("nas-ip=... nas-ipv6=... nas-id=...") for each request.
function expect_nas {
	local conf=$1 caller=$2 expected=$3 flag=$4 mode type what start line

	for mode in $MODES; do
		for type in auth acct; do
			if test $type = auth; then
				what=Access-Request
			else
				what=Accounting-Request
			fi
			start=$(wc -l <$LOG)
			run_test "config $conf, caller $caller, $mode $type $flag" \
				"${top_builddir}/tests/request-nas-attrs ${CONF_PREFIX}-$conf.conf $mode $type $caller ok $flag" || { FAILED=1; continue; }
			line=$(tail -n +$((start + 1)) $LOG | grep "^radius-server: $what nas-" | tail -n 1)
			if test "$line" != "radius-server: $what $expected"; then
				echo "[ FAIL ] config $conf, caller $caller, $mode $type: peer logged '$line', expected '$expected'"
				FAILED=1
			fi
		done
	done
}

# The configured values are sent when the caller supplies none.
expect_nas ip4 none "nas-ip=10.0.0.5 nas-ipv6=- nas-id=-"
expect_nas ip6 none "nas-ip=- nas-ipv6=2001:db8::5 nas-id=-"
expect_nas id none "nas-ip=- nas-ipv6=- nas-id=conf-nas"
expect_nas both none "nas-ip=10.0.0.5 nas-ipv6=- nas-id=conf-nas"

# Any caller-supplied NAS attribute replaces the whole configured identity.
expect_nas both ip "nas-ip=192.0.2.77 nas-ipv6=- nas-id=-"
expect_nas both id "nas-ip=- nas-ipv6=- nas-id=caller-nas"
expect_nas ip4 ipv6 "nas-ip=- nas-ipv6=2001:db8::77 nas-id=-"

# With nothing configured, a caller-supplied NAS attribute is enough.
expect_nas none id "nas-ip=- nas-ipv6=- nas-id=caller-nas"

# With RADCLI_CTX_NO_NAS_DEFAULTS, only the caller's attribute is sent.
expect_nas both id "nas-ip=- nas-ipv6=- nas-id=caller-nas" nodefaults

# expect_refused CONF [nodefaults]
# Negative: a request with no NAS attribute of its own and none added from
# the config is refused in every mode before anything is sent.
function expect_refused {
	local conf=$1 flag=$2 mode type start

	start=$(wc -l <$LOG)
	for mode in $MODES; do
		for type in auth acct; do
			run_test "no NAS identity, config $conf, $mode $type $flag" \
				"${top_builddir}/tests/request-nas-attrs ${CONF_PREFIX}-$conf.conf $mode $type none error $flag" || FAILED=1
		done
	done
	if tail -n +$((start + 1)) $LOG | grep -q "received"; then
		echo "[ FAIL ] a request without a NAS identity was sent (config $conf $flag)"
		FAILED=1
	fi
}

expect_refused none
expect_refused both nodefaults

if test $FAILED != 0; then
	echo "--- peer output ---"
	cat $LOG
	exit 1
fi

echo "[  OK  ] every radcli2 request path carried the expected NAS identity"
exit 0
