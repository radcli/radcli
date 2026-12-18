#!/bin/bash

# Copyright (C) 2026 Nikos Mavrogiannopoulos
#
# License: BSD

srcdir="${srcdir:-.}"

echo "===== radcli2 requests keyed with a secret from a servers file ====="
echo " With no inline secret and no secret option, every radcli2 request"
echo " path, and every radcli_aaa() fail-over attempt, must encode and decode"
echo " with the servers file's secret (REQ-NET2-SEND-020). The peers discard"
echo " a request not keyed with their own secret."
echo "===================================================================="

if ! python3 -c '' 2>/dev/null; then
	echo "This test requires python3"
	exit 77
fi

. ${srcdir}/common.sh

PID=$$
TMPFILE=tmp$$.out
LOG=radius-server-servers-file-$PID.log
SILENT_LOG=radius-server-servers-file-silent-$PID.log
CONF=radiusclient-servers-file-$PID.conf
FAILOVER_CONF=radiusclient-servers-file-failover-$PID.conf
SERVERS=servers-servers-file-$PID
SRVPID=""
SILENTPID=""

eval "$GETPORT"
SILENT_PORT=$PORT
eval "$GETPORT"
while test $PORT = $SILENT_PORT; do
	eval "$GETPORT"
done

function finish {
	test -n "${SRVPID}" && kill ${SRVPID} >/dev/null 2>&1
	test -n "${SILENTPID}" && kill ${SILENTPID} >/dev/null 2>&1
	rm -f $TMPFILE $LOG $SILENT_LOG $CONF $FAILOVER_CONF $SERVERS
}
trap finish EXIT

function wait_for_port {
	for i in 1 2 3 4 5 6 7 8; do
		check_if_port_in_use $1 && return 0
		sleep 0.5
	done
	return 1
}

# Must match TUNNEL_PASSWORD in tests/request-servers-file.c.
python3 ${srcdir}/radius-server.py --port ${PORT} --secret testing123 \
	--verify-request --reply-tunnel-password tunnel-secret >$LOG 2>&1 &
SRVPID=$!
# Verifies, but never answers: the first radcli_aaa() attempt times out on it.
python3 ${srcdir}/radius-server.py --port ${SILENT_PORT} --secret testing123 \
	--verify-request --no-reply >$SILENT_LOG 2>&1 &
SILENTPID=$!
wait_for_port ${PORT} || { echo "[ FAIL ] the peer did not start"; exit 1; }
wait_for_port ${SILENT_PORT} || { echo "[ FAIL ] the silent peer did not start"; exit 1; }

# No inline :secret and no secret option: the servers file is the only
# source of the secret.
cat >$CONF <<EOF
authserver      127.0.0.1:${PORT}
acctserver      127.0.0.1:${PORT}
servers         ./$SERVERS
radius_timeout  1
radius_retries  1
nas-identifier  test-nas
EOF

# radcli_aaa() fails over to the second entry; the servers file matches by
# address, so one entry keys both.
cat >$FAILOVER_CONF <<EOF
authserver      127.0.0.1:${SILENT_PORT},127.0.0.1:${PORT}
acctserver      127.0.0.1:${SILENT_PORT},127.0.0.1:${PORT}
servers         ./$SERVERS
radius_timeout  1
radius_retries  1
nas-identifier  test-nas
EOF

MODES="blocking sendonly aaa"
FAILED=0

# The peers keep their logs open, so each phase reads only the lines it added.
function new_log_lines {
	tail -n +$((PHASE_START + 1)) $LOG
}

PHASE_START=$(wc -l <$LOG)
echo "127.0.0.1	testing123" >$SERVERS
for mode in $MODES; do
	for type in auth acct; do
		run_test "servers-file secret, $mode $type" \
			"${top_builddir}/tests/request-servers-file $CONF $mode $type ok" || FAILED=1
	done
done

if new_log_lines | grep -q "discarding"; then
	echo "[ FAIL ] the peer discarded a request keyed with the servers file's secret"
	cat $LOG
	exit 1
fi

# Every radcli_aaa() attempt, not only the first, is keyed with the servers
# file's secret: the silent peer verifies the first, the peer the second.
PHASE_START=$(wc -l <$LOG)
for type in auth acct; do
	run_test "servers-file secret, aaa $type after fail-over" \
		"${top_builddir}/tests/request-servers-file $FAILOVER_CONF aaa $type ok" || FAILED=1
done

for what in "Access-Request" "Accounting-Request"; do
	if ! grep -q "received $what" $SILENT_LOG; then
		echo "[ FAIL ] radcli_aaa() never tried the first $what server"
		cat $SILENT_LOG
		exit 1
	fi
done
if grep -q "discarding" $SILENT_LOG || new_log_lines | grep -q "discarding"; then
	echo "[ FAIL ] a radcli_aaa() fail-over attempt was not keyed with the servers file's secret"
	cat $SILENT_LOG $LOG
	exit 1
fi

# Negative: a wrong secret in the servers file must fail every path with a
# timeout, and the peer must have seen the requests and rejected them as
# wrongly keyed.
PHASE_START=$(wc -l <$LOG)
echo "127.0.0.1	wrongsecret" >$SERVERS
for mode in $MODES; do
	for type in auth acct; do
		run_test "wrong servers-file secret, $mode $type" \
			"${top_builddir}/tests/request-servers-file $CONF $mode $type timeout" || FAILED=1
	done
done

for what in "Access-Request" "Accounting-Request"; do
	if ! new_log_lines | grep -q "discarding $what"; then
		echo "[ FAIL ] the peer never reported a wrongly keyed $what"
		cat $LOG
		exit 1
	fi
done

# Negative: a servers file with no entry at all fails with an error before
# anything is sent.
PHASE_START=$(wc -l <$LOG)
echo "# no entries" >$SERVERS
for mode in $MODES; do
	for type in auth acct; do
		run_test "empty servers file, $mode $type" \
			"${top_builddir}/tests/request-servers-file $CONF $mode $type error" || FAILED=1
	done
done

if new_log_lines | grep -q "received"; then
	echo "[ FAIL ] a request with no secret for its server was sent anyway"
	cat $LOG
	exit 1
fi

if test $FAILED != 0; then
	echo "--- peer output ---"
	cat $LOG
	exit 1
fi

echo "[  OK  ] every radcli2 request path used the servers file's secret"
exit 0
