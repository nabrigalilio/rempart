#!/bin/sh
# UDP loopback test: server + sender on 127.0.0.1, normal mode then under-load (cookie) mode.
set -eu

cd "$(dirname "$0")/.."
BIN=./bin
TMP=$(mktemp -d)
trap 'kill $SRV 2>/dev/null || true; rm -rf "$TMP"' EXIT
PORT=${PORT:-51821}
FAIL=0

$BIN/rempart3-keygen "$TMP/psk.key" >/dev/null
$BIN/rempart3-keygen "$TMP/other.key" >/dev/null

run_case() {
	name=$1; shift
	$BIN/server "$PORT" -k "$TMP/psk.key" "$@" >"$TMP/srv.out" 2>"$TMP/srv.err" &
	SRV=$!
	sleep 0.3
	printf 'bonjour\nRempart2 ML-KEM-1024\n' |
		$BIN/sender 127.0.0.1 "$PORT" -k "$TMP/psk.key" >"$TMP/snd.out" 2>"$TMP/snd.err" || true
	kill $SRV; wait $SRV 2>/dev/null || true
	if grep -q '^echo: bonjour$' "$TMP/snd.out" &&
	   grep -q '^echo: Rempart2 ML-KEM-1024$' "$TMP/snd.out" &&
	   grep -q 'bonjour' "$TMP/srv.out"; then
		echo "  ok    $name"
	else
		echo "  FAIL  $name"; FAIL=1
		cat "$TMP/snd.err" "$TMP/srv.err"
	fi
}

echo "udp loopback"
run_case "handshake + echo"
run_case "under load: cookie round trip" -L
grep -q 'cookie received' "$TMP/snd.err" && echo "  ok    cookie reply observed" || { echo "  FAIL  no cookie reply"; FAIL=1; }

# Wrong PSK: the server must stay silent (MAC1), the sender must give up
$BIN/server "$PORT" -k "$TMP/psk.key" -v >"$TMP/srv.out" 2>"$TMP/srv.err" &
SRV=$!
sleep 0.3
if echo x | timeout 40 $BIN/sender 127.0.0.1 "$PORT" -a 1 -k "$TMP/other.key" >/dev/null 2>"$TMP/snd.err"; then
	echo "  FAIL  wrong PSK accepted"; FAIL=1
else
	grep -q 'unknown pid' "$TMP/srv.err" && echo "  ok    wrong PSK: dropped silently" || { echo "  FAIL  wrong PSK"; FAIL=1; }
fi
kill $SRV; wait $SRV 2>/dev/null || true

# WireGuard-style configuration: master key on the server, derived PSK per client
echo "configuration files"
umask 077
ID_A=00112233445566778899aabbccddeeff
ID_B=ffeeddccbbaa99887766554433221100
MASTER=$($BIN/rempart3-keygen master)
SERVER_ID=$($BIN/rempart3-keygen server-id)
cat >"$TMP/server.conf" <<CONF
[Interface]
ListenPort = $PORT
MasterKey  = $MASTER
ServerID   = $SERVER_ID
CONF
PSK_A=$($BIN/rempart3-keygen client "$TMP/server.conf" $ID_A alice 2>/dev/null)
PSK_B=$($BIN/rempart3-keygen client "$TMP/server.conf" $ID_B 2>/dev/null)
mkconf() {
	printf '[Interface]\nPresharedKey = %s\n\n[Peer]\nEndpoint = 127.0.0.1:%s\n' "$1" "$PORT" >"$2"
}
mkconf "$PSK_A" "$TMP/a.conf"
mkconf "$PSK_B" "$TMP/b.conf"
[ "$PSK_A" != "$PSK_B" ] && echo "  ok    one PSK per ClientID" || { echo "  FAIL  same PSK"; FAIL=1; }
if $BIN/rempart3-keygen client "$TMP/server.conf" $ID_A 2>/dev/null; then
	echo "  FAIL  duplicate ClientID accepted"; FAIL=1
else
	echo "  ok    duplicate ClientID refused"
fi

$BIN/server -c "$TMP/server.conf" >"$TMP/srv.out" 2>"$TMP/srv.err" &
SRV=$!
sleep 0.3
for c in a b; do
	echo "client $c" | $BIN/sender -c "$TMP/$c.conf" >"$TMP/snd.out" 2>"$TMP/snd.err" || true
	if grep -q "^echo: client $c\$" "$TMP/snd.out"; then
		echo "  ok    client $c: handshake + echo"
	else
		echo "  FAIL  client $c"; FAIL=1; cat "$TMP/snd.err"
	fi
done
grep -q 'peer alice loaded' "$TMP/srv.err" && echo "  ok    peer Name shown" || { echo "  FAIL  peer Name"; FAIL=1; }
kill $SRV; wait $SRV 2>/dev/null || true

# Per-client PSK rotation (KeyGen): revokes alice's old PSK without touching bob
PSK_A2=$($BIN/rempart3-keygen rotate "$TMP/server.conf" $ID_A 2>/dev/null)
mkconf "$PSK_A2" "$TMP/a2.conf"
[ "$PSK_A2" != "$PSK_A" ] && echo "  ok    rotate: new PSK for alice" || { echo "  FAIL  rotate same PSK"; FAIL=1; }
$BIN/server -c "$TMP/server.conf" -v >"$TMP/srv.out" 2>"$TMP/srv.err" &
SRV=$!
sleep 0.3
if echo old | timeout 20 $BIN/sender -c "$TMP/a.conf" -a 1 >/dev/null 2>&1; then
	echo "  FAIL  revoked PSK accepted"; FAIL=1
else
	echo "  ok    rotate: old PSK revoked"
fi
if echo "alice v2" | $BIN/sender -c "$TMP/a2.conf" >"$TMP/snd.out" 2>"$TMP/snd.err" &&
   grep -q "^echo: alice v2\$" "$TMP/snd.out"; then
	echo "  ok    rotate: new PSK accepted"
else
	echo "  FAIL  rotate new PSK"; FAIL=1; cat "$TMP/snd.err"
fi
if echo "bob unaffected" | $BIN/sender -c "$TMP/b.conf" >"$TMP/snd.out" 2>"$TMP/snd.err" &&
   grep -q "^echo: bob unaffected\$" "$TMP/snd.out"; then
	echo "  ok    rotate: other peer unaffected"
else
	echo "  FAIL  rotate broke bob"; FAIL=1; cat "$TMP/snd.err"
fi
kill $SRV; wait $SRV 2>/dev/null || true

chmod 644 "$TMP/a.conf"
if $BIN/sender -c "$TMP/a.conf" </dev/null 2>"$TMP/snd.err"; then
	echo "  FAIL  world-readable config accepted"; FAIL=1
else
	grep -q 'permissions too open' "$TMP/snd.err" && echo "  ok    world-readable config refused" ||
		{ echo "  FAIL  permissions"; FAIL=1; }
fi
chmod 600 "$TMP/a.conf"
echo "Bogus = 1" >>"$TMP/a.conf"
if $BIN/sender -c "$TMP/a.conf" </dev/null 2>"$TMP/snd.err"; then
	echo "  FAIL  unknown key accepted"; FAIL=1
else
	grep -q 'unknown key Bogus' "$TMP/snd.err" && echo "  ok    unknown key refused (line number)" ||
		{ echo "  FAIL  unknown key"; FAIL=1; }
fi

# ClientID computed at start-up: never in client.conf
echo "ClientID computed at start-up"
ID_M=$($BIN/rempart3-enroll id 2>/dev/null)
$BIN/rempart3-keygen client "$TMP/server.conf" "$ID_M" me 2>/dev/null |
	$BIN/rempart3-enroll import "$TMP/p.conf" "127.0.0.1:$PORT" 2>/dev/null
if grep -q '^PresharedKey = [0-9a-f]\{64\}$' "$TMP/p.conf" && ! grep -qi 'ClientID' "$TMP/p.conf" &&
   [ "$(stat -c %a "$TMP/p.conf")" = 600 ]; then
	echo "  ok    import: PresharedKey only, no ClientID (0600)"
else
	echo "  FAIL  import"; FAIL=1
fi
printf '[Interface]\nMasterKey = %s\nServerID = %s\n\n[Peer]\nEndpoint = 127.0.0.1:%s\n' "$MASTER" "$SERVER_ID" "$PORT" >"$TMP/m.conf"
printf '[Interface]\nMasterKey = %s\n\n[Peer]\nEndpoint = 127.0.0.1:%s\n' \
	"$($BIN/rempart3-keygen master)" "$PORT" >"$TMP/m2.conf"
$BIN/server -c "$TMP/server.conf" -v >"$TMP/srv.out" 2>"$TMP/srv.err" &
SRV=$!
sleep 0.3
for c in p m; do
	echo "conf $c" | $BIN/sender -c "$TMP/$c.conf" >"$TMP/snd.out" 2>"$TMP/snd.err" || true
	if grep -q "^echo: conf $c\$" "$TMP/snd.out" && grep -q "ClientID $ID_M" "$TMP/snd.err"; then
		echo "  ok    $([ $c = p ] && echo PresharedKey || echo 'MasterKey (psk derived from the ClientID)'): handshake + echo"
	else
		echo "  FAIL  conf $c"; FAIL=1; cat "$TMP/snd.err"
	fi
done
if echo x | timeout 20 $BIN/sender -c "$TMP/m2.conf" -a 1 >/dev/null 2>&1; then
	echo "  FAIL  foreign MasterKey accepted"; FAIL=1
else
	echo "  ok    foreign MasterKey: rejected"
fi
kill $SRV; wait $SRV 2>/dev/null || true
printf '[Interface]\nClientID = %s\nPresharedKey = %s\n[Peer]\nEndpoint = 127.0.0.1:1\n' "$ID_M" "$PSK_A" >"$TMP/old.conf"
if $BIN/sender -c "$TMP/old.conf" </dev/null 2>"$TMP/snd.err"; then
	echo "  FAIL  ClientID in client.conf accepted"; FAIL=1
else
	grep -q 'ClientID no longer accepted' "$TMP/snd.err" && echo "  ok    ClientID in client.conf refused" ||
		{ echo "  FAIL  old format"; FAIL=1; cat "$TMP/snd.err"; }
fi

exit $FAIL
