#!/bin/sh
# Test suite for the OpenWrt wyrm-router enforcer agent.
#
# Runs the CGI and the audit verifier against local shims for nft/ip/ubus,
# either on this machine or (via tests/router/test_router_agent_remote.sh)
# on the real router.
#
# usage: test_router_agent.sh [path-to-ucode]
#   default ucode: first match of $UCODE, `ucode` in PATH, /tmp/ucode-dist/bin/ucode
#
# Environment (set by the remote wrapper):
#   none required.

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
CGI=${WYRM_ROUTER_CGI:-$ROOT/packaging/openwrt/wyrm-router/files/www/cgi-bin/wyrm-router}
VERIFY=${WYRM_ROUTER_VERIFY:-$ROOT/packaging/openwrt/wyrm-router/files/usr/bin/wyrm-router-verify}
# When run from a flat staging directory (the remote wrapper), fall back to
# script-adjacent copies.
[ -f "$CGI" ] || CGI=$(dirname "$0")/wyrm-router
[ -f "$VERIFY" ] || VERIFY=$(dirname "$0")/wyrm-router-verify

UCODE=${1:-${UCODE:-}}
if [ -z "$UCODE" ]; then
	UCODE=$(command -v ucode 2>/dev/null || true)
	[ -z "$UCODE" ] && UCODE=/tmp/ucode-dist/bin/ucode
fi
if [ ! -x "$UCODE" ]; then
	echo "ucode interpreter not found: $UCODE"
	echo "build one locally (see tests/router/README.md) or pass the path."
	exit 1
fi
# A local toolchain build lives under /tmp/ucode-dist; make its shared
# libraries and modules visible to the interpreter.
if [ -d /tmp/ucode-dist/lib ]; then
	LD_LIBRARY_PATH=/tmp/ucode-dist/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}
	export LD_LIBRARY_PATH
fi

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/shims" "$WORK/state" "$WORK/run" "$WORK/etc"

PASS=0
FAIL=0

ok() { PASS=$((PASS + 1)); echo "ok   $1"; }
bad() { FAIL=$((FAIL + 1)); echo "FAIL $1"; }
check() { if [ "$2" = 1 ]; then ok "$1"; else bad "$1"; fi; }
contains() { case "$1" in *"$2"*) echo 1;; *) echo 0;; esac; }

TOKEN="test-token-0123456789abcdef0123456789"

cat > "$WORK/etc/token" <<EOF
$TOKEN
EOF
cat > "$WORK/etc/audit.key" <<EOF
dGVzdC1hdWRpdC1rZXktMDEyMzQ1Njc4OWFiY2RlZg==
EOF

# -- shims -------------------------------------------------------------------

cat > "$WORK/shims/ip" <<'EOF'
#!/bin/sh
LOG=${WYRM_SHIM_LOG:-/dev/null}
case "$*" in
	*"addr show"*)
		echo "1: lo: <LOOPBACK> mtu 65536 state UNKNOWN group default qlen 1000"
		echo "    inet 127.0.0.1/8 scope host lo"
		echo "2: br-lan: <BROADCAST,MULTICAST,UP> mtu 1500 state UP group default"
		echo "    inet 192.168.1.1/24 scope global br-lan"
		exit 0 ;;
	*"route show default"*)
		echo "default via 192.168.1.1 dev br-lan proto static"
		exit 0 ;;
	*"neigh show"*)
		echo "192.168.1.1 dev br-lan lladdr aa:bb:cc:dd:ee:ff REACHABLE"
		exit 0 ;;
esac
echo "ip-shim: unexpected args: $*" >> "$LOG"
exit 1
EOF

cat > "$WORK/shims/nft" <<'EOF'
#!/bin/sh
LOG=${WYRM_SHIM_LOG:-/dev/null}
if [ "$1" = "list" ]; then
	# the wyrm_router table does not exist until the agent creates it
	exit 1
fi
if [ "$1" = "-f" ]; then
	{
		echo "=== nft -f begin ==="
		cat "$2"
		echo "=== nft -f end ==="
	} >> "$LOG"
	exit 0
fi
echo "nft-shim: unexpected args: $*" >> "$LOG"
exit 1
EOF

cat > "$WORK/shims/ubus" <<'EOF'
#!/bin/sh
LOG=${WYRM_SHIM_LOG:-/dev/null}
if [ "$1" = "list" ]; then
	echo "hostapd.wlan0"
	echo "hostapd.wlan0-auth"
	echo "network.interface.lan"
	echo "logd"
	exit 0
fi
if [ "$1" = "call" ]; then
	echo "ubus-call:$2:$3:$4" >> "$LOG"
	echo "ok"
	exit 0
fi
echo "ubus-shim: unexpected args: $*" >> "$LOG"
exit 1
EOF

chmod +x "$WORK/shims/ip" "$WORK/shims/nft" "$WORK/shims/ubus"
: > "$WORK/shim.log"

# -- harness -------------------------------------------------------------

# ucode's %J pretty printer inserts a space after { [ : and ,; make responses
# compact so assertions can match exact JSON text.
normalize_json() {
	sed -e 's/{ /{/g' -e 's/ }/}/g' -e 's/\[ /[/g' -e 's/ \]/]/g' \
	    -e 's/: /:/g' -e 's/, /,/g'
}

# call METHOD PATH TOKEN BODY [EXTRA_ENV...] -> $STATUS $BODY
call() {
	local method=$1 path=$2 token=$3 body=$4
	shift 4
	printf '%s' "$body" > "$WORK/body"
	local length
	length=$(wc -c < "$WORK/body")
	local auth=
	[ -n "$token" ] && auth="Bearer $token"
	# env(1) is used instead of an assignment prefix because words produced
	# by "$@" expansion are not recognized as assignments by the shell.
	# shellcheck disable=SC2086
	OUT=$(env \
		REQUEST_METHOD="$method" PATH_INFO="$path" REMOTE_ADDR="10.0.0.9" \
		HTTP_AUTHORIZATION="$auth" CONTENT_LENGTH="$length" \
		WYRM_ROUTER_TOKEN_FILE="$WORK/etc/token" \
		WYRM_ROUTER_KEY_FILE="$WORK/etc/audit.key" \
		WYRM_ROUTER_STATE_DIR="$WORK/state" \
		WYRM_ROUTER_RUN_DIR="$WORK/run" \
		WYRM_SHIM_LOG="$WORK/shim.log" PATH="$WORK/shims:$PATH" \
		"$@" "$UCODE" "$CGI" < "$WORK/body" 2>&1 | tr -d '\r')
	STATUS=$(printf '%s\n' "$OUT" | sed -n 's/^Status: \([0-9][0-9]*\).*/\1/p' | tail -n 1)
	[ -z "$STATUS" ] && STATUS=200
	BODY=$(printf '%s\n' "$OUT" | normalize_json | awk 'BEGIN{s=0} s{print} /^[[:space:]]*$/{s=1}')
}

verify_audit() {
	WYRM_ROUTER_KEY_FILE="$WORK/etc/audit.key" \
		WYRM_ROUTER_STATE_DIR="$WORK/state" \
		"$UCODE" "$VERIFY" > "$WORK/verify.out" 2>&1
	VERIFY_RC=$?
	VERIFY_OUT=$(normalize_json < "$WORK/verify.out")
}

json_field() { # BODY FIELD -> value (first occurrence, string fields only)
	printf '%s\n' "$1" | sed -n 's/.*"'$2'":"\([^"]*\)".*/\1/p' | head -n 1
}

# -- tests ------------------------------------------------------------------

echo "== authentication and routing =="

call GET /actions/capabilities "" ""
check "capabilities without token -> 401" "$([ "$STATUS" = 401 ] && echo 1 || echo 0)"
check "401 body carries an error" "$(contains "$BODY" '"error"')"

call GET /actions/capabilities "wrong-token" ""
check "capabilities with wrong token -> 401" "$([ "$STATUS" = 401 ] && echo 1 || echo 0)"

call GET /actions/capabilities "$TOKEN" ""
check "capabilities -> 200" "$([ "$STATUS" = 200 ] && echo 1 || echo 0)"
CAPLIST=$(printf '%s\n' "$BODY" | sed -n 's/.*"capabilities":\[\([^]]*\)\].*/\1/p')
check "capabilities lists block" "$(contains "$CAPLIST" '"block"')"
check "capabilities lists unblock" "$(contains "$CAPLIST" '"unblock"')"
check "capabilities lists deauth" "$(contains "$CAPLIST" '"deauth"')"
check "capabilities excludes quarantine" \
	"$([ "$(contains "$CAPLIST" 'quarantine')" = 0 ] && echo 1 || echo 0)"
check "quarantine detail unsupported" \
	"$(contains "$BODY" 'no per-client VLAN/DHCP')"

call POST /actions/reboot "$TOKEN" '{"target":"192.0.2.1"}'
check "unknown verb -> 400" "$([ "$STATUS" = 400 ] && echo 1 || echo 0)"

call POST /actions/quarantine "$TOKEN" '{"target":"192.0.2.1"}'
check "quarantine -> 409 unsupported" "$([ "$STATUS" = 409 ] && echo 1 || echo 0)"

call POST /actions/block "$TOKEN" 'not json'
check "invalid JSON body -> 400" "$([ "$STATUS" = 400 ] && echo 1 || echo 0)"

call GET /actions/does-not-exist "$TOKEN" ""
check "unknown action id -> 404" "$([ "$STATUS" = 404 ] && echo 1 || echo 0)"

echo "== validation and lockout =="

call POST /actions/block "$TOKEN" '{"target":"not-an-address"}'
check "malformed target -> 400" "$([ "$STATUS" = 400 ] && echo 1 || echo 0)"

call POST /actions/block "$TOKEN" '{"target":"192.0.2.1","ttl":5}'
check "ttl below floor -> 400" "$([ "$STATUS" = 400 ] && echo 1 || echo 0)"

call POST /actions/block "$TOKEN" '{"target":"192.0.2.1","ttl":999999}'
check "ttl above ceiling -> 400" "$([ "$STATUS" = 400 ] && echo 1 || echo 0)"

call POST /actions/block "$TOKEN" '{"target":"192.168.1.1"}'
check "blocking the router LAN IP -> 403" "$([ "$STATUS" = 403 ] && echo 1 || echo 0)"
check "lockout refusal names the address" "$(contains "$BODY" 'refusing to block')"

call POST /actions/block "$TOKEN" '{"target":"127.0.0.1"}'
check "blocking loopback -> 403" "$([ "$STATUS" = 403 ] && echo 1 || echo 0)"

call POST /actions/block "$TOKEN" '{"target":"10.0.0.9"}'
check "blocking the caller IP -> 403" "$([ "$STATUS" = 403 ] && echo 1 || echo 0)"

call POST /actions/block "$TOKEN" '{"target":"aa:bb:cc:dd:ee:ff"}'
check "blocking the gateway MAC -> 403" "$([ "$STATUS" = 403 ] && echo 1 || echo 0)"

echo "== block / status / unblock =="

call POST /actions/block "$TOKEN" '{"params":{"target":"192.0.2.50","ttl_s":120,"reason":"test"}}'
check "block TEST-NET -> 200" "$([ "$STATUS" = 200 ] && echo 1 || echo 0)"
check "block reports ok:true" "$(contains "$BODY" '"ok":true')"
check "block state applied" "$([ "$(json_field "$BODY" state)" = "applied" ] && echo 1 || echo 0)"
check "block carries an action_id" \
	"$([ -n "$(json_field "$BODY" action_id)" ] && echo 1 || echo 0)"
check "block carries expires_at" \
	"$([ -n "$(json_field "$BODY" expires_at)" ] && echo 1 || echo 0)"
check "block undo is unblock" "$(contains "$BODY" 'unblock')"
ACTION_ID=$(json_field "$BODY" action_id)

check "nft got the block element" \
	"$(grep -q 'add element inet wyrm_router blocked_ips4 { 192.0.2.50 timeout 120s }' "$WORK/shim.log" && echo 1 || echo 0)"
check "nft created the table first" \
	"$(grep -q 'add table inet wyrm_router' "$WORK/shim.log" && echo 1 || echo 0)"

call GET "/actions/$ACTION_ID" "$TOKEN" ""
check "action status -> 200" "$([ "$STATUS" = 200 ] && echo 1 || echo 0)"
check "status returns the target" "$(contains "$BODY" '192.0.2.50')"
check "status returns applied state" "$(contains "$BODY" '"state":"applied"')"

call POST /actions/unblock "$TOKEN" '{"target":"192.0.2.50"}'
check "unblock -> 200" "$([ "$STATUS" = 200 ] && echo 1 || echo 0)"
check "nft got the delete element" \
	"$(grep -q 'delete element inet wyrm_router blocked_ips4 { 192.0.2.50 }' "$WORK/shim.log" && echo 1 || echo 0)"

echo "== deauth =="

call POST /actions/deauth "$TOKEN" '{"target":"02:00:00:00:00:99"}'
check "deauth a MAC -> 200" "$([ "$STATUS" = 200 ] && echo 1 || echo 0)"
check "deauth state applied" "$([ "$(json_field "$BODY" state)" = "applied" ] && echo 1 || echo 0)"
check "deauth step names the interface" \
	"$(contains "$BODY" 'hostapd-wlan0')"
check "ubus got del_client for the MAC" \
	"$(grep -q 'ubus-call:hostapd.wlan0:del_client:{"addr":"02:00:00:00:00:99","deauth":true,"reason":5,"ban_time":60000}' "$WORK/shim.log" && echo 1 || echo 0)"

call POST /actions/deauth "$TOKEN" '{"target":"192.0.2.50"}'
check "deauth an IP -> 400" "$([ "$STATUS" = 400 ] && echo 1 || echo 0)"

echo "== rate limit =="

mkdir -p "$WORK/state-rl"
RATE=0
i=1
while [ $i -le 31 ]; do
	call POST /actions/unblock "$TOKEN" "{\"target\":\"192.0.2.$((i + 1))\"}" \
		"WYRM_ROUTER_STATE_DIR=$WORK/state-rl"
	if [ "$STATUS" = 429 ]; then RATE=$i; break; fi
	i=$((i + 1))
done
check "31st rapid action -> 429" "$([ "$RATE" = 31 ] && echo 1 || echo 0)"
[ -n "$RATE" ] && check "429 body says rate limit" \
	"$(contains "$BODY" 'action rate limit reached')"

echo "== audit chain =="

verify_audit
check "audit verifier exits 0" "$([ "$VERIFY_RC" = 0 ] && echo 1 || echo 0)"
check "audit verifier reports ok:true" "$(contains "$VERIFY_OUT" '"ok":true')"
check "audit verifier saw records" \
	"$([ "$(printf '%s\n' "$VERIFY_OUT" | sed -n 's/.*"checked":\([0-9]*\).*/\1/p')" -gt 0 ] && echo 1 || echo 0)"

# tamper with a middle record's hash
TAMPERED="$WORK/state/audit.jsonl.tampered"
awk 'NR == 3 { sub(/"hash":"[0-9a-f]*"/, "\"hash\":\"0000000000000000000000000000000000000000000000000000000000000000\"") } { print }' \
	"$WORK/state/audit.jsonl" > "$TAMPERED"
cp "$WORK/state/audit.jsonl" "$WORK/state/audit.jsonl.good"
cp "$TAMPERED" "$WORK/state/audit.jsonl"
verify_audit
check "tampered chain fails verification" "$([ "$VERIFY_RC" != 0 ] && echo 1 || echo 0)"
check "tamper is reported as a chain mismatch" "$(contains "$VERIFY_OUT" 'chain mismatch')"
cp "$WORK/state/audit.jsonl.good" "$WORK/state/audit.jsonl"

# a missing audit key must fail closed
mv "$WORK/etc/audit.key" "$WORK/etc/audit.key.saved"
verify_audit
check "missing audit key fails verification" "$([ "$VERIFY_RC" != 0 ] && echo 1 || echo 0)"
mv "$WORK/etc/audit.key.saved" "$WORK/etc/audit.key"

echo "== rotation =="

ROT="$WORK/state-rot"
mkdir -p "$ROT"
rm -f "$WORK/shim.log"
MAX_AUDIT="WYRM_ROUTER_MAX_AUDIT_BYTES=1000"
i=1
while [ $i -le 3 ]; do
	call POST /actions/block "$TOKEN" "{\"target\":\"198.51.100.$i\"}" "$MAX_AUDIT" \
		"WYRM_ROUTER_STATE_DIR=$ROT"
	i=$((i + 1))
done
check "audit rotated to .1" "$([ -f "$ROT/audit.jsonl.1" ] && echo 1 || echo 0)"
WYRM_ROUTER_KEY_FILE="$WORK/etc/audit.key" WYRM_ROUTER_STATE_DIR="$ROT" \
	"$UCODE" "$VERIFY" > "$WORK/verify.out" 2>&1
OUT=$(normalize_json < "$WORK/verify.out")
check "rotated chain verifies across the boundary" \
	"$(printf '%s\n' "$OUT" | grep -q '"ok":true' && echo 1 || echo 0)"
check "single rotation boundary is fully verified" \
	"$(printf '%s\n' "$OUT" | grep -q '"boundary_unverified":false' && echo 1 || echo 0)"

# a second rotation drops the file the current chain was rooted in: the
# boundary can no longer be re-verified and must be reported, not guessed.
i=4
while [ $i -le 6 ]; do
	call POST /actions/block "$TOKEN" "{\"target\":\"198.51.100.$i\"}" "$MAX_AUDIT" \
		"WYRM_ROUTER_STATE_DIR=$ROT"
	i=$((i + 1))
done
WYRM_ROUTER_KEY_FILE="$WORK/etc/audit.key" WYRM_ROUTER_STATE_DIR="$ROT" \
	"$UCODE" "$VERIFY" > "$WORK/verify.out" 2>&1
OUT=$(normalize_json < "$WORK/verify.out")
check "chain still verifies after the second rotation" \
	"$(printf '%s\n' "$OUT" | grep -q '"ok":true' && echo 1 || echo 0)"
check "the dropped predecessor is reported as unverifiable" \
	"$(printf '%s\n' "$OUT" | grep -q '"boundary_unverified":true' && echo 1 || echo 0)"

echo "== state dir creation =="

NEWDIR="$WORK/state-created"
call POST /actions/block "$TOKEN" '{"target":"192.0.2.99"}' \
	"WYRM_ROUTER_STATE_DIR=$NEWDIR"
check "agent creates a missing state dir" "$([ "$STATUS" = 200 ] && echo 1 || echo 0)"
check "state files land in the new dir" \
	"$([ -f "$NEWDIR/actions.json" ] && [ -f "$NEWDIR/audit.jsonl" ] && echo 1 || echo 0)"

# -- summary -----------------------------------------------------------------

echo
echo "passed: $PASS  failed: $FAIL"
[ "$FAIL" = 0 ] || exit 1
exit 0
