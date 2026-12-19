#!/bin/sh
# Run the router agent test suite on the real router over SSH.
#
# usage: test_router_agent_remote.sh root@ROUTER
# The router needs dropbear SSH and the ucode CLI (opkg install ucode).
# Extra ssh options come from WYRM_ROUTER_SSH_OPTS, e.g.
#   WYRM_ROUTER_SSH_OPTS="-i ~/.ssh/id_rsa_router" \
#     tests/router/test_router_agent_remote.sh root@192.168.50.1

TARGET=${1:?usage: test_router_agent_remote.sh root@ROUTER}
DIR=$(cd "$(dirname "$0")/../.." && pwd)
SSH_OPTS=${WYRM_ROUTER_SSH_OPTS:-}

# shellcheck disable=SC2086
ssh $SSH_OPTS "$TARGET" 'mkdir -p /tmp/wyrm-router-tests' || exit 1
# shellcheck disable=SC2086
scp -O $SSH_OPTS \
	"$DIR/packaging/openwrt/wyrm-router/files/www/cgi-bin/wyrm-router" \
	"$DIR/packaging/openwrt/wyrm-router/files/usr/bin/wyrm-router-verify" \
	"$DIR/tests/router/test_router_agent.sh" \
	"$TARGET:/tmp/wyrm-router-tests/" || exit 1
# shellcheck disable=SC2086
ssh $SSH_OPTS "$TARGET" 'sh /tmp/wyrm-router-tests/test_router_agent.sh $(command -v ucode)'
