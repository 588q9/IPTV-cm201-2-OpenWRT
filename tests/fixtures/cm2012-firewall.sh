#!/bin/sh
set -eu
functions=$1
state=$2
mkdir -p "$state"
. "$functions"
uci() { echo direct; }
ucode() {
 set -- "$state"/ipv6.firewall.*
 test -f "$1" || { echo MISSING_RELOAD_BARRIER;return 1; }
 echo pause >>"$state/calls"
}
fw3() {
 set -- "$state"/ipv6.firewall.*
 test -f "$1" || { echo EARLY_BARRIER_REMOVAL;return 1; }
 echo fw3 >>"$state/calls"
 return "${fw3_result:-0}"
}
remote_reconcile() { echo reconcile >>"$state/calls"; }
reload
test "$(cat "$state/calls" | tr '\n' ' ')" = 'pause fw3 reconcile '
test ! -e "$state/ipv6.firewall.$$"
fw3_result=1
if reload; then echo FAILED_FW3_ACCEPTED;exit 1;fi
test "$(grep -c '^reconcile$' "$state/calls")" = 1
test ! -e "$state/ipv6.firewall.$$"
echo FIREWALL_BARRIER_OK
