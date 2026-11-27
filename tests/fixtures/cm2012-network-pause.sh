#!/bin/sh
set -eu
. "$1"
failures=$2
scenario=${3:-normal}
lan_ready=1
attempts=0
protected=0
changes=0
ipv6_runtime() {
 test "$1" = pause
 attempts=$((attempts+1))
 test "$attempts" -gt "$failures" || return 1
 protected=1
}
sleep() { :; }
change() {
 test "$protected" = 1 || exit 43
 changes=$((changes+1))
}
ap_control() { change; if [ "$1" = start ]; then lan_ready=1; fi; }
remote_control() { change; }
firewall_control() {
 if [ "$scenario" = remote-offline ] && [ "$lan_ready" = 0 ] && [ "${CM2012_PROXY_FIREWALL:-0}" != 1 ]; then return 1; fi
 change
}
dns_control() { change; }
ifdown() { change; lan_ready=0; }
ubus() { change; }
if reload_network; then
 test "$attempts" = "$((failures+1))"
 test "$lan_ready" = 1
 test "$changes" -gt 0
else
 test "$failures" = 100
 test "$attempts" -le 5
 test "$changes" = 0
fi
echo NETWORK_PAUSE_CONTENTION_OK
