#!/bin/sh
set -eu
functions=$1
state=$2
mkdir -p "$state"
uplink=wifi
eth_role=lan
ipv6_mode=direct
generation=fixture
ipv6_active=''
. "$functions"
uci() {
 case "$3" in
  network.wwan6.cm2012_ipv6) echo 1;;
  network.wwan6.proto) echo dhcpv6;;
  network.wwan6.device) echo @wwan;;
  network.wwan6.auto) echo 0;;
  network.wwan6.delegate) echo 1;;
  *) return 1;;
 esac
}
ubus() {
 case "$*" in
  *'network.interface.wwan status') printf '{"up":true,"l3_device":"wlan0"}';;
  *'network.interface.wwan6 status') printf '{"autostart":true}';;
  *'network.interface.wwan6 up') echo child-up >>"$state/calls";touch "$state/child";;
  *'network.interface.wwan6 down') echo child-down >>"$state/calls";rm -f "$state/child";;
  *) return 1;;
 esac
}
jsonfilter() {
 case "$4" in '@.up'|'@.autostart') echo true;; *) echo wlan0;; esac
}
ip6tables() {
 case "$*" in
  *'-C INPUT'*'!fw3:'*) return 0;;
  *'-C FORWARD'*) test -f "$state/gate";;
  *'-I FORWARD'*) touch "$state/gate";echo gate-on >>"$state/calls";;
  *'-D FORWARD'*) rm -f "$state/gate";;
  *'-C INPUT'*'-p tcp'*) test -f "$state/tcp";;
  *'-I INPUT'*'-p tcp'*) touch "$state/tcp";;
  *'-D INPUT'*'-p tcp'*) rm -f "$state/tcp";;
  *'-C INPUT'*'-p udp'*) test -f "$state/udp";;
  *'-I INPUT'*'-p udp'*) touch "$state/udp";;
  *'-D INPUT'*'-p udp'*) rm -f "$state/udp";;
  *) return 1;;
 esac
}
ip() { return 0; }
ipv6_runtime() {
 printf 'runtime-%s\n' "$1" >>"$state/calls"
 if [ "$1" = resume ]; then rm -f "$state/gate";fi
}
ipv6_sync
test -f "$state/child" || { echo DIRECT_CHILD_NOT_STARTED;exit 9; }
ipv6_sync
test ! -f "$state/gate"
test -f "$state/tcp" && test -f "$state/udp"
test "$(grep -c '^child-up$' "$state/calls")" = 1
test "$(grep -c '^runtime-resume$' "$state/calls")" = 2
test "$(grep -c '^gate-on$' "$state/calls")" = 1
echo DIRECT_LIFECYCLE_OK
