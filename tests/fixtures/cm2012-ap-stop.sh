#!/bin/sh
set -eu
functions=$1
proc_root=$2
trace=$3
. "$functions"
ucode() {
 case "$1" in
  */cm2012-runtime.uc) node "$CM_PROCESS_FIXTURE" --process "$proc_root" "$2" "${3:-}";;
  *) echo pause >>"$trace";;
 esac
}
sleep() {
 if [ -f "$proc_root/10/cmdline" ]; then rm "$proc_root/10/cmdline" "$proc_root/10/stat";rmdir "$proc_root/10";fi
}
kill() {
 echo "kill $1 $2" >>"$trace"
 test "$2" != 99
 rm "$proc_root/$2/cmdline" "$proc_root/$2/stat"
 rmdir "$proc_root/$2"
}
service_stopped
test -f "$proc_root/99/cmdline"
test ! -f "$proc_root/11/cmdline" && test ! -f "$proc_root/12/cmdline"
test "$(head -1 "$trace")" = pause
grep -q 'kill -TERM 11' "$trace"
grep -q 'kill -TERM 12' "$trace"
procd_open_instance() { :; }
procd_close_instance() { :; }
procd_set_param() { echo "$*" >>"$trace"; }
start_service
grep -q '^term_timeout 20$' "$trace"
echo CM_AP_OWNED_STOP_OK
