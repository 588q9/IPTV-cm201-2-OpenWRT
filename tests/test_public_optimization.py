"""Optimization regressions at host and device lifecycle boundaries."""
import importlib.util
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))


class OptimizationTests(unittest.TestCase):
    def test_runtime_contract_and_all_module_mappings(self):
        from cm2012.runtime import runtime_files
        files=runtime_files(ROOT)
        for name in ('cm2012-state-lib.uc','cm2012-process-lib.uc','cm2012-runtime.uc',
                     'cm2012-ipv4-lib.uc','cm2012-uci-diff.uc','cm2012-proxy-transaction.uc',
                     'cm2012-proxy-subscription.uc','cm2012-proxy-guard.uc','cm2012-provider-cache.uc'):
            self.assertIn('usr/libexec/'+name,files)
        result=subprocess.run(['node',str(ROOT/'tests/fixtures/cm2012-runtime.cjs')],
                              capture_output=True,timeout=15)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)

    def test_unsupported_python_explains_interpreter_without_device_access(self):
        spec = importlib.util.spec_from_file_location('optimization_cli', ROOT/'tools/project.py')
        entry = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(entry)
        for version in ((3, 11), (3, 13)):
            with self.subTest(version=version), patch.object(sys, 'version_info', version), \
                 patch('cm2012.resources.read_lock', side_effect=AssertionError('resource access')):
                with self.assertRaises(RuntimeError) as error:
                    entry.main()
                self.assertIn(sys.executable, str(error.exception))
                self.assertIn('py -3.12', str(error.exception))
                self.assertIn('.'.join(map(str, version)), str(error.exception))

    def shell(self, source, script):
        shell = shutil.which('sh')
        if not shell:
            self.skipTest('POSIX sh unavailable')
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/'case.sh'
            path.write_text('set -e\n'+source+'\n'+script, encoding='utf-8', newline='\n')
            result = subprocess.run([shell, path.as_posix(), Path(folder).as_posix()],
                                    capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stdout+result.stderr)
            return result.stdout.decode()

    def test_remote_reconcile_defers_and_retries_current_generation_only(self):
        source = (ROOT/'configs/templates/cm2012-remote').read_text(encoding='utf-8')
        source = source.split('\ncase "${1:-}"', 1)[0]
        self.shell(source, '''
state=$1
generation() { echo current; }
ready=0
network_ready() { [ "$ready" = 1 ]; }
ucode() { drain_locked; }
modules() { echo "$1" >>"$state/calls"; }
request
drain
test ! -e "$state/calls"
ready=1
mkdir "$state/pending"
drain
test ! -e "$state/calls"
rmdir "$state/pending"
printf old >"$state/remote.pending"
drain
test ! -e "$state/calls"
drain
test "$(cat "$state/calls")" = reconcile
test ! -e "$state/remote.pending"
request
modules() { return 1; }
if drain; then exit 8; fi
test -f "$state/remote.active"
''')

    def test_ap_reload_does_not_start_when_stop_failed(self):
        source=(ROOT/'configs/templates/cm2012-ap').read_text(encoding='utf-8')
        observed=self.shell(source, '''
stop() { echo stopped; return 1; }
start() { echo started; }
if reload_service; then exit 8; fi
if restart; then exit 8; fi
''')
        self.assertEqual(observed.splitlines(),['stopped','stopped'])

    def test_remote_keeps_a_request_arriving_during_reconcile(self):
        source=(ROOT/'configs/templates/cm2012-remote').read_text(encoding='utf-8').split('\ncase "${1:-}"',1)[0]
        self.shell(source, '''
state=$1
generation() { echo current; }
network_ready() { return 0; }
ucode() { drain_locked; }
modules() { request; }
request
drain
test -f "$state/remote.pending"
modules() { return 0; }
drain
test ! -e "$state/remote.pending"
test ! -e "$state/remote.active"
''')

    def test_ready_rejects_stale_marker_when_enabled_ap_is_dead(self):
        source=(ROOT/'configs/templates/cm2012-network').read_text(encoding='utf-8').split('\ncase ',1)[0]
        source=source.replace('/sbin/fw3 print','true')
        self.shell(source, '''
state=$1
printf current >"$state/ready"
uci() { case "$*" in *eth_role*) echo wan;; *ap.enabled*) echo 1;; *uplink*) echo ethernet;; *ipv6_mode*) echo off;; esac; }
ap=0
ubus() { case "$*" in *hostapd.ap0*) [ "$ap" = 1 ] && echo ENABLED;; *) echo '{"up": true}';; esac; }
pidof() { return 0; }
if ready; then exit 8; fi
ap=1
ready
''')

    def test_ipv4_ready_remains_available_when_direct_has_no_pd(self):
        source=(ROOT/'configs/templates/cm2012-network').read_text(encoding='utf-8').split('\ncase ',1)[0]
        source=source.replace('/sbin/fw3 print','true').replace('/usr/libexec/cm2012-wifi ipv6-firewall-ready','false')
        self.shell(source, '''
state=$1
printf current >"$state/ready"
uci() { case "$*" in *eth_role*) echo wan;; *ap.enabled*) echo 1;; *uplink*) echo ethernet;; *ipv6_mode*) echo direct;; esac; }
ubus() { case "$*" in *hostapd.ap0*) echo ENABLED;; *) echo '{"up": true}';; esac; }
pidof() { return 0; }
ready_ipv4
if ready; then exit 8; fi
''')

    def test_failed_thaw_retains_a_restartable_finishing_journal(self):
        source=(ROOT/'configs/templates/cm2012-network').read_text(encoding='utf-8').split('\ncase ',1)[0]
        source=source.replace('[ ! -x /usr/libexec/cm2012-remote ] || /usr/libexec/cm2012-remote reconcile','true')
        self.shell(source, '''
state=$1/state; journal=$1/journal
mkdir "$state" "$state/pending" "$journal"
touch "$journal/prepared" "$journal/rolling-back"
sync() { :; }
sleep() { :; }
ipv6_runtime() { return 1; }
if finish; then exit 8; fi
test -f "$journal/finishing"
restore() { echo BAD_RESTORE; return 1; }
ipv6_runtime() { return 0; }
recover
test ! -d "$journal"
''')

    def test_disabled_proxy_withdrawal_cannot_keep_remote_recovery_pending(self):
        source=(ROOT/'configs/templates/cm2012-remote').read_text(encoding='utf-8').split('\ncase "${1:-}"',1)[0]
        source=source.replace('/usr/libexec/cm2012-network','network_control')
        harness=(ROOT/'tests/fixtures/cm2012-proxy-harness.cjs').as_posix()
        self.shell(source, '''
state=$1
generation() { echo current; }
printf current >"$state/ready"
network_control() { [ "$1" = ready-ipv4 ] || [ ! -f "$state/no-pd" ]; }
ucode() { drain_locked; }
modules() { node "'''+harness+'''" --disabled-reconcile "$state/no-pd"; }
request
drain
test -f "$state/no-pd"
test ! -e "$state/remote.active"
drain
test "$(wc -l <"$state/no-pd" | tr -d ' ')" = 1
''')

    def test_network_rebuild_defers_firewall_callback_and_uses_start(self):
        source = (ROOT/'configs/templates/cm2012-network').read_text(encoding='utf-8').split('\ncase ',1)[0]
        for name in ('cm2012-ap', 'firewall', 'dnsmasq'):
            source = source.replace('/etc/init.d/'+name, name.replace('-','_'))
        source = source.replace('[ ! -x /usr/libexec/cm2012-remote ] || /usr/libexec/cm2012-remote suspend', 'remote_suspend')
        source = source.replace('[ ! -x /usr/libexec/cm2012-remote ] || network_step remote-suspend /usr/libexec/cm2012-remote suspend', 'network_step remote-suspend remote_suspend')
        observed = self.shell(source, '''
remote_suspend() { echo suspend; }
cm2012_ap() { echo "ap $1"; }
ifdown() { echo down; }
ubus() { :; }
firewall() { echo "firewall $1 ${CM2012_PROXY_FIREWALL:-0}"; }
dnsmasq() { echo dns; }
reload_network
''')
        self.assertEqual(observed.splitlines(), ['suspend','ap stop','down','firewall restart 1','ap start','dns'])
