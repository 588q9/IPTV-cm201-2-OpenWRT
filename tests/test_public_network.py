"""Network configuration and persistent transaction behavior regressions."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import os

ROOT = Path(__file__).resolve().parents[1]


class NetworkTests(unittest.TestCase):
    def test_network_reload_waits_for_ipv6_writer_and_keeps_changes_gated(self):
        shell=shutil.which('sh')
        if not shell:self.skipTest('POSIX sh unavailable')
        functions=(ROOT/'configs/templates/cm2012-network').read_text(encoding='utf-8').split('\ncase ',1)[0]
        for command,stub in [('cm2012-ap','ap_control'),('firewall','firewall_control'),('dnsmasq','dns_control')]:
            functions=functions.replace('/etc/init.d/'+command,stub)
        functions=functions.replace('[ ! -x /usr/libexec/cm2012-remote ] || network_step remote-suspend /usr/libexec/cm2012-remote suspend',
                                    'network_step remote-suspend remote_control suspend')
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'functions.sh';path.write_text(functions,encoding='utf-8',newline='\n')
            for failures in (2,100,0):
                with self.subTest(failures=failures):
                    result=subprocess.run([shell,str(ROOT/'tests/fixtures/cm2012-network-pause.sh'),
                                           path.as_posix(),str(failures),'remote-offline' if failures==0 else 'normal'],capture_output=True,timeout=10)
                    self.assertEqual(result.returncode,0,result.stdout+result.stderr)
                    self.assertIn(b'NETWORK_PAUSE_CONTENTION_OK',result.stdout)

    def test_ap_stop_waits_and_reaps_only_its_owned_children(self):
        shell = shutil.which('sh')
        if not shell:
            self.skipTest('POSIX sh unavailable')
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder); proc=root/'proc'; proc.mkdir()
            commands={10:b'/bin/sh\0/usr/libexec/cm2012-wifi\0run\0',
                      11:b'/usr/sbin/hostapd\0/tmp/cm2012-wifi/hostapd.conf\0',
                      12:b'/usr/sbin/wpa_supplicant\0-Dnl80211\0-iwlan0\0-c/tmp/cm2012-wifi/supplicant.conf\0',
                      99:b'/usr/sbin/hostapd\0/etc/unrelated.conf\0'}
            for pid,cmd in commands.items():
                path=proc/str(pid);path.mkdir();(path/'cmdline').write_bytes(cmd)
                (path/'stat').write_text(str(pid)+' (owned) S '+'0 '*18+'123\n',newline='\n')
            for module in ['cfg80211','hi_sdio_detect','wlan_mt7668_sdio']:
                (root/'modules'/module).mkdir(parents=True)
            (root/'ap0').mkdir();(root/'ipv6.uc').touch()
            text=(ROOT/'configs/templates/cm2012-ap').read_text(encoding='utf-8')
            text=text.replace('/proc/', '$proc_root/').replace('/sys/module/', (root/'modules').as_posix()+'/')
            text=text.replace('/sys/class/net/ap0', (root/'ap0').as_posix())
            text=text.replace('/usr/libexec/cm2012-ipv6.uc', (root/'ipv6.uc').as_posix())
            functions=root/'functions.sh';functions.write_text(text,encoding='utf-8',newline='\n')
            result=subprocess.run([shell,str(ROOT/'tests/fixtures/cm2012-ap-stop.sh'),functions.as_posix(),
                                   proc.as_posix(),(root/'trace').as_posix()],capture_output=True,timeout=25,
                                  env={**os.environ,'CM_PROCESS_FIXTURE':(ROOT/'tests/fixtures/cm2012-runtime.cjs').as_posix()})
            self.assertEqual(result.returncode,0,result.stdout+result.stderr)
            self.assertIn(b'CM_AP_OWNED_STOP_OK',result.stdout)

    def test_wifi_cleanup_stops_children_before_remote_teardown(self):
        shell=shutil.which('sh')
        if not shell:self.skipTest('POSIX sh unavailable')
        source=(ROOT/'configs/templates/cm2012-wifi').read_text(encoding='utf-8')
        cleanup='cleanup() {'+source.split('cleanup() {',1)[1].split('\nstart_ap()',1)[0]
        cleanup=cleanup.replace('[ ! -x /usr/libexec/cm2012-remote ] || /usr/libexec/cm2012-remote suspend || true',
                                'remote_suspend || true')
        with tempfile.TemporaryDirectory() as folder:
            script=Path(folder)/'cleanup.sh'
            script.write_text(cleanup+'''
state=$1
host_pid=11;sta_pid=12;ipv6_active=wwan6
ipv6_stop() { echo gate; }
remote_suspend() { echo remote; }
kill() { echo "kill ${2:-$1}"; }
ubus() { :; }
wait() { :; }
cleanup
''',encoding='utf-8',newline='\n')
            result=subprocess.run([shell,script.as_posix(),folder],capture_output=True,text=True,timeout=10)
            self.assertEqual(result.returncode,0,result.stderr)
            lines=result.stdout.splitlines()
            self.assertLess(lines.index('gate'),lines.index('kill 11'))
            self.assertLess(lines.index('kill 11'),lines.index('remote'))
            self.assertLess(lines.index('kill 12'),lines.index('remote'))

    def test_ipv6_activates_only_for_the_ready_owned_parent_with_a_firewall_gate(self):
        shell = shutil.which('sh')
        if not shell:
            self.skipTest('POSIX sh unavailable')
        source = (ROOT/'configs/templates/cm2012-wifi').read_text(encoding='utf-8')
        functions = source.partition('\n# IPv6 uplink lifecycle\n')[2].partition('\nhost_pid=')[0]
        script = '''
set -e
state=$1
uplink=wifi
eth_role=lan
ipv6_mode=uplink
ipv6_active=''
gate=1
owner=1
result=true
uci() {
 case "$3" in
  network.wwan6.cm2012_ipv6) [ "$owner" = 1 ] && echo 1;;
  network.wwan6.proto) echo dhcpv6;;
  network.wwan6.device) echo @wwan;;
  network.wwan6.auto|network.wwan6.delegate) echo 0;;
  *) return 1;;
 esac
}
ubus() {
 case "$*" in
  *'network.interface.wwan status') printf '{"up":%s,"l3_device":"wlan0"}' "$result";;
  *'network.interface.wwan6 status') [ -f "$state/child" ] && printf '{"autostart":true}' || printf '{"autostart":false}';;
  *'network.interface.wwan6 up'|*'network.interface.wwan6 down')
   printf '%s\\n' "$4 $5" >>"$state/calls"
   if [ "$5" = up ]; then touch "$state/child"; else rm -f "$state/child"; fi;;
  *) return 1;;
 esac
}
jsonfilter() { case "$4" in
 '@.up') printf '%s' "$result";;
 '@.autostart') case "$2" in *'true'*) echo true;; *) echo false;; esac;;
 *) printf 'wlan0';;
esac; }
ip6tables() {
 case "$*" in
  *'-C INPUT'*'!fw3:'*) [ "$gate" = 1 ];;
  *'-C FORWARD -i br-lan -o wlan0'*) [ -f "$state/guard" ];;
  *'-I FORWARD -i br-lan -o wlan0'*) touch "$state/guard"; echo 'block br-lan wlan0' >>"$state/calls";;
  *'-D FORWARD -i br-lan -o wlan0'*) rm "$state/guard";;
  *'-C INPUT -i wlan0 -p tcp'*) [ -f "$state/input-tcp" ];;
  *'-I INPUT -i wlan0 -p tcp'*) touch "$state/input-tcp"; echo 'block wan tcp' >>"$state/calls";;
  *'-D INPUT -i wlan0 -p tcp'*) rm "$state/input-tcp";;
  *'-C INPUT -i wlan0 -p udp'*) [ -f "$state/input-udp" ];;
  *'-I INPUT -i wlan0 -p udp ! --dport 546'*) touch "$state/input-udp"; echo 'block wan udp' >>"$state/calls";;
  *'-D INPUT -i wlan0 -p udp'*) rm "$state/input-udp";;
  *) return 1;;
 esac
}
ip() {
 if [ -e "$state/live-address" ]; then echo '2: wlan0    inet6 2001:db8::2/64 scope global'; fi
}
'''+functions+'''
gate=0
ipv6_sync
[ ! -f "$state/calls" ]
gate=1
ipv6_sync
ipv6_sync
rm "$state/child"
ipv6_sync
result=false
touch "$state/live-address"
ipv6_sync
[ -f "$state/input-tcp" ] && [ -f "$state/input-udp" ] && [ -f "$state/guard" ] || exit 9
rm "$state/live-address"
ipv6_sync
[ ! -f "$state/input-tcp" ] && [ ! -f "$state/input-udp" ] && [ ! -f "$state/guard" ] || exit 9
result=true
owner=0
ipv6_sync
cat "$state/calls"
'''
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            path = root/'test.sh'
            path.write_text(script, encoding='utf-8', newline='\n')
            result = subprocess.run([shell, str(path), folder], capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.splitlines(), [b'block br-lan wlan0', b'block wan tcp', b'block wan udp',
                b'network.interface.wwan6 up', b'network.interface.wwan6 up', b'network.interface.wwan6 down'])

    def test_rollback_cancels_delayed_service_descendants(self):
        if os.name == 'nt':
            self.skipTest('Linux process sessions unavailable; run fixture natively on box')
        self.assertIsNotNone(shutil.which('setsid'), 'setsid is required on Linux CI')
        functions=(ROOT/'configs/templates/cm2012-network').read_text(encoding='utf-8').split('\ncase ',1)[0]
        for name in ('dash','bash'):
            with self.subTest(shell=name):
                shell=shutil.which(name)
                self.assertIsNotNone(shell, name+' is required on Linux CI')
                with tempfile.TemporaryDirectory() as folder:
                    root=Path(folder);source=root/'functions.sh';source.write_text(functions,encoding='utf-8',newline='\n')
                    result=subprocess.run([shell,str(ROOT/'tests/fixtures/cm2012-checker.sh'),source.as_posix(),root.as_posix(),shell],capture_output=True,timeout=20)
                    self.assertEqual(result.returncode,0,result.stdout+result.stderr)
                    self.assertIn(b'CHECKER_DESCENDANTS_CANCELLED',result.stdout)

    def test_checker_fixture_rejects_failed_session_start(self):
        if os.name == 'nt': self.skipTest('Linux process sessions unavailable')
        shell=shutil.which('dash');self.assertIsNotNone(shell)
        self.assertIsNotNone(shutil.which('setsid'))
        functions=(ROOT/'configs/templates/cm2012-network').read_text(encoding='utf-8').split('\ncase ',1)[0]
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);source=root/'functions.sh';source.write_text(functions,encoding='utf-8',newline='\n')
            failed=root/'failed-shell';failed.write_text('#!/bin/sh\nexit 23\n',newline='\n');failed.chmod(0o700)
            result=subprocess.run([shell,str(ROOT/'tests/fixtures/cm2012-checker.sh'),source.as_posix(),root.as_posix(),failed.as_posix()],capture_output=True,timeout=10)
            self.assertNotEqual(result.returncode,0,result.stdout+result.stderr)
            self.assertNotIn(b'CHECKER_DESCENDANTS_CANCELLED',result.stdout)
            self.assertIn(b'checker exited before child handshake',result.stderr)

    def test_journal_failures_never_report_success(self):
        shell=shutil.which('sh')
        if not shell: self.skipTest('POSIX sh unavailable')
        functions=(ROOT/'configs/templates/cm2012-network').read_text(encoding='utf-8').split('\ncase ',1)[0]
        cases=[('prepare token','sync'),('snapshot','cp'),('snapshot','sync'),('decide rollback','touch')]
        for action,failure in cases:
            with self.subTest(action=action,failure=failure), tempfile.TemporaryDirectory() as folder:
                root=Path(folder);config=root/'config';config.mkdir();journal=root/'journal';state=root/'state';state.mkdir()
                for name in ('cm2012','network','dhcp','firewall'): (config/name).write_text('original')
                if action!='prepare token':
                    journal.mkdir();(journal/'prepared').touch()
                script=root/'test.sh'
                script.write_text(functions+f'\nconfig_dir=$1; journal=$2; state=$3\n{failure}() {{ return 1; }}\nif {action}; then echo FALSE_SUCCESS; exit 8; fi\n[ -d "$journal" ]\n',encoding='utf-8',newline='\n')
                result=subprocess.run([shell,script.as_posix(),config.as_posix(),journal.as_posix(),state.as_posix()],capture_output=True,timeout=15)
                self.assertEqual(result.returncode,0,result.stdout+result.stderr)

    def test_readiness_rejects_unreadable_uci(self):
        shell=shutil.which('sh')
        if not shell: self.skipTest('POSIX sh unavailable')
        functions=(ROOT/'configs/templates/cm2012-network').read_text(encoding='utf-8').split('\ncase ',1)[0]
        functions=functions.replace('/sbin/fw3 print','true')
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);(root/'ready').write_text('generation');script=root/'test.sh'
            script.write_text(functions+'''
state=$1
uci() { return 1; }
ubus() { echo '{"up": true}'; }
pidof() { return 0; }
if ready; then echo FALSE_READY; exit 8; fi
''',encoding='utf-8',newline='\n')
            result=subprocess.run([shell,script.as_posix(),root.as_posix()],capture_output=True,timeout=10)
            self.assertEqual(result.returncode,0,result.stdout+result.stderr)

    def test_readiness_keeps_legacy_wan_default_when_eth_role_is_absent(self):
        shell = shutil.which('sh')
        if not shell:
            self.skipTest('POSIX sh unavailable')
        functions = (ROOT / 'configs/templates/cm2012-network').read_text(encoding='utf-8').split('\ncase ', 1)[0]
        functions = functions.replace('/sbin/fw3 print', 'true')
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'ready').write_text('generation')
            script = root / 'test.sh'
            script.write_text(functions + '''
state=$1
uci() {
 case "$*" in
  '-q show cm2012') return 0;;
  '-q get cm2012.settings.eth_role') return 1;;
  '-q get cm2012.ap.enabled') echo 0;;
  '-q get cm2012.settings.uplink') echo ethernet;;
  *) return 1;;
 esac
}
pidof() { return 0; }
ready
''', encoding='utf-8', newline='\n')
            result = subprocess.run([shell, script.as_posix(), root.as_posix()], capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_failed_restore_keeps_journal_and_blocks_recovery(self):
        shell=shutil.which('sh')
        if not shell: self.skipTest('POSIX sh unavailable')
        functions=(ROOT/'configs/templates/cm2012-network').read_text(encoding='utf-8').split('\ncase ',1)[0]
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);config=root/'config';config.mkdir();journal=root/'journal'
            state=root/'state';state.mkdir()
            for failure in ('ucode', 'cp', 'mv'):
                with self.subTest(failure=failure):
                    journal.mkdir(exist_ok=True);(journal/'prepared').touch()
                    for name in ('cm2012','network','dhcp','firewall'):
                        (config/name).write_text('changed');(journal/name).write_text('original')
                    applied=journal/'applied';applied.mkdir(exist_ok=True)
                    if failure=='ucode': (applied/'complete').touch()
                    elif (applied/'complete').exists(): (applied/'complete').unlink()
                    script=root/'test.sh'
                    script.write_text(functions+'''
config_dir=$1; journal=$2; state=$3
'''+failure+'''() { return 1; }
if recover; then echo FAILED_RECOVERY_ACCEPTED; exit 8; fi
[ -f "$journal/prepared" ]
''',encoding='utf-8',newline='\n')
                    result=subprocess.run([shell,script.as_posix(),config.as_posix(),journal.as_posix(),state.as_posix()],capture_output=True,timeout=15)
                    self.assertEqual(result.returncode,0,result.stdout+result.stderr)

    def test_bridge_netlink_filter_preserves_other_attributes(self):
        cc=shutil.which('cc') or shutil.which('clang')
        zig=ROOT/'local/toolchain/zig-windows-x86_64-0.13.0/zig.exe'
        if not cc and not zig.exists():
            self.skipTest('C compiler unavailable; native device fixture remains required')
        compiler=[cc] if cc else [str(zig),'cc']
        with tempfile.TemporaryDirectory() as folder:
            binary=Path(folder)/('filter.exe' if os.name=='nt' else 'filter')
            env=os.environ.copy()
            if not cc:
                env['ZIG_GLOBAL_CACHE_DIR']=str(ROOT/'local/zig-global-cache')
                env['ZIG_LOCAL_CACHE_DIR']=str(ROOT/'local/zig-local-cache')
            result=subprocess.run(compiler+['-Os',str(ROOT/'tools/cm2012/netlink_compat.c'),
                str(ROOT/'tests/fixtures/netlink_compat.c'),'-o',str(binary)],env=env,capture_output=True,timeout=90)
            self.assertEqual(result.returncode,0,result.stderr)
            result=subprocess.run([str(binary)],capture_output=True,timeout=10)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertIn(b'NETLINK_BRIDGE_COMPAT_OK',result.stdout)

    def test_rollback_decision_prevents_late_confirmation(self):
        shell=shutil.which('sh')
        if not shell: self.skipTest('POSIX sh unavailable')
        functions=(ROOT/'configs/templates/cm2012-network').read_text(encoding='utf-8').split('\ncase ',1)[0]
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);journal=root/'journal';journal.mkdir();state=root/'state';state.mkdir()
            (journal/'token').write_text('token');(journal/'prepared').touch()
            script=root/'test.sh'
            script.write_text(functions+'''
journal=$1; state=$2
decide rollback
if decide confirm token; then exit 8; fi
[ ! -f "$journal/confirmed" ]
[ -f "$journal/rolling-back" ]
rm "$journal/rolling-back"
mkdir "$journal/decision.lock"
(sleep .2; rmdir "$journal/decision.lock") &
wait_decision rollback
[ -f "$journal/rolling-back" ]
''',encoding='utf-8',newline='\n')
            result=subprocess.run([shell,script.as_posix(),journal.as_posix(),state.as_posix()],capture_output=True,timeout=15)
            self.assertEqual(result.returncode,0,result.stderr)

    def test_ap_off_does_not_disable_wired_lan(self):
        shell = shutil.which('sh')
        if not shell:
            self.skipTest('POSIX sh unavailable')
        source = (ROOT / 'configs/templates/cm2012-wifi').read_text(encoding='utf-8')
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder); state = root / 'state'; state.mkdir()
            calls = root / 'calls'
            library = root / 'functions'
            library.write_text('''
config_load() { :; }
config_get() {
 case "$1" in
 ssid) ssid=public;; key) key=secret123;; enabled) enabled=0;;
 uplink) uplink=wifi;; eth_role) eth_role=lan;; channel) channel=153;;
 country) country=CN;; upstream) upstream=upstream;; esac
}
''', encoding='utf-8', newline='\n')
            config = root / 'config'; config.write_text('fixture')
            empty = root / 'empty.sh'; empty.write_text('#!/bin/sh\nexit 0\n', newline='\n')
            control = root / 'control.sh'
            control.write_text('#!/bin/sh\necho wpa_state=COMPLETED\necho freq=5745\n', newline='\n')
            record = root / 'record.sh'
            record.write_text('#!/bin/sh\necho "$0 $*" >> "' + calls.as_posix() + '"\n', newline='\n')
            script = source.replace('. /lib/functions.sh', '. "'+library.as_posix()+'"')
            script = script.replace('state=/tmp/cm2012-wifi','state="'+state.as_posix()+'"')
            script = script.replace('/etc/config/cm2012','"'+config.as_posix()+'"')
            script = script.replace('/usr/libexec/cm2012-wpa-control','sh "'+control.as_posix()+'"')
            script = script.replace('/usr/sbin/wpa_supplicant','sh "'+empty.as_posix()+'"')
            script = script.replace('ucode /usr/libexec/cm2012-supplicant.uc','true')
            script = script.replace('/etc/init.d/dnsmasq','sh "'+record.as_posix()+'"')
            script = script.replace('ifup ', 'sh "'+record.as_posix()+'" ifup ')
            script = script.replace('ifdown ', 'sh "'+record.as_posix()+'" ifdown ')
            script = script.replace('ubus ', 'sh "'+record.as_posix()+'" ubus ')
            path = root / 'worker.sh'; path.write_text(script,encoding='utf-8',newline='\n')
            subprocess.run([shell,path.as_posix(),'run'],capture_output=True,timeout=10)
            observed = calls.read_text()
            self.assertIn('ifup lan',observed)
            self.assertNotIn('ifdown lan',observed)
            self.assertIn('network.interface.wwan add_device',observed)

    def test_native_ipv6_direct_lifecycle(self):
        shell = shutil.which('sh')
        if not shell:
            self.skipTest('POSIX sh unavailable')
        text = (ROOT/'configs/templates/cm2012-wifi').read_text(encoding='utf-8')
        functions = text.split('# IPv6 uplink lifecycle\n', 1)[1].split('\nhost_pid=', 1)[0]
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            script = root/'functions.sh'
            script.write_text(functions, encoding='utf-8', newline='\n')
            result = subprocess.run([shell, str(ROOT/'tests/fixtures/cm2012-ipv6-lifecycle.sh'),
                                     script.as_posix(), (root/'state').as_posix()],
                                    capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn(b'DIRECT_LIFECYCLE_OK', result.stdout)

    def test_native_ipv6_coordinator_contract(self):
        node = shutil.which('node')
        if not node:
            self.skipTest('Node.js unavailable')
        result = subprocess.run([node, str(ROOT/'tests/fixtures/cm2012-ipv6.cjs')],
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('IPV6_COORDINATOR_CASES', result.stdout)

    def test_network_validation_and_configuration(self):
        node = shutil.which('node')
        if not node:
            self.skipTest('Node.js unavailable')
        result = subprocess.run([node, str(ROOT / 'tests/fixtures/cm2012-network.cjs')],
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('NETWORK_VALIDATION_AND_RENDERING_OK', result.stdout)

    def test_native_ipv6_adapter_recovery_and_readiness(self):
        result = subprocess.run([shutil.which('node'), str(ROOT/'tests/fixtures/cm2012-ipv6-native.cjs')],
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('NATIVE_FORWARDING_READINESS_OK', result.stdout)

    def test_firewall_holds_the_ipv6_barrier_through_fw3(self):
        shell = shutil.which('sh')
        if not shell:
            self.skipTest('POSIX sh unavailable; run natively on box')
        text = (ROOT/'configs/templates/firewall').read_text(encoding='utf-8')
        text = text.replace('/tmp/cm2012-wifi', '$state').replace('/sbin/fw3', 'fw3')
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            functions = root/'firewall.sh'
            functions.write_text(text, encoding='utf-8', newline='\n')
            result = subprocess.run([shell, str(ROOT/'tests/fixtures/cm2012-firewall.sh'),
                                     functions.as_posix(), (root/'state').as_posix()], capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn(b'FIREWALL_BARRIER_OK', result.stdout)

    def test_journal_recovers_all_configs_but_preserves_confirmed_changes(self):
        shell = shutil.which('sh')
        if not shell:
            self.skipTest('POSIX sh unavailable')
        source_path = ROOT / 'configs/templates/cm2012-network'
        self.assertTrue(source_path.exists(), 'persistent transaction helper required')
        source = source_path.read_text(encoding='utf-8')
        functions = source.split('\ncase ', 1)[0]
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            config = root / 'config'; config.mkdir()
            journal = root / 'journal'; state = root / 'state'; state.mkdir()
            original = {}
            for name in ('cm2012', 'network', 'dhcp', 'firewall'):
                original[name] = f'original {name}\n'
                (config / name).write_text(original[name])
            script = root / 'test.sh'
            script.write_text(functions + '''
config_dir=$1; journal=$2; state=$3
prepare test-token
for name in cm2012 network dhcp firewall; do echo changed > "$config_dir/$name"; done
recover
''', encoding='utf-8', newline='\n')
            command = [shell, script.as_posix(), config.as_posix(), journal.as_posix(), state.as_posix()]
            result = subprocess.run(command, capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            for name, text in original.items():
                self.assertEqual((config / name).read_text(), text)
            self.assertFalse(journal.exists())
            script.write_text(functions + '''
config_dir=$1; journal=$2; state=$3
prepare test-token
echo stable > "$config_dir/network"
touch "$journal/confirmed"
recover
''', encoding='utf-8', newline='\n')
            result = subprocess.run(command, capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((config / 'network').read_text(), 'stable\n')
            self.assertFalse(journal.exists())

    def test_incomplete_backup_and_second_transaction_cannot_damage_configs(self):
        shell = shutil.which('sh')
        if not shell:
            self.skipTest('POSIX sh unavailable')
        path = ROOT / 'configs/templates/cm2012-network'
        functions = path.read_text(encoding='utf-8').split('\ncase ',1)[0]
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder); config=root/'config'; config.mkdir(); state=root/'state'; state.mkdir()
            journal=root/'journal'
            for name in ('cm2012','network','dhcp'):
                (config/name).write_text('original')
            script=root/'probe.sh'
            script.write_text(functions+'''
config_dir=$1; journal=$2; state=$3
if prepare token; then exit 9; fi
[ ! -d "$journal" ]
echo original > "$config_dir/firewall"
prepare first-token
if prepare second-token; then exit 8; fi
[ "$(cat "$journal/token")" = first-token ]
recover
''',encoding='utf-8',newline='\n')
            result=subprocess.run([shell,script.as_posix(),config.as_posix(),journal.as_posix(),state.as_posix()],capture_output=True,timeout=15)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual((config/'network').read_text(),'original')


if __name__ == '__main__':
    unittest.main()
