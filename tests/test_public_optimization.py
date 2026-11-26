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
test -f "$state/remote.pending"
''')

    def test_network_rebuild_defers_firewall_callback_and_uses_start(self):
        source = (ROOT/'configs/templates/cm2012-network').read_text(encoding='utf-8').split('\ncase ',1)[0]
        for name in ('cm2012-ap', 'firewall', 'dnsmasq'):
            source = source.replace('/etc/init.d/'+name, name.replace('-','_'))
        source = source.replace('[ ! -x /usr/libexec/cm2012-remote ] || /usr/libexec/cm2012-remote suspend', 'remote_suspend')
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
