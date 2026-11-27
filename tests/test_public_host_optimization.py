"""Host-only archive, snapshot lifetime, and RAM import regressions."""
import asyncio
import hashlib
import importlib
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))


class NormalizeEntriesTests(unittest.TestCase):
    def normalizer(self):
        from cm2012 import archives
        self.assertTrue(callable(getattr(archives, 'normalize_entries', None)),
                        'entry normalization must be available without a tar roundtrip')
        return archives.normalize_entries

    def test_normalization_preserves_metadata_and_matches_legacy_codec(self):
        from cm2012.archives import Entry, read_tar_bytes, tar_bytes
        entries = {
            './usr//bin/tool': Entry(stat.S_IFREG | 0o6755, b'ELF', 81, 101, 9, 9),
            'usr/': Entry(stat.S_IFDIR | 0o2750, b'discarded', 12, 13, 7, 8),
            'usr/bin/root-link': Entry(stat.S_IFLNK | 0o777, b'/bin/busybox', 81, 101),
            'usr/bin/local-link': Entry(stat.S_IFLNK | 0o777, b'../../bin/busybox'),
            'dev/console': Entry(stat.S_IFCHR | 0o600, b'discarded', 1, 2, 5, 1),
            'dev/disk': Entry(stat.S_IFBLK | 0o660, b'', 3, 4, 8, 0),
            '.': Entry(stat.S_IFDIR | 0o700),
            'plain': Entry(0o644, b'plain'),
        }
        expected = {
            'usr/bin/tool': Entry(stat.S_IFREG | 0o6755, b'ELF', 81, 101),
            'usr': Entry(stat.S_IFDIR | 0o2750, b'', 12, 13),
            'usr/bin': Entry(stat.S_IFDIR | 0o755),
            'usr/bin/root-link': Entry(stat.S_IFLNK | 0o777, b'/bin/busybox', 81, 101),
            'usr/bin/local-link': Entry(stat.S_IFLNK | 0o777, b'../../bin/busybox'),
            'dev': Entry(stat.S_IFDIR | 0o755),
            'dev/console': Entry(stat.S_IFCHR | 0o600, b'', 1, 2, 5, 1),
            'dev/disk': Entry(stat.S_IFBLK | 0o660, b'', 3, 4, 8, 0),
            'plain': Entry(stat.S_IFREG | 0o644, b'plain'),
        }
        legacy = read_tar_bytes(tar_bytes(entries))
        self.assertEqual(legacy, expected)
        normalize = self.normalizer()
        with patch('cm2012.archives.tarfile.open', side_effect=AssertionError('tar codec used')):
            actual = normalize(entries)
        self.assertEqual(actual, expected)
        self.assertEqual(entries['usr/'].data, b'discarded')

    def test_normalization_rejects_aliases_unsafe_links_and_non_directory_parents(self):
        from cm2012.archives import Entry
        normalize = self.normalizer()
        regular = Entry(stat.S_IFREG | 0o644, b'x')
        for entries in (
            {'bin/tool': regular, './bin//tool': regular},
            {'../outside': regular},
            {'bin/link': Entry(stat.S_IFLNK | 0o777, b'../../outside')},
            {'bin/link': Entry(stat.S_IFLNK | 0o777, b'bad\\link')},
            {'bin': regular, 'bin/tool': regular},
            {'bin': Entry(stat.S_IFLNK | 0o777, b'/usr/bin'), 'bin/tool': regular},
        ):
            with self.subTest(entries=entries), self.assertRaises(ValueError):
                normalize(entries)

    def test_root_builders_normalize_without_encoding_the_result(self):
        from cm2012 import rootfs
        from cm2012.archives import Entry, tar_bytes
        official = tar_bytes({'etc/shadow': Entry(stat.S_IFREG | 0o600, b'root:old:0:0:0:0:0:0:0\n')})
        config = {'root_hash': 'fixture'}
        with tempfile.TemporaryDirectory() as directory:
            resource = Path(directory) / 'root.tar.gz'
            resource.write_bytes(official)
            binary = Path(directory) / 'ubusd'
            binary.write_bytes(b'ELF')
            with (patch.object(rootfs, 'tar_bytes', create=True,
                               side_effect=AssertionError('root builder encoded its result')),
                  patch.object(rootfs, 'read_lock', return_value={'openwrt-rootfs': {}}),
                  patch.object(rootfs, 'verify_resource', return_value=resource),
                  patch.object(rootfs, 'MODULES', ()), patch.object(rootfs, 'validate_support'),
                  patch('cm2012.runtime.configuration', return_value={}),
                  patch('cm2012.runtime.runtime_files', return_value={})):
                seed = rootfs.make_seed(ROOT, {'support': tar_bytes({})}, config)
                overlay = rootfs.make_overlay(ROOT, config, {'ubusd': binary})
        self.assertEqual(seed['etc/shadow'].data, b'root:fixture:0:0:99999:7:::\n')
        self.assertEqual(seed['etc'].mode, stat.S_IFDIR | 0o755)
        self.assertEqual(overlay, {'sbin': Entry(stat.S_IFDIR | 0o755),
                                  'sbin/ubusd': Entry(stat.S_IFREG | 0o755, b'ELF')})


class SnapshotLifetimeTests(unittest.TestCase):
    def test_snapshot_never_requests_existing_preserved_configuration_contents(self):
        from cm2012 import remote_update
        from cm2012.archives import Entry,tar_bytes,read_tar_bytes
        job='/tmp/cm2012-build-'+'a'*12
        uploads={}
        presence=b'etc/config/cm2012\n'
        class Transport:
            def __enter__(self):return self
            def __exit__(self,*args):return False
            def command(self,*args):return ''
            def upload(self,helper,target,data):uploads[target]=data
            def run(self,*args,**kwargs):
                entries={'usr/bin/tool':Entry(stat.S_IFREG|0o755,b'old')}
                if presence is not None:entries[job.lstrip('/')+'/preserved-configs']=Entry(stat.S_IFREG|0o600,presence)
                return tar_bytes(entries)
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);image=root/'rootfs.tar.gz';output=root/'update.tar.gz'
            image.write_bytes(tar_bytes({'usr/bin/tool':Entry(stat.S_IFREG|0o755,b'new'),
                'etc/config/cm2012':Entry(stat.S_IFREG|0o600,b'synthetic defaults')}))
            with patch('cm2012.ssh_link.SSHLink',return_value=Transport()), \
                 patch.object(remote_update.uuid,'uuid4',return_value=SimpleNamespace(hex='a'*32)):
                remote_update.snapshot_update(ROOT,image,'fixture',output)
            self.assertEqual(uploads[job+'/paths'],b'usr/bin/tool\n')
            self.assertEqual(uploads[job+'/preserve-paths'],b'etc/config/cm2012\n')
            self.assertNotIn('payload/etc/config/cm2012',read_tar_bytes(output.read_bytes()))
            original=output.read_bytes()
            for presence in (None,b'etc/config/unknown\n',b'etc/config/cm2012\netc/config/cm2012\n'):
                with self.subTest(presence=presence),patch('cm2012.ssh_link.SSHLink',return_value=Transport()), \
                     patch.object(remote_update.uuid,'uuid4',return_value=SimpleNamespace(hex='a'*32)):
                    with self.assertRaises(RuntimeError):remote_update.snapshot_update(ROOT,image,'fixture',output)
                    self.assertEqual(output.read_bytes(),original)
            presence=b''
            with patch('cm2012.ssh_link.SSHLink',return_value=Transport()), \
                 patch.object(remote_update.uuid,'uuid4',return_value=SimpleNamespace(hex='a'*32)):
                remote_update.snapshot_update(ROOT,image,'fixture',output)
            self.assertEqual(read_tar_bytes(output.read_bytes())['payload/etc/config/cm2012'].data,b'synthetic defaults')

    def exercise(self, stage=None):
        from cm2012 import remote_update
        from cm2012.archives import Entry, read_tar_bytes, tar_bytes
        events = []
        job = '/tmp/cm2012-build-0123456789ab'
        before = tar_bytes({'usr/bin/tool': Entry(stat.S_IFREG | 0o755, b'old')})
        class Transport:
            active = False
            retained = False
            def __enter__(self):
                self.active = True
                events.append('enter')
                if stage == 'connect': raise OSError('connection failed')
                return self
            def __exit__(self, *args):
                self.active = False
                events.append('exit')
            def command(inner, command, timeout=60):
                self.assertTrue(inner.active)
                if 'mkdir -m 700' in command:
                    inner.retained = True
                    if stage == 'create': raise OSError('create failed')
                elif command.startswith('rm '):
                    self.assertEqual(command, 'rm -rf -- ' + job)
                    self.assertTrue(output.is_file())
                    self.assertEqual(read_tar_bytes(output.read_bytes())['payload/usr/bin/tool'].data, b'new')
                    events.append('cleanup')
                    if stage == 'cleanup': raise OSError('cleanup failed')
                    inner.retained = False
                elif command.startswith('tar ') and stage == 'tar':
                    raise OSError('tar failed')
                return ''
            def upload(inner, helper, target, data):
                if stage == 'upload': raise OSError('upload failed')
                self.assertEqual(target, job + '/paths')
                self.assertEqual(data, b'usr/bin/tool\n')
            def run(inner, command, timeout=60):
                self.assertTrue(inner.active)
                if stage == 'download': raise OSError('download failed')
                return b'invalid tar' if stage == 'parse' else before
        transport = Transport()
        original_make = remote_update.make_update
        def make(root, old, new):
            self.assertTrue(transport.active, 'SSH lifetime must include bundle generation')
            events.append('make')
            if stage == 'bundle': raise ValueError('bundle failed')
            return original_make(root, old, new)
        original_write = Path.write_bytes
        def write(path, data):
            self.assertTrue(transport.active, 'SSH lifetime must include local output write')
            if stage == 'write': raise OSError('write failed')
            return original_write(path, data)
        with tempfile.TemporaryDirectory() as directory:
            rootfs = Path(directory) / 'rootfs.tar.gz'
            rootfs.write_bytes(tar_bytes({'usr/bin/tool': Entry(stat.S_IFREG | 0o755, b'new')}))
            output = Path(directory) / 'out/update.tar.gz'
            with (patch('cm2012.ssh_link.SSHLink', return_value=transport),
                  patch.object(remote_update.uuid, 'uuid4', return_value=SimpleNamespace(hex='0123456789abcdef')),
                  patch.object(remote_update, 'make_update', side_effect=make),
                  patch.object(Path, 'write_bytes', new=write)):
                if stage:
                    with self.assertRaises(Exception) as raised:
                        remote_update.snapshot_update(ROOT, rootfs, 'fixture', output)
                    # tools/project.py displays str(error), so notes alone hide
                    # the diagnostic path from the normal CLI failure output.
                    diagnostic = str(raised.exception)
                    self.assertIn(job, diagnostic)
                    if stage == 'cleanup': self.assertEqual(events[-2:], ['cleanup', 'exit'])
                    else: self.assertNotIn('cleanup', events)
                    if stage != 'connect': self.assertTrue(transport.retained)
                    if stage == 'cleanup':
                        self.assertIn('清理', diagnostic)
                        self.assertIn(str(output), diagnostic)
                        self.assertTrue(output.is_file())
                else:
                    result = remote_update.snapshot_update(ROOT, rootfs, 'fixture', output)
                    self.assertEqual(result, {'size': output.stat().st_size,
                        'sha256': hashlib.sha256(output.read_bytes()).hexdigest(), 'snapshot_job': job})
                    self.assertEqual(events, ['enter', 'make', 'cleanup', 'exit'])
                    self.assertFalse(transport.retained)

    def test_success_cleans_exact_snapshot_after_local_output(self):
        self.exercise()

    def test_failures_keep_snapshot_and_report_diagnostic_path(self):
        for stage in ('connect', 'create', 'upload', 'tar', 'download', 'parse', 'bundle', 'write', 'cleanup'):
            with self.subTest(stage=stage): self.exercise(stage)


class SerialReadAndImportTests(unittest.TestCase):
    def test_standalone_control_reader_preserves_trailing_serial_bytes_and_bounds(self):
        from cm2012 import serial_link
        self.assertTrue(callable(getattr(serial_link, 'read_until', None)))
        from test_public_serial import Wire
        wire = Wire(b'log\r\nfastboot#next')
        self.assertEqual(serial_link.read_until(wire, b'fastboot#'), b'log\r\nfastboot#')
        self.assertEqual(bytes(wire.data), b'next')
        with self.assertRaises(RuntimeError):
            serial_link.read_until(Wire(b'xxxxx'), b'#', limit=3)
        clock = iter((0, .5, 1.5))
        with patch.object(serial_link.time, 'monotonic', side_effect=lambda: next(clock)):
            with self.assertRaises(TimeoutError): serial_link.read_until(Wire(b''), b'#', timeout=1)

    def test_bootrom_restores_only_its_import_path_on_error_success_and_cancellation(self):
        from cm2012 import ram
        digest = '8f2d25d2bf51cf1426950186e0dd9b9176dd25c92e487b1b9fb3c26e821d8931'
        params = SimpleNamespace(regs=[None, b'DDR'], head=SimpleNamespace(size=0x3000),
                                 aux=SimpleNamespace(size=0x5400), boot=SimpleNamespace(end=0xd9200))
        added = 'unrelated-import-added-during-boot'
        class Reader:
            async def read(self, count): return b'fastboot#'
        class Writer:
            def close(self): pass
        class Device:
            def __init__(self, *args): pass
            async def connect(self, **kwargs): pass
            async def get_chip(self): return SimpleNamespace(chipid=1, sysid=0x37980210)
            async def send_region(self, *args): pass
        class Port:
            def send_break(self, duration): pass
            def write(self, data): return len(data)
        class Link:
            wire = Port()
            def __init__(self, port): pass
            def __enter__(self): return self
            def __exit__(self, *args): pass
        async def connection(*args): return object(), object()
        imports = {'serial': SimpleNamespace(), 'serial_asyncio': SimpleNamespace(connection_for_serial=connection),
            'bootimg': SimpleNamespace(BootParam=SimpleNamespace(parse_v1=lambda image: params),
                                      Memcpy=SimpleNamespace(move=lambda *args: object())),
            'hiloot': SimpleNamespace(Device=Device), 'utils.serial': SimpleNamespace(SerialLogger=lambda sink: sink)}
        for outcome in ('success', 'error', 'cancel'):
            with self.subTest(outcome=outcome), patch.object(sys, 'path', sys.path.copy()):
                original = sys.path.copy()
                def prepare(link):
                    sys.path.append(added)
                    if outcome == 'error': raise ValueError('reset failed')
                    if outcome == 'cancel': raise asyncio.CancelledError()
                with (patch.dict(sys.modules, imports), patch.object(ram, 'patch_bootloader', return_value=b'image'),
                      patch.object(ram, 'sha256', return_value=digest), patch.object(ram, 'Link', Link),
                      patch.object(ram, 'prepare_reset', side_effect=prepare),
                      patch.object(ram.asyncio, 'StreamReader', return_value=Reader()),
                      patch.object(ram.asyncio, 'StreamReaderProtocol'),
                      patch.object(ram.asyncio, 'StreamWriter', return_value=Writer()),
                      patch.object(ram.asyncio, 'sleep')):
                    coroutine = ram.bootrom_console(Path('hiloot-fixture'),
                        {'port': 'fixture', 'profile': {'fastboot_sha256': 'fixture'}}, {'fastboot': b'image'})
                    if outcome == 'success': asyncio.run(coroutine)
                    else:
                        with self.assertRaises(ValueError if outcome == 'error' else asyncio.CancelledError):
                            asyncio.run(coroutine)
                self.assertEqual(sys.path, original + [added])
