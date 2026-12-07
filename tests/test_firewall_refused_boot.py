# SPDX-License-Identifier: EPL-2.0
"""A boot whose site firewall rules could not be restored is left open and says why (user decision of 2026-12-08,
replacing the closed fallback of 2026-12-07)."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('kura_firewall_boot_refused', ROOT / 'distrib/src/main/resources/scripts/kura_firewall_boot.py')
boot = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(boot)


class RefusalRecordTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='kura-refused-')
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.enterContext(patch.object(boot, 'STATE', self.base / 'boot-restore'))
        self.enterContext(patch.object(boot, 'boot_id', lambda: '0f0f0f0f-1111-2222-3333-444444444444'))
        self.enterContext(patch.object(boot.subprocess, 'run', lambda *a, **k: None))
        self.enterContext(patch.object(boot.shutil, 'which', lambda name, path=None: '/sbin/' + name))

    def test_the_refusal_is_recorded_with_its_reason_and_the_kernel_is_left_alone(self):
        calls = []
        with patch.object(boot.subprocess, 'run', lambda *a, **k: calls.append(a)):
            record = boot.record_refusal('Original firewall publication is pending', 'networking')
        self.assertEqual(calls, [])                                      # nothing is applied, nothing is flushed
        target = self.base / 'boot-restore' / boot.REFUSED
        self.assertEqual(json.loads(target.read_text()), record)
        self.assertEqual((record['schema'], record['reason'], record['profile'], record['boot']),
                         (1, 'Original firewall publication is pending', 'networking', '0f0f0f0f-1111-2222-3333-444444444444'))
        self.assertEqual(record['root'], [os.stat('/').st_dev, os.stat('/').st_ino])
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        self.assertEqual([p.name for p in target.parent.iterdir()], [boot.REFUSED])          # no temporary file is left
        again = boot.record_refusal('another reason', 'networking')
        self.assertEqual(json.loads(target.read_text()), again)
        self.assertEqual([p.name for p in target.parent.iterdir()], [boot.REFUSED])          # replaced, not appended

    def test_a_new_refusal_replaces_the_old_record(self):
        boot.record_refusal('first', 'networking')
        boot.record_refusal('second', 'networking')
        self.assertEqual(json.loads((self.base / 'boot-restore' / boot.REFUSED).read_text())['reason'], 'second')

    def test_the_record_is_read_back_only_when_it_is_a_root_owned_private_file(self):
        self.assertIsNone(boot.refused_record(None))
        boot.record_refusal('x', 'networking')
        directory = os.open(self.base / 'boot-restore', os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, directory)
        real_fstat = os.fstat

        def root_owned(fd):                                     # a developer machine cannot create Root-owned files
            info = real_fstat(fd)
            return os.stat_result((info.st_mode, info.st_ino, info.st_dev, info.st_nlink, 0, 0, info.st_size,
                                   info.st_atime, info.st_mtime, info.st_ctime))
        with patch.object(os, 'fstat', root_owned):
            self.assertEqual(boot.refused_record(directory)['reason'], 'x')
            (self.base / 'boot-restore' / boot.REFUSED).chmod(0o644)
            with self.assertRaises(ValueError):
                boot.refused_record(directory)


class RefusedBootTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='kura-refused-main-')
        self.addCleanup(self.temp.cleanup)
        self.enterContext(patch.object(boot, 'STATE', Path(self.temp.name) / 'boot-restore'))
        self.enterContext(patch.object(boot, 'FORWARDING', ()))
        self.enterContext(patch.object(boot.subprocess, 'run', lambda *a, **k: self.fail('the kernel must not be touched')))
        self.enterContext(patch.object(boot, 'dpkg_idle', lambda: __import__('contextlib').nullcontext()))
        self.enterContext(patch.object(boot.os, 'geteuid', lambda: 0))
        self.enterContext(patch.object(boot, 'boot_id', lambda: '0f0f0f0f-1111-2222-3333-444444444444'))

    def test_a_refused_restore_leaves_the_gateway_open_and_records_why(self):
        for profile in ('networking', 'firewall-only'):
            with self.subTest(profile=profile), patch.object(boot.sys, 'argv', ['kura_firewall_boot.py', profile]), \
                    patch.object(boot, 'restore', side_effect=ValueError('Original firewall publication is pending')), \
                    contextlib.redirect_stderr(io.StringIO()) as err:
                with self.assertRaises(SystemExit) as stopped:
                    boot.main()
            self.assertEqual(stopped.exception.code, 1)
            text = err.getvalue()
            self.assertIn('Cannot restore site firewall rules: Original firewall publication is pending', text)
            self.assertIn('the gateway is left open (nothing is filtered, nothing is blocked) and the refusal is recorded', text)
            self.assertNotIn('Closed', text)
            record = json.loads((Path(self.temp.name) / 'boot-restore' / boot.REFUSED).read_text())
            self.assertEqual((record['reason'], record['profile']), ('Original firewall publication is pending', profile))

    def test_nothing_is_recorded_when_the_agent_owns_the_firewall_or_the_call_is_a_read(self):
        with patch.object(boot.sys, 'argv', ['kura_firewall_boot.py', 'networking']), \
                patch.object(boot, 'restore', side_effect=ValueError('x')), \
                patch.object(boot, 'agent_owns_firewall', lambda: True), \
                patch.object(boot, 'record_refusal') as record, contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                boot.main()
        record.assert_not_called()
        with patch.object(boot.sys, 'argv', ['kura_firewall_boot.py', 'shared-model']), \
                patch.object(boot, 'restore', side_effect=ValueError('x')), \
                patch.object(boot, 'record_refusal') as record, contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                boot.main()
        record.assert_not_called()

    def test_a_call_that_cannot_take_the_package_lock_records_nothing(self):
        import contextlib

        @contextlib.contextmanager
        def busy():
            raise ValueError('Debian package maintenance is in progress')
            yield
        with patch.object(boot.sys, 'argv', ['kura_firewall_boot.py', 'networking']), \
                patch.object(boot, 'dpkg_idle', busy), patch.object(boot, 'restore') as restore, \
                patch.object(boot, 'record_refusal') as record, contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                boot.main()
        restore.assert_not_called()
        record.assert_not_called()

    def test_a_refusal_that_cannot_be_recorded_is_reported_and_the_unit_still_fails(self):
        with patch.object(boot.sys, 'argv', ['kura_firewall_boot.py', 'networking']), \
                patch.object(boot, 'restore', side_effect=ValueError('x')), \
                patch.object(boot, 'record_refusal', side_effect=OSError('read-only filesystem')), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            with self.assertRaises(SystemExit) as stopped:
                boot.main()
        self.assertEqual(stopped.exception.code, 1)
        self.assertIn('The refusal could not be recorded: read-only filesystem', err.getvalue())


if __name__ == '__main__':
    unittest.main()
