# SPDX-License-Identifier: EPL-2.0
"""The Root-authorized disposition of a restore the product refuses to continue by itself
(R342: an interrupted restore record; R374: a history written under another Root scope)."""
import contextlib
import hashlib
import importlib.util
import json
import os
import sys
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'distrib/src/main/resources/scripts'


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


boot = load('kura_firewall_boot_disposition', 'kura_firewall_boot.py')
maintenance = load('kura_firewall_maintenance_disposition', 'kura_firewall_maintenance.py')
REAL_LSTAT = Path.lstat


def lenient_record(fd, name):
    """The production reader insists on Root-owned 0600 files; a developer machine cannot create those. The
    ownership check is not what these tests are about; the content checks stay with the production code."""
    opened = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
    with os.fdopen(opened, 'rb') as stream:
        return stream.read(2 * 1024 * 1024 + 1)


class RootOwnedTree:
    """Directory ownership checks of the production scripts pass for the test tree."""

    def __init__(self, base):
        self.base = base

    def lstat(self, path, *args, **kwargs):
        info = REAL_LSTAT(path, *args, **kwargs)
        parents = set(self.base.parents)
        if path == self.base or str(path).startswith(str(self.base) + '/'):
            return os.stat_result((info.st_mode, info.st_ino, info.st_dev, info.st_nlink, 0, 0, info.st_size,
                                   info.st_atime, info.st_mtime, info.st_ctime))
        if path in parents:
            # /var is a symlink on macOS and a directory on Linux, where the production check runs
            return os.stat_result((0o40755, info.st_ino, info.st_dev, info.st_nlink, 0, 0, info.st_size,
                                   info.st_atime, info.st_mtime, info.st_ctime))
        return info

    def __enter__(self):
        self.patcher = patch.object(Path, 'lstat', lambda path, *a, **k: self.lstat(path, *a, **k))
        self.patcher.start()
        self.records = patch.object(maintenance, 'read_record', lenient_record)
        self.records.start()
        real_fstat = os.fstat

        def root_fstat(fd):
            info = real_fstat(fd)
            return os.stat_result((info.st_mode, info.st_ino, info.st_dev, info.st_nlink, 0, 0, info.st_size,
                                   info.st_atime, info.st_mtime, info.st_ctime))

        self.fstat = patch.object(os, 'fstat', root_fstat)
        self.fstat.start()
        return self

    def __exit__(self, *exc):
        self.patcher.stop()
        self.records.stop()
        self.fstat.stop()


def complete_pair(operation, scope):
    """A schema-1 intent and its result as the worker writes them: UNCHANGED, no wire, no commands."""
    empty = hashlib.sha256(b'').hexdigest()
    intent = {'schema': 1, 'operationId': operation, 'rootScope': scope, 'requestSha256': '0' * 64,
              'wireSha256': empty, 'wire': '', 'commands': 0}
    outcome = {'rootScope': scope, 'operationId': operation, 'requestSha256': '0' * 64, 'wireSha256': empty, 'state': 'UNCHANGED'}
    raw = json.dumps(intent, sort_keys=True, separators=(',', ':')).encode()
    receipt = {'schema': 1, 'intentSha256': hashlib.sha256(raw).hexdigest(), 'outcome': outcome,
               'outcomeSha256': hashlib.sha256(json.dumps(outcome, sort_keys=True, separators=(',', ':')).encode()).hexdigest()}
    return raw, json.dumps(receipt, sort_keys=True, separators=(',', ':')).encode()


class DispositionTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='kura-disposition-')
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.state = self.base / 'boot-restore'
        self.state.mkdir(mode=0o700)
        self.enterContext(patch.object(boot, 'STATE', self.state))
        self.enterContext(patch.object(boot, 'DISPOSITIONS_PATH', self.state / 'dispositions'))
        self.enterContext(patch.object(maintenance, 'STATE', self.state))
        self.enterContext(patch.object(maintenance, 'publication_scope',
                                      lambda info: hashlib.sha256(b'%d:%d' % (info.st_dev, info.st_ino)).hexdigest()))
        self.enterContext(RootOwnedTree(self.base))
        self.enterContext(patch.object(boot.os, 'geteuid', lambda: 0))
        self.enterContext(patch.object(boot, 'boot_id', lambda: '0f0f0f0f-1111-2222-3333-444444444444'))
        # adopt_publication imports the maintenance module by name: it must see this test's patched module
        self.enterContext(patch.dict(sys.modules, {'kura_firewall_maintenance': maintenance}))
        self.enterContext(patch.object(boot, 'dpkg_idle', lambda: contextlib.nullcontext()))

        @contextlib.contextmanager
        def state_lock(required):
            fd = os.open(self.state, os.O_RDONLY | os.O_DIRECTORY)
            try:
                yield fd
            finally:
                os.close(fd)

        self.enterContext(patch.object(boot, 'boot_state', state_lock))

    def pending(self):
        record = {'schema': 1, 'operationId': '48a3c1b2-7d5e-4f60-9a1b-2c3d4e5f6a7b', 'binding': {'boot': 'earlier'}, 'completed': {}, 'issued': 'iptables'}
        (self.state / 'pending.json').write_text(json.dumps(record))
        (self.state / 'pending.json').chmod(0o600)
        return record

    def test_status_reports_both_kinds_of_pending_state(self):
        self.assertEqual(boot.disposition('status'), {'schema': 1, 'boot': '0f0f0f0f-1111-2222-3333-444444444444', 'pendingRestore': None,
                                                     'closedFallback': None, 'pendingPublication': False})
        record = self.pending()
        self.assertEqual(boot.disposition('status')['pendingRestore'], record)

    def test_abandon_keeps_the_record_with_a_receipt_and_frees_the_next_restore(self):
        record = self.pending()
        outcome = boot.disposition('abandon-restore')
        self.assertFalse((self.state / 'pending.json').exists())
        receipts = sorted(p.name for p in (self.state / 'dispositions').iterdir())
        self.assertEqual(len(receipts), 2)
        self.assertTrue(receipts[0].endswith('.json') and receipts[1].endswith('.pending.json'))
        kept = json.loads((self.state / 'dispositions' / receipts[1]).read_text())
        self.assertEqual(kept, record)
        receipt = json.loads((self.state / 'dispositions' / receipts[0]).read_text())
        self.assertEqual((receipt['action'], receipt['pending'], receipt['schema']), ('abandon-restore', record, 1))
        self.assertEqual((self.state / 'dispositions' / receipts[0]).stat().st_mode & 0o777, 0o600)
        self.assertEqual(outcome['receipt'], 'boot-restore/dispositions/' + receipts[0])

    def test_complete_restores_right_away_and_records_the_outcome(self):
        self.pending()
        with patch.object(boot, 'restore', return_value='0 0') as restore:
            outcome = boot.disposition('complete-restore')
        restore.assert_called_once_with('networking')
        self.assertEqual(outcome['restore'], '0 0')
        receipt = json.loads((self.base / outcome['receipt']).read_text())
        self.assertEqual((receipt['action'], receipt['restore']), ('complete-restore', '0 0'))

    def test_nothing_to_dispose_of_is_refused(self):
        with self.assertRaises(ValueError):
            boot.disposition('abandon-restore')

    def test_a_record_that_is_not_a_restore_record_is_refused_and_left_alone(self):
        (self.state / 'pending.json').write_text(json.dumps({'schema': 1, 'operationId': 'not-a-uuid'}))
        (self.state / 'pending.json').chmod(0o600)
        with self.assertRaises(ValueError):
            boot.disposition('abandon-restore')
        self.assertTrue((self.state / 'pending.json').exists())

    def history_under(self, scope):
        """Two complete publications as the worker writes them, under a Root scope that is not the current one."""
        publication = self.base / 'publication'
        publication.mkdir(mode=0o700)
        operations = ('aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee', 'bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee')
        for operation in operations:
            intent, receipt = complete_pair(operation, scope)
            for suffix, data in (('intent', intent), ('result', receipt)):
                (publication / (operation + '.' + suffix)).write_bytes(data)
                (publication / (operation + '.' + suffix)).chmod(0o600)
        return publication, operations

    def test_adopt_publication_verifies_the_history_where_it_was_written_then_archives_it(self):
        publication, operations = self.history_under('f' * 64)
        self.assertTrue(maintenance.pending_publication())
        with patch.object(boot, 'restore', return_value='0 0') as restore:
            outcome = boot.disposition('adopt-publication')
        # the refusal had left the gateway closed: the site rules are put back at once
        restore.assert_called_once_with('networking')
        self.assertEqual((outcome['fromScopes'], outcome['count'], outcome['restore'], outcome['siteRules']),
                         (['f' * 64], 2, '0 0', 'restored now'))
        archive = self.base / outcome['archive']
        self.assertEqual(archive.parent, self.base / 'publication-history')
        kept = sorted(operation + '.' + suffix for operation in operations for suffix in ('intent', 'result'))
        self.assertEqual(sorted(p.name for p in archive.iterdir()), sorted(kept + ['adoption.json']))
        receipt = json.loads((archive / 'adoption.json').read_text())
        self.assertEqual((receipt['action'], receipt['count'], receipt['fromScopes'], receipt['records']), ('adopt-publication', 2, ['f' * 64], kept))
        self.assertEqual(receipt['toScope'], maintenance.publication_scope(os.fstat(os.open(publication, os.O_RDONLY | os.O_DIRECTORY))))
        self.assertEqual((archive.stat().st_mode & 0o777, (archive / 'adoption.json').stat().st_mode & 0o777), (0o700, 0o600))
        # the native worker reads this directory and knows only intents and results under the scope it computes now
        self.assertEqual(os.listdir(publication), [])
        self.assertFalse(maintenance.pending_publication())
        with patch.object(boot, 'restore', return_value='0 0') as restore:
            again = boot.disposition('adopt-publication')
        self.assertEqual(again, {'schema': 1, 'action': 'adopt-publication', 'alreadyCurrent': True, 'count': 0})
        restore.assert_not_called()
        self.assertEqual([p.name for p in (self.base / 'publication-history').iterdir()], [archive.name])

    def test_a_restore_that_cannot_run_at_once_is_reported_and_the_adoption_stands(self):
        self.history_under('f' * 64)
        with patch.object(boot, 'restore', side_effect=ValueError('UNPAIRED: unexpected firewall journal entry')):
            outcome = boot.disposition('adopt-publication')
        self.assertEqual((outcome['count'], outcome['siteRules']), (2, 'closed until the next boot restores them'))
        self.assertIn('unexpected firewall journal entry', outcome['restoreRefused'])
        self.assertNotIn('restore', outcome)
        self.assertFalse(maintenance.pending_publication())

    def test_adopt_publication_refuses_an_incomplete_history(self):
        publication = self.base / 'publication'
        publication.mkdir(mode=0o700)
        operation = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
        intent, _ = complete_pair(operation, 'f' * 64)
        (publication / (operation + '.intent')).write_bytes(intent)
        (publication / (operation + '.intent')).chmod(0o600)
        with patch.object(boot, 'restore', return_value='0 0') as restore, self.assertRaises(ValueError):
            boot.disposition('adopt-publication')
        restore.assert_not_called()          # nothing was adopted, so nothing is restored
        self.assertEqual([p.name for p in publication.iterdir()], [operation + '.intent'])
        self.assertFalse((self.base / 'publication-history').exists())

if __name__ == '__main__':
    unittest.main()
