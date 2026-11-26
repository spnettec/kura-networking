"""Capability flag edits retain the application properties around the package block."""
from contextlib import redirect_stdout
from io import StringIO
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch


HELPER = Path(__file__).resolve().parents[1] / 'distrib/src/main/resources/scripts/kura_network_options.py'
spec = importlib.util.spec_from_file_location('kura_network_options', HELPER)
options = importlib.util.module_from_spec(spec)
spec.loader.exec_module(options)


class NetworkingCapabilityOptionsTest(unittest.TestCase):
    token = 'ab' * 16

    def edit(self, data, operation, token=None):
        return options.edit_properties(data, operation, token or self.token)

    def test_firewall_bootstrap_only_without_retained_package_receipts(self):
        for origin, peer, expected in ((None, None, 'bootstrap'), ('L', None, 'retain'),
                                       ('I', None, 'retain'), (None, self.token, 'retain')):
            with self.subTest(origin=origin, peer=peer), patch.object(options.os, 'geteuid', return_value=0), \
                    patch.dict(options.os.environ, {}, clear=True), \
                    patch.object(options, 'firewall_record', return_value=(origin, self.token if origin else None)), \
                    patch.object(options, 'state_token', return_value=peer), redirect_stdout(StringIO()) as output:
                options.main(['firewall-only', 'bootstrap-mode'])
                self.assertEqual(output.getvalue().strip(), expected)

    def test_removal_keeps_original_flags_and_line_endings(self):
        original = b'kura.have.net.admin=true\r\nkura.have.firewall.admin=false\r\ncustom=v'
        suspended = self.edit(original, 'disable')
        self.assertTrue(suspended.startswith(original))
        self.assertTrue(suspended.endswith(b'kura.have.net.admin=false\nkura.have.firewall.admin=false\n'))
        self.assertEqual(suspended, self.edit(suspended, 'disable'))
        self.assertEqual(original, self.edit(suspended, 'restore'))

    def test_restore_keeps_site_edits_and_property_line_boundaries(self):
        original = b'custom=v\\'
        suspended = self.edit(original, 'disable')
        changed = suspended.replace(b'custom=v', b'custom=changed') + b'site.later=true\n'
        self.assertEqual(b'custom=changed\\\n\nsite.later=true\n', self.edit(changed, 'restore'))

    def test_restore_is_idempotent_and_preserves_historical_unmarked_false(self):
        legacy = b'kura.have.net.admin=false\nkura.have.firewall.admin=false\n'
        self.assertEqual(legacy, self.edit(legacy, 'restore'))
        self.assertEqual(legacy, self.edit(self.edit(self.edit(legacy, 'disable'), 'restore'), 'restore'))

    def test_modified_duplicate_and_unpaired_blocks_refuse_restore(self):
        suspended = self.edit(b'other=true\n', 'disable')
        for data, token in ((suspended.replace(b'=false', b'=true'), self.token),
                            (suspended + suspended, self.token), (suspended, 'cd' * 16)):
            with self.subTest(data=data, token=token):
                with self.assertRaisesRegex(RuntimeError, 'removal block has changed'):
                    self.edit(data, 'restore', token)

    def test_cross_package_switch_preserves_the_networking_record_and_original_choices(self):
        source = b'kura.have.net.admin=true\nkura.have.firewall.admin=false\n'
        fw_token = 'cd' * 16
        network_removed = self.edit(source, 'disable')
        fw_installed = options.edit_firewall_only(network_removed, 'install', fw_token, self.token)
        self.assertTrue(fw_installed.startswith(network_removed))
        self.assertTrue(fw_installed.endswith(b'kura.have.firewall.admin=true\n'))
        self.assertEqual(fw_installed, options.edit_firewall_only(fw_installed, 'install', fw_token, self.token))
        fw_removed = options.edit_firewall_only(fw_installed, 'remove', fw_token, self.token)
        self.assertTrue(fw_removed.endswith(b'kura.have.firewall.admin=false\n'))
        self.assertEqual(fw_installed, options.edit_firewall_only(fw_removed, 'upgrade', fw_token, self.token))
        self.assertEqual(source, options.edit_networking(fw_removed, 'restore', self.token, fw_token))

    def test_legacy_firewall_removal_and_reinstall_remain_idempotent_without_enabling(self):
        source = b'kura.have.firewall.admin=false\nsite=retained\n'
        removed = options.edit_firewall_only(source, 'remove', self.token, '')
        self.assertEqual(removed, options.edit_firewall_only(removed, 'remove', self.token, ''))
        self.assertEqual(source, options.edit_firewall_only(removed, 'reinstall', self.token, ''))
        self.assertEqual(source, options.edit_firewall_only(source, 'reinstall', self.token, ''))

    def test_cross_package_changes_refuse_foreign_or_modified_records(self):
        source = b'kura.have.firewall.admin=false\n'
        fw_token = 'cd' * 16
        network_removed = self.edit(source, 'disable')
        fw_enabled = options.edit_firewall_only(network_removed, 'install', fw_token, self.token)
        fw_removed = options.edit_firewall_only(fw_enabled, 'remove', fw_token, self.token)
        for operation in (
            lambda: options.edit_firewall_only(network_removed, 'install', fw_token, ''),
            lambda: options.edit_firewall_only(network_removed.replace(b'=false', b'=true'), 'remove', fw_token, self.token),
            lambda: options.edit_networking(fw_removed, 'restore', self.token, ''),
            lambda: options.edit_networking(fw_enabled, 'restore', self.token, fw_token),
        ):
            with self.subTest(operation=operation):
                with self.assertRaises(RuntimeError):
                    operation()


if __name__ == '__main__':
    unittest.main()
