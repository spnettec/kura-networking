"""Capability flag edits retain the application properties around the package block."""
import importlib.util
from pathlib import Path
import unittest


HELPER = Path(__file__).resolve().parents[1] / 'distrib/src/main/resources/scripts/kura_network_options.py'
spec = importlib.util.spec_from_file_location('kura_network_options', HELPER)
options = importlib.util.module_from_spec(spec)
spec.loader.exec_module(options)


class NetworkingCapabilityOptionsTest(unittest.TestCase):
    token = 'ab' * 16

    def edit(self, data, operation, token=None):
        return options.edit_properties(data, operation, token or self.token)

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


if __name__ == '__main__':
    unittest.main()
