# SPDX-License-Identifier: EPL-2.0
"""The workerless package gate must come from Core's exact native source."""
import importlib.util
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('networking_firewall_source', ROOT / 'distrib/prepare-modem-provider.py')
builder = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(builder)


class FirewallSourceTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='networking-firewall-source-')
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.helper = self.base / 'src/main/resources/scripts/kura_firewall_maintenance.py'
        self.helper.parent.mkdir(parents=True)
        self.helper.write_bytes((ROOT / 'distrib/src/main/resources/scripts/kura_firewall_maintenance.py').read_bytes())
        self.archive = self.base / 'src/firewall-policy' / (builder.FIREWALL_SOURCE_NAME + '.crate')
        self.archive.parent.mkdir(parents=True)
        shutil.copyfile(ROOT / 'distrib/src/firewall-policy' / self.archive.name, self.archive)
        self.enterContext(patch.object(builder, '__file__', str(self.base / 'prepare-modem-provider.py')))

    def test_all_four_embedded_controls_contain_the_locked_workerless_helper(self):
        guard = builder.firewall_maintenance_source()
        self.assertIn("ROOT_DOMAIN = '.root-domain-v2'", guard)
        for name in ('preinst', 'prerm', 'postinst', 'postrm'):
            (self.base / name).write_text('#!/bin/bash\nexit 0\n')
        builder.embed_firewall_maintenance(self.base)
        for name in ('preinst', 'prerm', 'postinst', 'postrm'):
            embedded = (self.base / name).read_text().split("<<'KURA_FIREWALL_BOOT_MAINTENANCE'\n", 1)[1]
            embedded = embedded.split('\nKURA_FIREWALL_BOOT_MAINTENANCE\n', 1)[0]
            shared = embedded.replace(
                "boot = pending_restore() or os.path.lexists(\n"
                "        '/var/lib/kura-management-nm-writer/firewall/networking-baseline/pending.json')",
                'boot = pending_restore()',
                1,
            )
            self.assertNotEqual(embedded, shared)
            self.assertEqual(guard, shared)

    def test_helper_change_cannot_silently_diverge_from_core_source(self):
        self.helper.write_bytes(self.helper.read_bytes() + b'\n# divergent copy\n')
        with self.assertRaisesRegex(ValueError, 'differs from its locked source crate'):
            builder.firewall_maintenance_source()

    def test_archive_change_refuses_before_any_control_is_written(self):
        self.archive.write_bytes(b'corrupt archive')
        with self.assertRaisesRegex(ValueError, 'source archive'):
            builder.embed_firewall_maintenance(self.base)
        self.assertFalse((self.base / 'preinst').exists())

    def test_archive_vcs_revision_must_match_the_reviewed_native_commit(self):
        with patch.object(builder, 'FIREWALL_SOURCE_REVISION', '0' * 40):
            with self.assertRaisesRegex(ValueError, 'source revision'):
                builder.firewall_maintenance_source()


if __name__ == '__main__':
    unittest.main()
