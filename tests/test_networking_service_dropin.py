"""The Kura service drop-in must pull in and wait for the legacy firewall launcher."""
from hashlib import sha256
from pathlib import Path
import re
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / 'distrib/src/main/resources/scripts'


class NetworkingServiceDropInTest(unittest.TestCase):

    def test_kura_waits_for_the_firewall_launcher(self):
        # R274: after a real boot the kernel starts empty while the publication worker
        # requires the recorded managed baseline, so the launcher must run before Kura.
        text = (SCRIPTS / 'kura-networking.conf').read_text()
        wants = re.search(r'^Wants=(.*)$', text, re.M).group(1).split()
        after = re.search(r'^After=(.*)$', text, re.M).group(1).split()
        self.assertIn('firewall.service', wants)
        self.assertIn('firewall.service', after)
        self.assertIn('NetworkManager.service', after)

    def test_upgrade_accepts_the_reviewed_predecessor_drop_ins(self):
        source = (SCRIPTS / 'kura_network_unit.py').read_text()
        legacy = re.findall(r"'([0-9a-f]{64})'", source.split('LEGACY_SHA256')[1].split(')')[0])
        self.assertIn(sha256(b'[Unit]\nWants=NetworkManager.service ModemManager.service\n'
                             b'After=NetworkManager.service ModemManager.service\n').hexdigest(), legacy)
        self.assertIn('not in LEGACY_SHA256', source)


if __name__ == '__main__':
    unittest.main()
