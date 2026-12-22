# SPDX-License-Identifier: EPL-2.0
from email.parser import Parser
from pathlib import Path
import unittest


class NetworkingDebTest(unittest.TestCase):
    def test_installing_networking_does_not_add_a_second_dns_service(self):
        path = Path(__file__).resolve().parents[1] / 'distrib/deb/control/control'
        fields = Parser().parsestr(path.read_text())
        self.assertIn('dnsmasq-base', [group.strip() for group in fields['Depends'].split(',')])
        for field in ('Pre-Depends', 'Depends', 'Recommends'):
            self.assertNotRegex(fields.get(field, ''), r'(?:^|[,|])\s*dnsmasq(?=[:\s,|]|$)')


if __name__ == '__main__':
    unittest.main()
