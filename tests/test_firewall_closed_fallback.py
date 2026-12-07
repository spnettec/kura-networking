# SPDX-License-Identifier: EPL-2.0
"""A refused site firewall restore leaves the gateway closed, not open (user decision of 2026-12-07)."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('kura_firewall_boot_closed', ROOT / 'distrib/src/main/resources/scripts/kura_firewall_boot.py')
boot = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(boot)


class ClosedFallbackRulesTest(unittest.TestCase):
    def test_loopback_replies_icmp_the_dhcp_client_and_ssh_are_the_only_accepts(self):
        v4 = boot.closed_fallback_rules('iptables')
        v6 = boot.closed_fallback_rules('ip6tables')
        accepts = [rule + ('-j', 'ACCEPT') for rule in boot.FALLBACK_ACCEPT]
        self.assertEqual(v4, accepts)
        self.assertEqual(v6[0], ('INPUT', '-p', 'ipv6-icmp', '-j', 'ACCEPT'))       # neighbour discovery
        self.assertEqual(v6[1:], accepts)
        # a rule without a target only counts: under a DROP policy loopback itself would be closed (R380, first build)
        self.assertTrue(all(rule[-2:] == ('-j', 'ACCEPT') for rule in v4 + v6))
        ports = {rule[rule.index('--dport') + 1] for rule in v4 if '--dport' in rule}
        self.assertEqual(ports, {'68', '22'})
        self.assertNotIn('443', ports)                                # Kura's own listener is not management
        self.assertTrue(all(rule[0] == 'INPUT' for rule in v4 + v6))  # nothing is forwarded; replies belong to the agent's own connections

    def test_the_agent_s_management_channel_needs_no_inbound_rule(self):
        # The channel is a connection the agent opens towards the center: its replies are ESTABLISHED.
        accepts = [' '.join(rule) for rule in boot.closed_fallback_rules('iptables')]
        self.assertIn('INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT', accepts)
        self.assertIn('INPUT -i lo -j ACCEPT', accepts)              # the Kura listener and the local clients


class ApplyClosedFallbackTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='kura-closed-fallback-')
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.commands = []

        def fake_run(command, **kwargs):
            self.commands.append(command)
            self.assertTrue(kwargs['check'] and kwargs['timeout'] == 30 and kwargs['env'] == boot.ENVIRONMENT)

        self.enterContext(patch.object(boot.shutil, 'which', lambda name, path=None: '/sbin/' + name if name in boot.FAMILIES else None))
        self.enterContext(patch.object(boot.subprocess, 'run', fake_run))
        self.enterContext(patch.object(boot, 'STATE', self.base / 'boot-restore'))
        self.enterContext(patch.object(boot, 'FORWARDING', ()))

    def test_both_families_get_the_policies_the_flushes_and_the_accepts_and_a_receipt_is_written(self):
        applied = boot.apply_closed_fallback('Original firewall publication is pending')
        self.assertEqual(sorted(applied), sorted(boot.FAMILIES))
        iptables = [c for c in self.commands if c[0] == '/sbin/iptables']
        self.assertEqual(iptables[:3], [['/sbin/iptables', '-w', '5', '-P', 'INPUT', 'DROP'],
                                        ['/sbin/iptables', '-w', '5', '-P', 'FORWARD', 'DROP'],
                                        ['/sbin/iptables', '-w', '5', '-P', 'OUTPUT', 'ACCEPT']])
        self.assertIn(['/sbin/iptables', '-w', '5', '-F'], iptables)
        for table in ('nat', 'mangle', 'raw'):
            self.assertIn(['/sbin/iptables', '-w', '5', '-t', table, '-F'], iptables)
        self.assertEqual(iptables[-len(boot.FALLBACK_ACCEPT):],
                         [['/sbin/iptables', '-w', '5', '-A'] + list(rule) + ['-j', 'ACCEPT'] for rule in boot.FALLBACK_ACCEPT])
        self.assertEqual([c for c in self.commands if c[0] == '/sbin/ip6tables'][-len(boot.FALLBACK_ACCEPT) - 1:],
                         [['/sbin/ip6tables', '-w', '5', '-A'] + list(rule) for rule in boot.closed_fallback_rules('ip6tables')])
        receipt = json.loads((self.base / 'boot-restore' / boot.CLOSED_FALLBACK).read_text())
        self.assertEqual(receipt['reason'], 'Original firewall publication is pending')
        self.assertEqual(receipt['applied'], applied)
        self.assertEqual((self.base / 'boot-restore' / boot.CLOSED_FALLBACK).stat().st_mode & 0o777, 0o600)

    def test_a_missing_binary_skips_that_family(self):
        self.enterContext(patch.object(boot.shutil, 'which', lambda name, path=None: '/sbin/' + name if name == 'iptables' else None))
        self.assertEqual(sorted(boot.apply_closed_fallback('x')), ['iptables'])


class RefusedRestoreTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='kura-closed-fallback-main-')
        self.addCleanup(self.temp.cleanup)
        self.enterContext(patch.object(boot, 'STATE', Path(self.temp.name) / 'boot-restore'))
        self.enterContext(patch.object(boot, 'FORWARDING', ()))
        self.enterContext(patch.object(boot.subprocess, 'run', lambda *a, **k: None))
        self.enterContext(patch.object(boot.shutil, 'which', lambda name, path=None: '/sbin/' + name))
        self.enterContext(patch.object(boot.os, 'geteuid', lambda: 0))
        self.enterContext(patch.object(boot, 'dpkg_idle', lambda: __import__('contextlib').nullcontext()))

    def test_a_refused_restore_applies_the_closed_set_and_fails_the_unit(self):
        for profile in ('networking', 'firewall-only'):
            with self.subTest(profile=profile), patch.object(boot.sys, 'argv', ['kura_firewall_boot.py', profile]), \
                    patch.object(boot, 'restore', side_effect=ValueError('Original firewall publication is pending')), \
                    patch.object(boot, 'apply_closed_fallback', return_value={'iptables': []}) as apply:
                with self.assertRaises(SystemExit) as stopped:
                    boot.main()
                self.assertEqual(stopped.exception.code, 1)
                apply.assert_called_once_with('Original firewall publication is pending')
        self.assertFalse((Path(self.temp.name) / 'boot-restore').exists())   # the patched apply wrote nothing

    def test_nothing_is_applied_when_the_agent_owns_the_firewall_or_the_call_is_a_read(self):
        with patch.object(boot.sys, 'argv', ['kura_firewall_boot.py', 'networking']), \
                patch.object(boot, 'restore', side_effect=ValueError('x')), \
                patch.object(boot, 'agent_owns_firewall', lambda: True), \
                patch.object(boot, 'apply_closed_fallback') as apply:
            with self.assertRaises(SystemExit):
                boot.main()
            apply.assert_not_called()
        with patch.object(boot.sys, 'argv', ['kura_firewall_boot.py', 'shared-model']), \
                patch.object(boot, 'restore', side_effect=ValueError('x')), \
                patch.object(boot, 'apply_closed_fallback') as apply:
            with self.assertRaises(SystemExit):
                boot.main()
            apply.assert_not_called()

    def test_a_call_that_cannot_take_the_package_lock_changes_nothing(self):
        # Package maintenance may restore by itself: a launcher that could not even start closes nothing.
        import contextlib

        @contextlib.contextmanager
        def busy():
            raise ValueError('Debian package maintenance is in progress')
            yield
        with patch.object(boot.sys, 'argv', ['kura_firewall_boot.py', 'networking']), \
                patch.object(boot, 'dpkg_idle', busy), patch.object(boot, 'restore') as restore, \
                patch.object(boot, 'apply_closed_fallback') as apply:
            with self.assertRaises(SystemExit) as stopped:
                boot.main()
        self.assertEqual(stopped.exception.code, 1)
        restore.assert_not_called()
        apply.assert_not_called()

    def test_a_fallback_that_cannot_be_applied_is_reported_and_the_unit_still_fails(self):
        with patch.object(boot.sys, 'argv', ['kura_firewall_boot.py', 'networking']), \
                patch.object(boot, 'restore', side_effect=ValueError('x')), \
                patch.object(boot, 'apply_closed_fallback', side_effect=boot.subprocess.SubprocessError('nft busy')):
            with self.assertRaises(SystemExit) as stopped:
                boot.main()
        self.assertEqual(stopped.exception.code, 1)


if __name__ == '__main__':
    unittest.main()
