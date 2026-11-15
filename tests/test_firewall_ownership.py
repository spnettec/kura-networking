"""Execute the real shell entrypoints/functions against private fixture paths.

Only fixed /etc, /proc and /lib paths are redirected; the ownership predicates
and function bodies are taken verbatim from the production scripts. No system
service or actual packet-filter command is ever invoked by this contract test.
"""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
NETWORK = ROOT / "distrib/src/main/resources/scripts"
FIREWALL_ONLY = ROOT / "distrib-firewall/src/main/resources/scripts/firewall-only.init"


class FirewallOwnershipContract(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="kura-firewall-owner-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.home = self.root / "kura"
        (self.home / "framework").mkdir(parents=True)
        (self.home / "bin").mkdir()
        self.commands = self.root / "commands"
        self.bin = self.root / "commands-bin"
        self.bin.mkdir()
        for command in ["iptables", "ip6tables", "iptables-restore", "ip6tables-restore", "systemctl"]:
            path = self.bin / command
            path.write_text('#!/bin/sh\nprintf "%s\\n" "$0 $*" >> "$COMMAND_LOG"\nexit 0\n')
            path.chmod(0o700)
        self.env = dict(os.environ, PATH=str(self.bin) + ":" + os.environ["PATH"],
                        COMMAND_LOG=str(self.commands))
        for path in ["etc/sysconfig/iptables", "etc/sysconfig/ip6tables",
                     "etc/sysconfig/iptables.kurasave", "proc/sys/net/ipv4/ip_forward",
                     "proc/sys/net/ipv6/conf/all/forwarding"]:
            file = self.root / path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text("retained private fixture " + path + "\n")

    def mark(self, kind, system=False):
        marker = (self.root / "etc/kura" if system else self.home / "framework") / "firewall-owner-agent"
        marker.parent.mkdir(parents=True, exist_ok=True)
        if kind == "file":
            marker.write_text("unavailable agent; do not restore legacy rules\n")
        elif kind == "directory":
            marker.mkdir()
        else:
            marker.symlink_to(self.home / "missing-agent-state")

    def isolated(self, text):
        for prefix in ["/etc/", "/proc/", "/lib/"]:
            text = text.replace(prefix, str(self.root) + prefix)
        return text

    def pins(self):
        return {str(p.relative_to(self.root)): hashlib.sha256(p.read_bytes()).hexdigest()
                for p in self.root.rglob("*") if p.is_file() and not p.is_symlink()
                and p not in [self.commands] and self.bin not in p.parents
                and self.home / "bin" not in p.parents}

    def assert_retained(self, before):
        self.assertEqual(before, self.pins())
        self.assertFalse(self.commands.exists(), "legacy service or packet-filter command ran")

    def clear_markers(self):
        for marker in [self.home / "framework/firewall-owner-agent", self.root / "etc/kura/firewall-owner-agent"]:
            if marker.is_symlink() or marker.is_file():
                marker.unlink()
            elif marker.is_dir():
                marker.rmdir()

    def test_full_restore_entrypoint_retains_rules_and_forwarding_without_an_agent(self):
        for source in [NETWORK / "firewall.init", FIREWALL_ONLY]:
            for kind in ["file", "directory", "dangling"]:
                for system in [False, True]:
                    with self.subTest(script=source.name, marker=kind, systemMarker=system):
                        self.clear_markers()
                        self.mark(kind, system=system)
                        script = self.home / "bin/firewall"
                        script.write_text(self.isolated(source.read_text()))
                        before = self.pins()
                        result = subprocess.run(["bash", str(script)], env=self.env,
                                                text=True, capture_output=True, timeout=5)
                        self.assertEqual(0, result.returncode, result.stderr)
                        self.assertIn("Agent owns the firewall", result.stdout)
                        self.assert_retained(before)

    @staticmethod
    def function(text, name):
        pattern = rf"^{re.escape(name)}\(\) \{{\n.*?^\}}\n"
        matches = re.findall(pattern, text, re.M | re.S)
        if len(matches) != 1:
            raise AssertionError(f"expected one complete production function: {name}")
        return matches[0]

    def test_install_remove_flush_and_backup_reapply_preserve_agent_ownership(self):
        self.mark("dangling")
        targets = [("kura_network_install.sh", "setup_legacy_firewall_services"),
                   ("kura_network_install.sh", "setup_legacy_firewall"),
                   ("kura_network_uninstall.sh", "restore_legacy_firewall"),
                   ("kura_network_uninstall.sh", "flush_kernel_iptables"),
                   ("kura_network_uninstall.sh", "reapply_user_iptables_backup")]
        for source, function in targets:
            with self.subTest(script=source, function=function):
                text = (NETWORK / source).read_text()
                body = self.function(text, "legacy_firewall_is_owned_by_agent") + self.function(text, function)
                body = self.isolated(body)
                program = 'BASE_DIR="$1"\nKURA_SYMLINK=kura\nHAD_IPTABLES_BACKUP=1\n'
                program += 'systemctl_if_present() { systemctl "$@"; }\n' + body + function + "\n"
                before = self.pins()
                result = subprocess.run(["bash", "-c", program, "fixture", str(self.root)],
                                        env=self.env, text=True, capture_output=True, timeout=5)
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertIn("Agent owns the firewall", result.stdout)
                self.assert_retained(before)


if __name__ == "__main__":
    unittest.main()
