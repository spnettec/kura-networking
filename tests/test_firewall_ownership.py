"""Exercise the boot entrypoints and package lifecycles with no host dispatch."""
import hashlib
import os
from pathlib import Path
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

    def install_package_stubs(self):
        sysctl = self.bin / "systemctl"
        sysctl.write_text(
            '#!/bin/sh\nprintf "systemctl %s\\n" "$*" >> "$COMMAND_LOG"\n'
            'case "$*" in\n'
            '    "show kura.service -p LoadState --value") echo loaded ;;\n'
            '    "show firewall.service -p FragmentPath --value") echo "$FIREWALL_FRAGMENT" ;;\n'
            'esac\n'
        )
        python = self.bin / "python3"
        python.write_text('#!/bin/sh\nexit 0\n')
        python.chmod(0o700)
        for variant in ("networking", "firewall"):
            directory = self.home / "libexec" / "addons" / variant
            directory.mkdir(parents=True)
            (directory / "sibling_registry.sh").write_text("update_sibling_registry() { :; }\n")
            (directory / "kura_network_options.sh").write_text("exit 0\n")

    def run_package(self, source, arguments):
        text = source.read_text().replace("/usr/bin/python3", "python3")
        text = text.replace("/opt/eclipse/kura/libexec", str(self.home / "libexec"))
        text = text.replace("$BASE_DIR/$KURA_SYMLINK/libexec", str(self.home / "libexec"))
        return subprocess.run(["bash", "-c", text, "fixture", *arguments], env=self.env,
                              text=True, capture_output=True, timeout=5)

    def test_networking_maintainer_entrypoints_never_dispatch_packet_filter(self):
        self.install_package_stubs()
        self.mark("dangling")
        before = self.pins()
        for operation, expected in (("install", "install"), ("upgrade", "install"), ("remove", "uninstall")):
            with self.subTest(operation=operation):
                result = self.run_package(NETWORK / f"kura_network_{expected}.sh", (operation, "/opt/eclipse", "kura"))
                self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(before, self.pins())
        self.assertEqual(["systemctl daemon-reload"] * 3, self.commands.read_text().splitlines())

    def test_firewall_only_removal_stops_its_loaded_code_and_preserves_all_rules(self):
        self.install_package_stubs()
        script = ROOT / "distrib-firewall/deb/control/prerm"
        for owner in (False, True):
            for fragment in ("/usr/lib/systemd/system/firewall.service", "/etc/systemd/system/firewall.service"):
                with self.subTest(agent=owner, fragment=fragment):
                    self.clear_markers()
                    if owner:
                        self.mark("dangling")
                    self.env["FIREWALL_FRAGMENT"] = fragment
                    self.commands.unlink(missing_ok=True)
                    before = self.pins()
                    result = self.run_package(script, ("remove",))
                    self.assertEqual(0, result.returncode, result.stderr)
                    self.assertEqual(before, self.pins())
                    expected = ["systemctl show kura.service -p LoadState --value",
                                "systemctl stop kura.service", "systemctl show firewall.service -p FragmentPath --value"]
                    if fragment.startswith("/usr/lib/"):
                        expected.extend(["systemctl show firewall.service -p DropInPaths -p ExecStop -p ExecStopPost --value",
                                         "systemctl stop firewall.service", "systemctl disable firewall.service"])
                    self.assertEqual(expected, self.commands.read_text().splitlines())


if __name__ == "__main__":
    unittest.main()
