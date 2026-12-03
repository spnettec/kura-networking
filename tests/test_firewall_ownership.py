"""Exercise the boot entrypoints and package lifecycles with no host dispatch."""
from contextlib import nullcontext
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
NETWORK = ROOT / "distrib/src/main/resources/scripts"
FIREWALL_ONLY = ROOT / "distrib-firewall/src/main/resources/scripts/firewall-only.init"
SPEC = importlib.util.spec_from_file_location("firewall_boot", NETWORK / "kura_firewall_boot.py")
firewall_boot = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(firewall_boot)
MAINTENANCE_SPEC = importlib.util.spec_from_file_location(
    "firewall_boot_maintenance", ROOT / "distrib/src/main/resources/scripts/kura_firewall_maintenance.py"
)
firewall_maintenance = importlib.util.module_from_spec(MAINTENANCE_SPEC)
MAINTENANCE_SPEC.loader.exec_module(firewall_maintenance)


class FirewallPackageMaintenance(unittest.TestCase):
    def test_pending_boot_restore_blocks_maintenance_but_preserves_the_package_on_abort(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(firewall_maintenance.os, "geteuid", return_value=0), \
                patch.object(firewall_maintenance, "pending_restore", return_value=True):
            for hook, action in (("preinst", "install"), ("preinst", "upgrade"), ("prerm", "remove"),
                                 ("prerm", "failed-upgrade"), ("postinst", "configure"), ("postrm", "purge")):
                with self.subTest(hook=hook, action=action), self.assertRaisesRegex(ValueError, "restore is pending"):
                    firewall_maintenance.check(hook, action)
            with patch("builtins.print") as output:
                firewall_maintenance.check("postinst", "abort-upgrade")
            output.assert_called_once_with("preserve")

    def test_package_guard_refuses_a_foreign_debian_root_before_inspecting_any_restore(self):
        with patch.dict(os.environ, {"DPKG_ROOT": "/elsewhere"}, clear=True), \
                patch.object(firewall_maintenance.os, "geteuid", return_value=0), \
                patch.object(firewall_maintenance, "pending_restore") as pending:
            with self.assertRaisesRegex(ValueError, "Unpaired Debian package Root"):
                firewall_maintenance.check("preinst", "upgrade")
            pending.assert_not_called()


class SharedBootModelTest(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(sys.modules, kura_firewall_maintenance=firewall_maintenance))
        self.enterContext(patch.object(Path, 'is_file', return_value=True))
        self.enterContext(patch.object(Path, 'is_symlink', return_value=False))
        self.site = self.enterContext(patch.object(firewall_boot, 'snapshots', return_value=(None, None)))
        self.enterContext(patch.object(firewall_boot.os.path, 'lexists', return_value=False))
        self.enterContext(patch.object(firewall_maintenance, 'pending_restore', return_value=False))
        self.pending = self.enterContext(patch.object(firewall_maintenance, 'pending_publication', return_value=False))
        self.tool = self.enterContext(patch.object(firewall_boot, 'tool_binding', return_value='fixed-worker'))
        self.binding = dict(rootScope='a' * 64, models={'ipv4': 'b' * 64, 'ipv6': 'c' * 64})
        self.models = {'confirmed-ipv4': 'v4-original', 'confirmed-ipv6': 'v6-original'}
        self.confirmed = self.enterContext(patch.object(firewall_boot, 'confirmed_inputs',
                                                       return_value=(self.binding, self.models)))

    def test_shared_model_requires_both_original_publications_and_a_fixed_provider(self):
        self.assertEqual(firewall_boot.shared_boot_model(),
                         {'schemaVersion': 1, 'rootScope': 'a' * 64, 'modelSha256': self.binding['models'],
                          'models': {'ipv4': 'v4-original', 'ipv6': 'v6-original'}})
        self.confirmed.assert_called_once_with((None, None))
        self.assertEqual(self.tool.call_count, 2)

    def test_site_inputs_interruption_and_provider_drift_refuse_export(self):
        self.site.return_value = (None, (None, (2,)))
        with self.assertRaisesRegex(ValueError, 'Site firewall'):
            firewall_boot.shared_boot_model()
        self.confirmed.assert_not_called()
        self.site.return_value = (None, None)
        self.pending.side_effect = [False, True]
        with self.assertRaisesRegex(ValueError, 'changed during'):
            firewall_boot.shared_boot_model()
        self.pending.side_effect = None
        self.confirmed.return_value = (None, {})
        with self.assertRaisesRegex(ValueError, 'Both original'):
            firewall_boot.shared_boot_model()


class FirewallBootPreflight(unittest.TestCase):
    def setUp(self):
        # Isolate the command boundary. The Linux fixture separately checks real Root files.
        self.input = ((b"*filter\n:forward-kura - [0:0]\n-A forward-kura -j RETURN\nCOMMIT\n", (1,)), (b"example", (2,)))
        self.metadata = tuple((None, item[1]) for item in self.input)
        self.enterContext(patch.object(firewall_boot.shutil, "which",
                                       side_effect=lambda program, **kwargs: "/usr/sbin/" + program))
        self.enterContext(patch.object(firewall_boot, "agent_owns_firewall", return_value=False))
        self.observe = self.enterContext(patch.object(firewall_boot, "snapshots",
                                                       side_effect=[self.input, self.metadata]))
        self.commands = self.enterContext(patch.object(firewall_boot.subprocess, "run"))
        self.commands.return_value = subprocess.CompletedProcess([], 0, stdout=b"")
        self.backend = self.enterContext(patch.object(firewall_boot, "uses_nftables", return_value=False))
        self.binding = {"fixture": True}
        temporary = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.directory = os.open(temporary, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.directory)
        self.enterContext(patch.object(firewall_boot, "STATE", temporary))
        self.enterContext(patch.object(firewall_boot, "boot_state", side_effect=lambda _: nullcontext(self.directory)))
        self.enterContext(patch.object(firewall_boot, "check_publication_history"))
        # These fixtures need neither a system Root nor its file ownership.
        def read_test_record(name, directory):
            self.assertEqual(self.directory, directory)
            path = temporary / name
            return json.loads(path.read_bytes()) if path.exists() else None

        self.enterContext(patch.object(firewall_boot, "saved_record", side_effect=read_test_record))
        self.enterContext(patch.object(firewall_boot, "plan_binding", return_value=self.binding))
        self.standard = {"readbacks": [["/usr/sbin/iptables-save"], ["/usr/sbin/ip6tables-save"]]}
        self.enterContext(patch.object(firewall_boot, "standard_binding", return_value=self.standard))
        self.enterContext(patch.object(firewall_boot, "FORWARDING", ()))

    def test_staged_receipt_requires_the_original_release_profile_and_site(self):
        op = "079dfb8b-3641-4a0e-ae81-40ccea03bfc8"
        binding = {"profile": "networking", "nativeReader": ["worker", "original"], "inputs": [None, None]}
        pending = {"issued": "confirmed-ipv4", "nativeIds": {"ipv4": op},
                   "binding": dict(binding, confirmed={"models": {"ipv4": "5" * 64}})}
        with tempfile.TemporaryDirectory() as name:
            history = Path(name)
            (history / (op + ".staged")).touch()
            for change in ({"profile": "firewall-only"}, {"profile": "shared-model"},
                           {"nativeReader": ["worker", "updated"]},
                           {"inputs": [None, "site"]}):
                with self.subTest(change=change), patch.object(firewall_boot, "confirmed_step") as worker:
                    with self.assertRaisesRegex(ValueError, "different startup inputs or tools"):
                        firewall_boot.resume_staged_receipt(self.directory, history, pending, binding | change)
                    worker.assert_not_called()
                    self.assertTrue((history / (op + ".staged")).is_file())

    def test_standalone_boot_uses_the_paired_worker_only_for_a_confirmed_family(self):
        self.observe.side_effect = [(self.input[0], None), (self.metadata[0], None)]
        scaffold = self.standard
        selected = {"rootScope": "a" * 64, "models": {"ipv6": "b" * 64}}
        with patch.object(firewall_boot.os.path, "lexists", return_value=True), \
                patch.object(Path, "exists", return_value=True), \
                patch.object(firewall_boot, "tool_binding", return_value=["worker", "original"]), \
                patch.object(firewall_boot, "standalone_binding", return_value=scaffold), \
                patch.object(firewall_boot.subprocess, "check_output", return_value=b"1\n"), \
                patch.object(firewall_boot, "confirmed_inputs", return_value=(selected, {"confirmed-ipv6": "model"})), \
                patch.object(firewall_boot, "restore_and_record") as record:
            self.assertEqual("1 0", firewall_boot.restore("firewall-only"))
        _, binding, steps, models = record.call_args.args
        self.assertEqual(selected, binding["confirmed"])
        self.assertEqual(["iptables", firewall_boot.SCAFFOLD, "confirmed-ipv6"], [step[0] for step in steps])
        self.assertEqual({"ipv6": "b" * 64}, steps[1][1].args[1])
        self.assertEqual({"confirmed-ipv6": "model"}, models)

    def test_unpaired_standalone_worker_refuses_before_a_boot_record(self):
        self.observe.side_effect = [(None, None), (None, None)]
        with patch.object(firewall_boot.os.path, "lexists", return_value=True), \
                patch.object(Path, "exists", return_value=True), \
                patch.object(firewall_boot, "tool_binding", return_value=["worker", "old"]), \
                patch.object(firewall_boot.subprocess, "check_output", return_value=b""), \
                patch.object(firewall_boot, "restore_and_record") as record:
            with self.assertRaisesRegex(ValueError, "paired native boot worker"):
                firewall_boot.restore("firewall-only")
        record.assert_not_called()
        self.commands.assert_not_called()

    def test_receipt_lookup_refuses_forwarding_drift_before_contacting_worker(self):
        pending = {"nativeForwarding": ["0", "0"], "nativeIds": {"ipv4": "original"},
                   "binding": {"confirmed": {"rootScope": "root"}}}
        with tempfile.TemporaryDirectory() as name:
            control = Path(name) / "forwarding"
            control.write_text("1\n")
            with patch.object(firewall_boot, "FORWARDING", (control, control)), \
                    patch.object(firewall_boot.subprocess, "check_output") as worker, \
                    self.assertRaisesRegex(ValueError, "Forwarding state changed"):
                firewall_boot.confirmed_step(self.directory, pending, "confirmed-ipv4", "", receipt=True)
            worker.assert_not_called()

    def test_approved_family_receipt_preserves_the_dispatched_before_value(self):
        pending = {"nativeForwarding": ["0", "0"], "nativeIds": {"ipv6": "boot-operation"},
                   "binding": {"namespace": [5, 42], "confirmed": {
                       "rootScope": "root", "forwarding": {"ipv6": "main-operation"}}}}
        requests = []
        def worker(args, *, input, **kwargs):
            request = json.loads(input)
            requests.append(request)
            return json.dumps({"state": "APPLIED", "rootScope": "root", "operationId": "boot-operation",
                               "requestSha256": hashlib.sha256(input.rstrip(b"\n")).hexdigest(),
                               "forwardingEnabled": True})

        with tempfile.TemporaryDirectory() as name:
            controls = tuple(Path(name) / family for family in ("ipv4", "ipv6"))
            for control in controls:
                control.write_text("0\n")
            with patch.object(firewall_boot, "FORWARDING", controls), \
                    patch.object(firewall_boot.subprocess, "check_output", side_effect=worker):
                firewall_boot.confirmed_step(self.directory, pending, "confirmed-ipv6", "model", receipt=False)
                controls[1].write_text("1\n")
                firewall_boot.confirmed_step(self.directory, pending, "confirmed-ipv6", "model", receipt=True)
        self.assertEqual(requests[0], requests[1])
        self.assertEqual("main-operation", requests[1]["bootForwardingSource"])
        self.assertEqual({"family": "ipv6", "before": False, "namespace": [5, 42]}, requests[1]["forwarding"])

    def test_both_tests_complete_before_restoring_the_same_observed_inputs(self):
        self.assertEqual("1 0", firewall_boot.restore("networking"))
        args = [call.args[0] for call in self.commands.call_args_list]
        self.assertEqual([["/usr/sbin/iptables-restore", "--test"],
                          ["/usr/sbin/ip6tables-restore", "--test"], ["/usr/sbin/iptables-save"],
                          ["/usr/sbin/ip6tables-save"], ["/usr/sbin/iptables-restore"],
                          ["/usr/sbin/iptables-save"], ["/usr/sbin/ip6tables-restore"], ["/usr/sbin/ip6tables-save"],
                          ["/bin/bash", firewall_boot.LAUNCHER, "--configure", "1", "0"],
                          ["/usr/sbin/iptables-save"], ["/usr/sbin/ip6tables-save"]], args)
        self.assertEqual([self.input[0][0], self.input[1][0]] * 2,
                         [call.kwargs["input"] for call in self.commands.call_args_list if "input" in call.kwargs])

    def test_only_an_append_to_a_forwarding_chain_requests_forwarding(self):
        site = (b'# Example: -A forward-kura -j ACCEPT\n'
                b'-A INPUT -m comment --comment "see -A forward-kura" -j RETURN\n'
                b'-I INPUT -m comment --comment "-A forward-kura" -j RETURN\n'
                b':forward-kura - [0:0]\n-A FORWARD -j forward-kura\n')
        self.assertFalse(firewall_boot.requests_forwarding(site))
        self.assertFalse(firewall_boot.requests_forwarding(b'-A forward-kura-site -j RETURN'))
        for rule in (b'-A forward-kura-ipf -j RETURN', b'[1:84] -A forward-kura-pf -j RETURN',
                     b'-p tcp -A forward-kura -j RETURN', b'--append "forward-kura" -j RETURN'):
            with self.subTest(rule=rule):
                self.assertTrue(firewall_boot.requests_forwarding(site + rule))

    def test_rejection_of_ipv6_never_writes_valid_ipv4(self):
        self.commands.side_effect = [None, subprocess.CalledProcessError(1, ["ip6tables-restore", "--test"])]
        with self.assertRaises(subprocess.CalledProcessError):
            firewall_boot.restore("firewall-only")
        self.assertEqual(2, self.commands.call_count)
        self.assertTrue(all(call.args[0][-1] == "--test" for call in self.commands.call_args_list))

    def test_changed_site_file_after_validation_prevents_restore(self):
        self.observe.side_effect = [self.input, (self.metadata[0], (None, (3,)))]
        with self.assertRaisesRegex(ValueError, "inputs changed"):
            firewall_boot.restore("firewall-only")
        self.assertEqual(2, self.commands.call_count)

    def test_incomplete_native_table_readback_refuses_both_families_before_intent(self):
        def partial_read(args, **kwargs):
            text = b"# Table `mangle' contains incompatible base-chains, use 'nft' tool to list them.\n"
            return subprocess.CompletedProcess(args, 0, stdout=text if args == ["/usr/sbin/ip6tables-save"] else b"")

        self.commands.side_effect = partial_read
        with self.assertRaisesRegex(ValueError, "Incomplete firewall readback"):
            firewall_boot.restore("networking")
        self.assertFalse(list(firewall_boot.STATE.iterdir()))
        commands = [call.args[0] for call in self.commands.call_args_list]
        self.assertEqual([["/usr/sbin/iptables-restore", "--test"], ["/usr/sbin/ip6tables-restore", "--test"],
                          ["/usr/sbin/iptables-save"], ["/usr/sbin/ip6tables-save"]], commands)

    def test_silent_xtables_output_is_bound_to_the_complete_native_family(self):
        self.backend.return_value = True
        self.commands.return_value = subprocess.CompletedProcess([], 0, stdout=b"*mangle\nCOMMIT\n")
        with patch.object(firewall_boot, "tool_binding", return_value=["paired"]), patch.object(
                firewall_boot.subprocess, "check_output", side_effect=[b"a" * 64 + b"\n", b"b" * 64 + b"\n"]) as native:
            first = firewall_boot.kernel_digest("/usr/sbin/iptables-save", {"filter"}, ["paired"])
            second = firewall_boot.kernel_digest("/usr/sbin/iptables-save", {"filter"}, ["paired"])
            self.assertNotEqual(first, second)
            self.assertEqual(2, native.call_count)
            self.assertEqual([firewall_boot.NATIVE_READER, "--read-family", "ipv4"], native.call_args.args[0])
        with self.assertRaisesRegex(ValueError, "Missing or changed"):
            firewall_boot.kernel_digest("/usr/sbin/iptables-save", {"filter"}, None)

    def test_only_undispatched_family_resumes_under_the_original_id(self):
        original = "fab85c4e-95e3-469f-8044-eced1099a79e"
        existing = dict(schema=1, operationId=original, binding=self.binding, issued=None,
                        completed={"iptables": hashlib.sha256(b"").hexdigest()})
        with patch.object(firewall_boot, "saved_record", return_value=existing):
            firewall_boot.restore("firewall-only")
        args = [call.args[0] for call in self.commands.call_args_list]
        self.assertNotIn(["/usr/sbin/iptables-restore"], args)
        self.assertEqual(1, args.count(["/usr/sbin/ip6tables-restore"]))
        self.assertTrue((firewall_boot.STATE / (original + ".json")).exists())
        self.assertFalse((firewall_boot.STATE / "pending.json").exists())

    def test_issued_family_without_receipt_keeps_original_pending_record(self):
        original = "fab85c4e-95e3-469f-8044-eced1099a79e"
        existing = dict(schema=1, operationId=original, binding=self.binding, issued="iptables", completed={})
        with patch.object(firewall_boot, "saved_record", return_value=existing):
            with self.assertRaisesRegex(ValueError, "unresolved issued step"):
                firewall_boot.restore("firewall-only")
        self.assertEqual(2, self.commands.call_count)
        self.assertTrue(all(call.args[0][-1] == "--test" for call in self.commands.call_args_list))

    def test_standard_setup_starts_with_pending_site_receipts_and_keeps_an_unresolved_result(self):
        failure = subprocess.CalledProcessError(1, ["firewall", "--configure"])

        def interrupt(args, **kwargs):
            if "--configure" in args:
                record = firewall_boot.saved_record("pending.json", self.directory)
                self.assertEqual(firewall_boot.STANDARD, record["issued"])
                self.assertEqual({"iptables", "ip6tables"}, set(record["completed"]))
                self.assertEqual((self.directory,), kwargs["pass_fds"])
                raise failure
            return subprocess.CompletedProcess(args, 0, stdout=b"")

        self.commands.side_effect = interrupt
        with self.assertRaises(subprocess.CalledProcessError):
            firewall_boot.restore("networking")
        original = (firewall_boot.STATE / "pending.json").read_bytes()
        self.observe.side_effect = [self.input, self.metadata]
        self.commands.reset_mock()
        with self.assertRaisesRegex(ValueError, "unresolved issued step"):
            firewall_boot.restore("networking")
        self.assertEqual(2, self.commands.call_count)
        self.assertEqual(original, (firewall_boot.STATE / "pending.json").read_bytes())

    def test_standard_durable_final_readback_supersedes_the_initial_site_rule_readbacks(self):
        original = "fab85c4e-95e3-469f-8044-eced1099a79e"
        empty = hashlib.sha256(b"").hexdigest()
        final = hashlib.sha256(f'["{empty}", "{empty}"]'.encode()).hexdigest()
        self.binding["standard"] = self.standard
        existing = dict(schema=1, operationId=original, binding=self.binding, issued=None,
                        completed={"iptables": "a" * 64, "ip6tables": "b" * 64, firewall_boot.STANDARD: final})
        firewall_boot.publish(self.directory, existing)
        self.assertEqual("1 0", firewall_boot.restore("networking"))
        args = [call.args[0] for call in self.commands.call_args_list]
        self.assertEqual([["/usr/sbin/iptables-restore", "--test"], ["/usr/sbin/ip6tables-restore", "--test"],
                          ["/usr/sbin/iptables-save"], ["/usr/sbin/ip6tables-save"]], args)
        self.assertTrue((firewall_boot.STATE / (original + ".json")).exists())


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
        python.write_text('#!/bin/sh\nif [ "$3" = - ]; then echo "launcher $4" >> "$COMMAND_LOG"; fi\n')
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
                                         "systemctl stop firewall.service", "launcher prepare"])
                    else:
                        expected.append("launcher cancel")
                    self.assertEqual(expected, self.commands.read_text().splitlines())


if __name__ == "__main__":
    unittest.main()
