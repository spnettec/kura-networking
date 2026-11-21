# SPDX-License-Identifier: EPL-2.0
import fcntl
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest


HELPER = Path(__file__).resolve().parents[1] / 'distrib/src/main/resources/scripts/sibling_registry.sh'


@unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'uses a private Root-owned Linux fixture')
class RegistryWaiterTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='sibling-registry-', dir='/run')
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.helper = self.base / 'registry.sh'
        # Redirect the fixed package base only. Exercise the shipped flock and file operations.
        script = HELPER.read_text()
        self.assertEqual(script.count('/opt/eclipse'), 1)
        self.helper.write_text(script.replace('/opt/eclipse', str(self.base)))
        self.physical = self.base / 'kura_current'
        self.framework = self.physical / 'framework'
        self.framework.mkdir(parents=True)
        (self.base / 'kura').symlink_to(self.physical)
        self.registry = self.framework / 'sibling-install-order'
        self.registry.write_text('deployment\n')
        self.lock = self.framework / 'sibling-install-order.lock'

    def holder(self):
        stream = self.lock.open('xb')
        self.addCleanup(stream.close)
        fcntl.flock(stream, fcntl.LOCK_EX)
        return stream

    def start(self, action, name):
        proc = subprocess.Popen(['bash', '-ec', 'source "$1"; update_sibling_registry "$2" "$3" "$4" kura',
                                 'waiter', self.helper, action, name, self.base])
        def reap():
            if proc.poll() is None:
                proc.kill()
            proc.wait()
        self.addCleanup(reap)
        return proc

    def wait_for_lock(self, holder, processes):
        # Confirm that all flock calls reached this inode's kernel wait queue.
        st = os.fstat(holder.fileno())
        for _ in range(250):
            waiting = []
            for row in Path('/proc/locks').read_text().splitlines():
                fields = row.split()
                if fields[1:5] != ['->', 'FLOCK', 'ADVISORY', 'WRITE']:
                    continue
                major, minor, ino = fields[6].split(':')
                if (int(major, 16), int(minor, 16), int(ino)) == (os.major(st.st_dev), os.minor(st.st_dev), st.st_ino):
                    waiting.append(fields[5])
            self.assertTrue(all(proc.poll() is None for proc in processes))
            if len(waiting) == len(processes):
                return
            time.sleep(0.02)
        self.fail('registry calls did not queue on the original lock')

    def check_replacement(self, replace_directory):
        original = self.holder()
        waiters = [self.start('install', 'stale'), self.start('remove', 'deployment'), self.start('check', 'wires')]
        self.wait_for_lock(original, waiters)
        if replace_directory:
            self.framework.rename(self.physical / 'retired-framework')
            self.framework.mkdir()
            self.registry.write_text('deployment\n')
        else:
            self.lock.rename(self.framework / 'retired-lock')
        current = self.holder()
        initial = self.registry.stat()
        fresh = self.start('install', 'current')
        self.wait_for_lock(current, [fresh])
        original.close()
        self.assertEqual([proc.wait(timeout=5) for proc in waiters], [1, 1, 1])
        self.assertEqual(self.registry.read_bytes(), b'deployment\n')
        self.assertEqual(self.registry.stat().st_ctime_ns, initial.st_ctime_ns)
        self.assertEqual(self.registry.stat().st_ino, initial.st_ino)
        self.assertFalse(list(self.framework.glob('.sibling-install-order.*')))
        self.assertIsNone(fresh.poll())
        current.close()
        self.assertEqual(fresh.wait(timeout=5), 0)
        self.assertEqual(self.registry.read_bytes(), b'deployment\ncurrent\n')

    def test_waiters_reject_a_replaced_framework(self):
        self.check_replacement(True)

    def test_waiters_reject_a_replaced_lock_in_the_same_framework(self):
        self.check_replacement(False)


if __name__ == '__main__':
    unittest.main()
