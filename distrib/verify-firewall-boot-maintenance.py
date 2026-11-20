# SPDX-License-Identifier: EPL-2.0
"""Read the retained boot restore gate from an installed or incoming control script."""
import fcntl
import os
from pathlib import Path
import stat
import sys


STATE = Path('/var/lib/kura-legacy-firewall/boot-restore')
ACTIONS = {
    'preinst': {'install', 'upgrade'},
    'prerm': {'remove', 'upgrade', 'failed-upgrade', 'deconfigure'},
    'postinst': {'configure', 'abort-remove', 'abort-upgrade', 'abort-deconfigure'},
    'postrm': {'remove', 'purge'},
}
ABORT = {'abort-remove', 'abort-upgrade', 'abort-deconfigure'}


def pending_restore():
    for path in (*reversed(STATE.parents), STATE):
        try:
            info = path.lstat()
        except FileNotFoundError:
            return False
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('Unsafe firewall boot restore directory')
    fd = os.open(STATE, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_DIRECTORY)
    try:
        before = os.fstat(fd)
        if (before.st_uid != 0 or before.st_gid != 0 or stat.S_IMODE(before.st_mode) != 0o700
                or not os.path.samestat(before, STATE.lstat())):
            raise ValueError('Unsafe firewall boot restore directory')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            os.stat('pending.json', dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return False
        return True
    finally:
        os.close(fd)


def check(hook, action):
    if action not in ACTIONS[hook]:
        return
    if (os.geteuid() != 0 or os.environ.get('DPKG_ROOT', '') not in ('', '/')
            or os.environ.get('DPKG_ADMINDIR', '/var/lib/dpkg') != '/var/lib/dpkg'):
        raise ValueError('Unpaired Debian package Root')
    if pending_restore():
        if hook == 'postinst' and action in ABORT:
            print('preserve')
            return
        raise ValueError('Original firewall boot restore is pending')


if __name__ == '__main__':
    try:
        check(*sys.argv[1:])
    except (ValueError, OSError) as error:
        print(f'Cannot maintain Networking packages: {error}', file=sys.stderr)
        sys.exit(1)
