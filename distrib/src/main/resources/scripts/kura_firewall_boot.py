# SPDX-License-Identifier: EPL-2.0
"""Validate the legacy boot rule pair before either family is restored."""
from contextlib import ExitStack
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys


SITE = Path('/etc/sysconfig')
MARKERS = (Path('/etc/kura/firewall-owner-agent'),
           Path('/opt/eclipse/kura/framework/firewall-owner-agent'))
FAMILIES = ('iptables', 'ip6tables')
ENVIRONMENT = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'}
SAFE_OPEN = os.O_CLOEXEC | os.O_NOFOLLOW


def stamp(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_gid,
            value.st_nlink, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def snapshot(name, directory, metadata_only):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | SAFE_OPEN, dir_fd=directory)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or before.st_mode & 0o022
                or before.st_nlink != 1):
            raise ValueError(f'Unsafe site firewall rule file: {name}')
        raw = None if metadata_only else stream.read(before.st_size + 1)
        current = os.stat(name, dir_fd=directory, follow_symlinks=False)
        signature = stamp(before)
        if ((raw is not None and len(raw) != before.st_size)
                or signature != stamp(os.fstat(stream.fileno())) or signature != stamp(current)):
            raise ValueError(f'Site firewall rule file changed: {name}')
        return raw, signature


def snapshots(*, metadata_only=False):
    with ExitStack() as stack:
        parent = None
        for part in SITE.parts:
            try:
                fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | SAFE_OPEN, dir_fd=parent)
            except FileNotFoundError:
                return (None, None)
            stack.callback(os.close, fd)
            before = os.fstat(fd)
            if before.st_uid != 0 or before.st_mode & 0o022:
                raise ValueError('Unsafe site firewall rule directory')
            parent = fd
        return tuple(snapshot(name, parent, metadata_only) for name in FAMILIES)


def agent_owns_firewall():
    return any(os.path.lexists(path) for path in MARKERS)


def restore(profile):
    if agent_owns_firewall():
        return 'owned'
    captured = snapshots()
    operations = []
    for name, original in zip(FAMILIES, captured, strict=True):
        if original is None:
            continue
        raw, _ = original
        if profile == 'firewall-only' and (b'ETH_INTERFACE_' in raw or b'WIFI_INTERFACE_' in raw):
            print(f'Skipping placeholder firewall rules: {SITE / name}', file=sys.stderr)
            continue
        binary = shutil.which(name + '-restore', path=ENVIRONMENT['PATH'])
        if binary is None:
            if profile == 'firewall-only':
                print(f'Skipping {SITE / name}: {name}-restore is not available', file=sys.stderr)
                continue
            raise ValueError(f'Missing {name}-restore')
        operations.append((name, binary, raw))
    for _, binary, raw in operations:
        subprocess.run([binary, '--test'], input=raw, env=ENVIRONMENT, stdout=sys.stderr, check=True, timeout=30)
    original = tuple((None, item[1]) if item is not None else None for item in captured)
    if snapshots(metadata_only=True) != original:
        raise ValueError('Site firewall inputs changed during boot preflight')
    if agent_owns_firewall():
        return 'owned'
    for name, binary, raw in operations:
        if agent_owns_firewall():
            raise ValueError(f'Firewall ownership changed before restoring {name}')
        subprocess.run([binary], input=raw, env=ENVIRONMENT, stdout=sys.stderr, check=True, timeout=30)
    # The standard launcher uses the same observed bytes for its forwarding choice.
    return ' '.join('1' if item and b'-A forward-kura' in item[0] else '0' for item in captured)


if __name__ == '__main__':
    try:
        if os.geteuid() != 0 or len(sys.argv) != 2 or sys.argv[1] not in ('networking', 'firewall-only'):
            raise ValueError('Invalid site firewall boot entrypoint')
        print(restore(sys.argv[1]))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f'Cannot restore site firewall rules: {error}', file=sys.stderr)
        sys.exit(1)
