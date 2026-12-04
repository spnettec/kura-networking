#!/usr/bin/env python3
# Copyright (c) 2026 YOFC IOT and others
# SPDX-License-Identifier: EPL-2.0
"""Manage the packaged Kura service drop-in and its reviewed predecessor."""
from hashlib import sha256
import os
from pathlib import Path
import stat
import sys
import tempfile

# Reviewed predecessor drop-ins that an upgrade may replace without explicit review.
LEGACY_SHA256 = ('eb1079ba9bc662b196ef873cfc860cc1b53ab3b50813c2ee4437352c4cd65b18',
                '06589b8dede5926f63d760ec0a94a51aa6ef6ce6ddffee1c78dfcf978ec30473')


def main(action):
    if action not in {'install', 'upgrade', 'check', 'remove'} or os.geteuid() != 0:
        raise RuntimeError('Invalid networking unit action')
    source = Path(__file__).resolve().with_name('kura-networking.conf')
    expected = source.read_bytes()
    parent = Path('/usr/lib/systemd/system/kura.service.d')
    # The vendor systemd hierarchy is fixed; do not follow a replaced child.
    for ancestor in (parent.parent, *parent.parent.parents):
        value = ancestor.lstat()
        if not stat.S_ISDIR(value.st_mode) or value.st_uid != 0 or value.st_mode & 0o022:
            raise RuntimeError('Unsafe systemd vendor directory')
    if os.path.lexists(parent):
        value = parent.lstat()
        if not stat.S_ISDIR(value.st_mode) or value.st_uid != 0 or value.st_mode & 0o022:
            raise RuntimeError('Unsafe Kura service directory')
    elif action in {'install', 'upgrade'}:
        parent.mkdir(mode=0o755)
    else:
        return
    target = parent / source.name
    exists = os.path.lexists(target)
    current = None
    if exists:
        value = target.lstat()
        if (not stat.S_ISREG(value.st_mode) or value.st_uid != 0 or value.st_gid != 0
                or value.st_nlink != 1 or stat.S_IMODE(value.st_mode) != 0o644 or value.st_size > 4096):
            raise RuntimeError('Unsafe networking service drop-in')
        current = target.read_bytes()
        if current != expected and (action != 'upgrade' or sha256(current).hexdigest() not in LEGACY_SHA256):
            raise RuntimeError('Modified networking service drop-in requires explicit review')
    if action == 'check' or (action == 'install' and exists) or (action == 'remove' and not exists):
        return
    if action == 'remove':
        target.unlink()
    elif current != expected:
        fd, temporary = tempfile.mkstemp(prefix='.kura-networking-', dir=parent)
        try:
            with os.fdopen(fd, 'wb') as stream:
                os.fchown(stream.fileno(), 0, 0)
                os.fchmod(stream.fileno(), 0o644)
                stream.write(expected)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, target)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
    directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) == 2 else '')
