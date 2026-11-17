#!/usr/bin/env python3
# Copyright (c) 2026 YOFC IOT and others
# SPDX-License-Identifier: EPL-2.0
"""Manage only this package's unchanged, Root-owned Kura service drop-in."""
import os
from pathlib import Path
import stat
import sys
import tempfile


def main(action):
    if action not in {'install', 'check', 'remove'} or os.geteuid() != 0:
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
    elif action == 'install':
        parent.mkdir(mode=0o755)
    else:
        return
    target = parent / source.name
    exists = os.path.lexists(target)
    if exists:
        value = target.lstat()
        if (not stat.S_ISREG(value.st_mode) or value.st_uid != 0 or value.st_nlink != 1
                or value.st_mode & 0o022 or target.read_bytes() != expected):
            raise RuntimeError('Modified networking service drop-in requires explicit review')
    if action == 'check' or (action == 'install' and exists) or (action == 'remove' and not exists):
        return
    if action == 'remove':
        target.unlink()
    else:
        fd, temporary = tempfile.mkstemp(prefix='.kura-networking-', dir=parent)
        try:
            with os.fdopen(fd, 'wb') as stream:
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
