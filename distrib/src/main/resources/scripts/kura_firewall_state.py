#!/usr/bin/env python3
# Copyright (c) 2026 YOFC IOT and others
# SPDX-License-Identifier: EPL-2.0
"""Provision the legacy Main's private rule storage without migrating site files."""

import fcntl
import grp
import os
from pathlib import Path
import pwd
import stat
import sys
import tempfile


def check_directory(path, uid, gid, mode=None):
    info = path.lstat()
    permissions = stat.S_IMODE(info.st_mode)
    unsafe_mode = bool(permissions & 0o022) if mode is None else permissions != mode
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_gid != gid or unsafe_mode:
        raise RuntimeError(f'Unsafe firewall state directory: {path}')


def provision(state, uid, gid):
    if uid == 0 or gid == 0:
        raise RuntimeError('The firewall state requires a dedicated service account')
    for path in reversed(state.parents):
        check_directory(path, 0, 0)
    try:
        state.mkdir(mode=0o755)
    except FileExistsError:
        pass
    check_directory(state, 0, 0, 0o755)
    parent = os.open(state.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)

    root_dir = os.open(state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(root_dir, fcntl.LOCK_EX)
        for name in ('boot-restore', 'publication'):
            directory = state / name
            directory.mkdir(mode=0o700, exist_ok=True)
            check_directory(directory, 0, 0, 0o700)
        os.fsync(root_dir)
        rules = state / 'rules'
        if os.path.lexists(rules):
            check_directory(rules, uid, gid, 0o700)
            return
        staged = Path(tempfile.mkdtemp(prefix='.rules-', dir=state))
        try:
            os.chown(staged, uid, gid, follow_symlinks=False)
            os.rename(staged, rules)
        finally:
            if staged.exists():
                staged.rmdir()
        os.fsync(root_dir)
    finally:
        os.close(root_dir)


if __name__ == '__main__':
    if len(sys.argv) != 1 or os.geteuid() != 0:
        raise SystemExit('Firewall state setup requires Root and takes no arguments')
    account = pwd.getpwnam('kurad')
    group = grp.getgrnam('kurad')
    if account.pw_gid != group.gr_gid:
        raise SystemExit('Unexpected firewall service group')
    os.umask(0o022)
    provision(Path('/var/lib/kura-legacy-firewall'), account.pw_uid, account.pw_gid)
