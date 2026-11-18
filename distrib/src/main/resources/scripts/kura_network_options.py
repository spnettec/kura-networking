#!/usr/bin/env python3
# Copyright (c) 2026 YOFC IOT and others
# SPDX-License-Identifier: EPL-2.0

"""Suspend package capability flags while preserving administrator settings."""
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import uuid

STATE = Path('/var/lib/kura-networking')
RECEIPT = STATE / 'capabilities-removed'
PROPERTIES = Path('/opt/eclipse/kura/user/kura_custom.properties')
FLAGS = (b'kura.have.net.admin', b'kura.have.firewall.admin')
HEADER = b'# Kura Networking package removal '


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def fsync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def state_token():
    for path in (*reversed(STATE.parents), STATE):
        info = path.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                'Unsafe Networking state directory')
    try:
        fd = os.open(RECEIPT, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0 and info.st_nlink == 1
                and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size == 33,
                'Unsafe Networking capability removal record')
        data = stream.read(34)
    require(re.fullmatch(rb'[a-f0-9]{32}\n', data), 'Invalid Networking capability removal record')
    return data[:-1].decode('ascii')


def replace(path, data, mode, group, check):
    fd, temporary = tempfile.mkstemp(prefix='.kura-network-options-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            os.fchown(stream.fileno(), -1, group)
            os.fchmod(stream.fileno(), mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        check()
        os.replace(temporary, path)
        fsync_directory(path.parent)
    finally:
        if os.path.lexists(temporary):
            os.unlink(temporary)


def check_missing(path):
    require(not os.path.lexists(path), 'Networking capability state appeared during the update')


def edit_properties(original, operation, token):
    if operation == 'enable':
        require(HEADER not in original, 'Unexpected Networking removal block')
        for flag in FLAGS:
            pattern = rb'(?m)^#*' + re.escape(flag) + rb'=[^\r\n]*'
            line = flag + b'=true'
            if re.search(pattern, original):
                original = re.sub(pattern, lambda match: line, original)
            else:
                original += (b'\n' if original and not original.endswith(b'\n') else b'') + line + b'\n'
        return original

    # Separate the override from an unterminated or continued last property.
    separator = b'\n\n'
    block = separator + HEADER + token.encode('ascii') + b'\n' + b''.join(flag + b'=false\n' for flag in FLAGS)
    if HEADER not in original:
        return original + block if operation == 'disable' else original
    require(original.count(HEADER) == original.count(block) == 1, 'Networking removal block has changed')
    if operation == 'disable':
        return original
    prefix, _, suffix = original.partition(block)
    # Keep a line boundary when an administrator has appended properties.
    return prefix + separator + suffix if suffix else prefix


def identity(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def update_as_daemon(operation, token):
    require(os.geteuid() != 0, 'Run application property changes as kurad')
    try:
        fd = os.open(PROPERTIES, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        if operation == 'enable':
            replace(PROPERTIES, edit_properties(b'', operation, token), 0o600, -1, lambda: check_missing(PROPERTIES))
        return
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_uid == os.geteuid(),
                'Unsafe application properties; retain the original file')
        original = stream.read()
        require(identity(os.fstat(stream.fileno())) == identity(before), 'Application properties changed while reading')
    updated = edit_properties(original, operation, token)
    if updated == original:
        return

    def check_original():
        require(identity(PROPERTIES.lstat()) == identity(before), 'Application properties changed; retain the original file')

    replace(PROPERTIES, updated, stat.S_IMODE(before.st_mode), before.st_gid, check_original)


def update(operation, token=''):
    # The unprivileged process receives this helper without access to package state.
    subprocess.run(['/usr/sbin/runuser', '-u', 'kurad', '--', '/usr/bin/python3', '-I', '-B', '-',
                    'edit', operation, token], input=Path(__file__).read_bytes(), check=True)


def configure(action):
    require(os.geteuid() == 0, 'Networking package actions require Root')
    token = state_token()
    if action == 'remove':
        if token is None:
            token = uuid.uuid4().hex
            replace(RECEIPT, token.encode('ascii') + b'\n', 0o600, 0, lambda: check_missing(RECEIPT))
        update('disable', token)
    elif token is not None:
        update('restore', token)
        require(state_token() == token, 'Networking capability removal record changed')
        RECEIPT.unlink()
        fsync_directory(STATE)
    elif action == 'install':
        update('enable')


def main(args):
    if len(args) == 3 and args[0] == 'edit':
        _, operation, token = args
        require((operation == 'enable' and not token) or
                (operation in ('disable', 'restore') and re.fullmatch('[a-f0-9]{32}', token)), 'Invalid flag edit')
        update_as_daemon(operation, token)
    else:
        require(len(args) == 1 and args[0] in ('install', 'upgrade', 'remove'), 'Invalid Networking capability action')
        configure(args[0])


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except (OSError, RuntimeError, subprocess.CalledProcessError) as exc:
        sys.exit('Networking capabilities: ' + str(exc))
