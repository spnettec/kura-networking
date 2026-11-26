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
FIREWALL_RECEIPT = Path('/var/lib/kura-legacy-firewall/firewall-only-capability')
FIREWALL_ENABLED = b'# Kura firewall-only package capability '
FIREWALL_REMOVED = b'# Kura firewall-only package removal '
SEPARATOR = b'\n\n'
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


def read_record(receipt, pattern, size):
    for path in reversed(receipt.parents):
        try:
            info = path.lstat()
        except FileNotFoundError:
            return None
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                'Unsafe capability state directory')
    try:
        fd = os.open(receipt, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0 and info.st_nlink == 1
                and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size == size,
                'Unsafe capability record')
        data = stream.read(size + 1)
    require(re.fullmatch(pattern, data), 'Invalid capability record')
    return data[:-1].decode('ascii')


def state_token():
    return read_record(RECEIPT, rb'[a-f0-9]{32}\n', 33)


def firewall_record():
    # The origin remains durable across interrupted configuration or removal.
    data = read_record(FIREWALL_RECEIPT, rb'[IL]:[a-f0-9]{32}\n', 35)
    if data is None:
        return None, None
    origin, token = data.split(':', 1)
    return origin, token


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


def remove_block(original, block):
    prefix, _, suffix = original.partition(block)
    return prefix + (SEPARATOR if suffix and not suffix.startswith(SEPARATOR) else b'') + suffix


def firewall_block(original, header, token, value):
    if header not in original:
        return b''
    expected = SEPARATOR + header + token.encode('ascii') + b'\n' + FLAGS[1] + b'=' + value + b'\n'
    require(token and original.count(header) == original.count(expected) == 1,
            'Firewall-only capability block does not match its Root record')
    return expected


def edit_firewall_only(original, operation, token, networking_token):
    if HEADER in original:
        require(networking_token, 'Networking removal block lacks its Root record')
        edit_properties(original, 'restore', networking_token)  # Validate the peer without editing it.
    enabled = firewall_block(original, FIREWALL_ENABLED, token, b'true')
    removed = firewall_block(original, FIREWALL_REMOVED, token, b'false')
    if operation == 'remove' and not removed:
        return original + SEPARATOR + FIREWALL_REMOVED + token.encode('ascii') + b'\n' + FLAGS[1] + b'=false\n'
    if operation in ('install', 'upgrade', 'reinstall') and removed:
        original = remove_block(original, removed)
    if operation == 'install' and not enabled:
        return original + SEPARATOR + FIREWALL_ENABLED + token.encode('ascii') + b'\n' + FLAGS[1] + b'=true\n'
    return original


def edit_networking(original, operation, token, firewall_token):
    enabled = firewall_block(original, FIREWALL_ENABLED, firewall_token, b'true')
    removed = firewall_block(original, FIREWALL_REMOVED, firewall_token, b'false')
    require(not enabled or removed, 'Firewall-only still owns its active capability block')
    if HEADER in original:
        require(token, 'Networking removal block lacks its Root record')
        edit_properties(original, 'restore', token)
    if operation == 'disable':
        return edit_properties(original, operation, token)
    if removed:
        original = remove_block(original, removed)
    if enabled:
        original = remove_block(original, enabled)
    if operation in ('enable', 'restore'):
        return edit_properties(original, operation, token)
    return original


def identity(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def update_as_daemon(profile, operation, token, peer):
    edit = edit_networking if profile == 'networking' else edit_firewall_only
    require(os.geteuid() != 0, 'Run application property changes as kurad')
    try:
        fd = os.open(PROPERTIES, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        if operation in ('enable', 'install'):
            replace(PROPERTIES, edit(b'', operation, token, peer), 0o600, -1, lambda: check_missing(PROPERTIES))
        return
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_uid == os.geteuid(),
                'Unsafe application properties; retain the original file')
        original = stream.read()
        require(identity(os.fstat(stream.fileno())) == identity(before), 'Application properties changed while reading')
    updated = edit(original, operation, token, peer)
    if updated == original:
        return

    def check_original():
        require(identity(PROPERTIES.lstat()) == identity(before), 'Application properties changed; retain the original file')

    replace(PROPERTIES, updated, stat.S_IMODE(before.st_mode), before.st_gid, check_original)


def update(profile, operation, token=None, peer=None):
    # The unprivileged process receives the code and record tokens, without package-state access.
    subprocess.run(['/usr/sbin/runuser', '-u', 'kurad', '--', '/usr/bin/python3', '-I', '-B', '-',
                    'edit', profile, operation, token or '', peer or ''], input=Path(__file__).read_bytes(), check=True)


def begin(receipt, prefix=''):
    token = uuid.uuid4().hex
    data = (prefix + token + '\n').encode('ascii')
    replace(receipt, data, 0o600, 0, lambda: check_missing(receipt))
    return token


def retire(receipt):
    receipt.unlink()
    fsync_directory(receipt.parent)


def configure_networking(action):
    token = state_token()
    firewall_before = firewall_record()
    _, firewall_token = firewall_before
    if action == 'remove':
        update('networking', 'disable', token or begin(RECEIPT), firewall_token)
        return
    if token:
        operation = 'restore'
    else:
        operation = 'enable' if action == 'install' else 'retain'
    update('networking', operation, token, firewall_token)
    if token:
        require(state_token() == token, 'Networking capability record changed')
        retire(RECEIPT)
    if firewall_token:
        require(firewall_record() == firewall_before, 'Firewall-only capability record changed')
        retire(FIREWALL_RECEIPT)


def configure_firewall_only(action):
    origin, token = firewall_record()
    peer = state_token()
    if not token and action in ('install', 'remove'):
        origin = 'I' if action == 'install' else 'L'
        token = begin(FIREWALL_RECEIPT, origin + ':')
    operation = 'reinstall' if action == 'install' and origin == 'L' else action
    update('firewall-only', operation, token, peer)


def main(args):
    if len(args) == 5 and args[0] == 'edit':
        _, profile, operation, token, peer = args
        operations = {'networking': ('enable', 'disable', 'restore', 'retain'),
                      'firewall-only': ('install', 'upgrade', 'reinstall', 'remove', 'check')}
        require(profile in operations and operation in operations[profile]
                and (not token or re.fullmatch('[a-f0-9]{32}', token))
                and (not peer or re.fullmatch('[a-f0-9]{32}', peer))
                and (operation not in ('disable', 'restore', 'install', 'remove', 'reinstall') or token), 'Invalid capability edit')
        update_as_daemon(profile, operation, token, peer)
    else:
        require(os.geteuid() == 0 and os.environ.get('DPKG_ROOT', '') in ('', '/')
                and os.environ.get('DPKG_ADMINDIR', '/var/lib/dpkg') == '/var/lib/dpkg',
                'Capability package actions require the canonical package Root')
        if args == ['removal-pending']:
            print('restore' if state_token() else 'retain')
            return
        if args == ['firewall-only', 'bootstrap-mode']:
            # Both records survive dpkg purge and must be validated even when one exists.
            origin, _ = firewall_record()
            peer = state_token()
            print('retain' if origin or peer else 'bootstrap')
            return
        profile = 'networking'
        if len(args) == 2 and args[0] == 'firewall-only':
            profile, args = args[0], args[1:]
        require(len(args) == 1 and (args[0] in ('install', 'upgrade', 'remove') or (profile == 'firewall-only' and args[0] == 'check')),
                'Invalid capability package action')
        configure = configure_networking if profile == 'networking' else configure_firewall_only
        configure(args[0])


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except (OSError, RuntimeError, subprocess.CalledProcessError) as exc:
        sys.exit('Kura capabilities: ' + str(exc))
