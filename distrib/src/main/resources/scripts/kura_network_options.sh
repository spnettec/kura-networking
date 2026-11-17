#!/bin/bash
# Copyright (c) 2026 YOFC IOT and others
# SPDX-License-Identifier: EPL-2.0
set -euo pipefail
[ "${1:-}" = true ] || [ "${1:-}" = false ] || exit 1
# Drop privileges before opening user/: only the two application flags change.
runuser -u kurad -- python3 -I - "$1" <<'PY'
import os
from pathlib import Path
import re
import stat
import sys
import tempfile

path = Path('/opt/eclipse/kura/user/kura_custom.properties')
expected = sys.argv[1]
before = None
if os.path.lexists(path):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_uid != os.geteuid():
        raise RuntimeError('Unsafe application properties; retain the original file')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        opened = os.fstat(stream.fileno())
        if (opened.st_ino, opened.st_dev, opened.st_nlink) != (before.st_ino, before.st_dev, 1):
            raise RuntimeError('Application properties changed while opening')
        original = stream.read()
else:
    original = b''
result = original
for key in (b'kura.have.net.admin', b'kura.have.firewall.admin'):
    pattern = rb'(?m)^#*' + re.escape(key) + rb'=[^\r\n]*'
    line = key + b'=' + expected.encode('ascii')
    if re.search(pattern, result):
        result = re.sub(pattern, lambda match: line, result)
    else:
        result += (b'\n' if result and not result.endswith(b'\n') else b'') + line + b'\n'
if result == original:
    sys.exit(0)
fd, temporary = tempfile.mkstemp(prefix='.kura-network-options-', dir=path.parent)
try:
    with os.fdopen(fd, 'wb') as stream:
        os.fchmod(stream.fileno(), stat.S_IMODE(before.st_mode) if before else 0o600)
        if before:
            os.fchown(stream.fileno(), -1, before.st_gid)
        stream.write(result)
        stream.flush()
        os.fsync(stream.fileno())
    if before:
        current = path.lstat()
        if (current.st_ino, current.st_dev, current.st_mtime_ns, current.st_ctime_ns) != \
                (before.st_ino, before.st_dev, before.st_mtime_ns, before.st_ctime_ns):
            raise RuntimeError('Application properties changed; retain original')
    elif os.path.lexists(path):
        raise RuntimeError('Application properties appeared; retain original')
    os.replace(temporary, path)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
finally:
    if os.path.exists(temporary):
        os.unlink(temporary)
PY
