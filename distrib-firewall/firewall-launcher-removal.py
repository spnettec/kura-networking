# SPDX-License-Identifier: EPL-2.0
"""Retire only the vendor enablement links observed by the approved prerm."""
import json
import os
from pathlib import Path
import stat
import sys
import tempfile

STATE = Path('/var/lib/kura-legacy-firewall')
RECORD = STATE / 'launcher-removal.json'
LINKS = tuple(Path(base) / 'systemd/system/multi-user.target.wants/firewall.service'
              for base in ('/etc', '/run'))
VENDOR = {'/usr/lib/systemd/system/firewall.service', '/lib/systemd/system/firewall.service'}


def directory(path):
    for part in (*reversed(path.parents), path):
        info = part.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('Unprotected firewall launcher directory')


def sync(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def link_stamp(path):
    try:
        directory(path.parent)
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISLNK(info.st_mode) or info.st_uid != 0:
        return None
    target = os.readlink(path)
    if os.path.normpath(os.path.join(path.parent, target)) not in VENDOR:
        return None
    return [info.st_dev, info.st_ino, info.st_ctime_ns, target]


def load():
    try:
        fd = os.open(RECORD, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, 'rb') as stream:
        meta = os.fstat(stream.fileno())
        if (not stat.S_ISREG(meta.st_mode) or stat.S_IMODE(meta.st_mode) != 0o600
                or meta.st_uid != 0 or meta.st_gid != 0 or meta.st_nlink != 1 or not 0 < meta.st_size <= 4096):
            raise ValueError('Invalid firewall launcher removal record')
        row = json.loads(stream.read(4097))
    root = Path('/').stat()
    if (not isinstance(row, dict) or set(row) != {'root', 'links'} or row['root'] != [root.st_dev, root.st_ino]
            or not isinstance(row['links'], dict) or not set(row['links']) <= set(map(str, LINKS))):
        raise ValueError('Unpaired firewall launcher removal record')
    for stamp in row['links'].values():
        if not (isinstance(stamp, list) and len(stamp) == 4 and all(type(n) is int for n in stamp[:3])
                and isinstance(stamp[3], str)):
            raise ValueError('Invalid recorded firewall enablement link')
    return row


def maintain(action):
    if action not in ('prepare', 'cancel', 'finish') or os.geteuid() != 0:
        raise ValueError('Invalid firewall launcher removal action')
    try:
        directory(STATE)
    except FileNotFoundError:
        if action == 'prepare':
            raise
        return
    row = load()
    if action == 'prepare':
        if row is not None:
            return  # Continue the original observation if dpkg resumes prerm.
        links = {str(path): stamp for path in LINKS if (stamp := link_stamp(path)) is not None}
        if not links:
            return
        root = Path('/').stat()
        fd, temp = tempfile.mkstemp(prefix='.launcher-removal-', dir=STATE)
        try:
            with os.fdopen(fd, 'w') as out:
                json.dump({'root': [root.st_dev, root.st_ino], 'links': links}, out)
                out.flush()
                os.fsync(out.fileno())
            os.replace(temp, RECORD)
            sync(STATE)
        finally:
            if os.path.lexists(temp):
                os.unlink(temp)
    elif row is not None:
        if action == 'finish':
            for path in LINKS:
                expected = row['links'].get(str(path))
                if expected and link_stamp(path) == expected:
                    try:
                        path.stat()
                    except FileNotFoundError:
                        path.unlink()
                        sync(path.parent)
        RECORD.unlink()
        sync(STATE)


if __name__ == '__main__':
    try:
        maintain(sys.argv[1])
    except (OSError, ValueError) as error:
        sys.exit('Firewall launcher removal: ' + str(error))
