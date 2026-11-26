# SPDX-License-Identifier: EPL-2.0
"""Embedded admission for provider packages before they unpack their modem bundle."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

ACTOR = Path('/usr/libexec/kura-modem-driver')
LOCATION_ACTOR = Path('/usr/libexec/kura-modem-reset')
REQUIRE_LOCATION = True
REQUIRE_DHCP = True
REQUIRE_BIND = True
UNITS = Path('/usr/lib/systemd/system')
ENVIRONMENT = {'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C'}


def query(*args):
    return subprocess.check_output(['/usr/bin/dpkg-query', *args], env=ENVIRONMENT, timeout=5).decode().strip()


def asset(path):
    for ancestor in path.parents:
        value = ancestor.lstat()
        if value.st_uid != 0 or value.st_mode & 0o022 or not stat.S_ISDIR(value.st_mode):
            raise ValueError('Unsafe Core modem asset directory')
    if query('-S', str(path)) != 'kura-core: ' + str(path):
        raise ValueError('Core does not own the modem asset')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as source:
        value = os.fstat(source.fileno())
        if (not stat.S_ISREG(value.st_mode) or value.st_uid != 0 or value.st_gid != 0
                or value.st_mode & 0o022 or not 0 < value.st_size <= 1024 * 1024 or value.st_nlink != 1):
            raise ValueError('Unsafe Core modem asset')
        raw = source.read(value.st_size + 1)
        if len(raw) != value.st_size:
            raise ValueError('Core modem asset changed while reading')
    return raw


def check():
    state = query('-W', '-f=\x24{db:Status-Status}', 'kura-core')
    if state == 'triggers-pending':
        # A preceding sibling unpack can queue Core's code ownership pass.
        pending = set(query('-W', '-f=\x24{Triggers-Pending}', 'kura-core').split())
        ownership_paths = {'/opt/eclipse/kura/' + path for path in
                           ('siblings', 'libexec/addons', 'console', 'bin/firewall')}
        if not pending or not pending <= ownership_paths:
            raise ValueError('Unexpected pending Core package maintenance')
    elif state not in {'installed', 'unpacked', 'half-configured'}:
        raise ValueError('Core modem broker payload is unavailable')
    check_actor(ACTOR, 'kura-modem-driver', 'kura_modem_driver.py')
    if REQUIRE_LOCATION:
        script = check_actor(LOCATION_ACTOR, 'kura-modem-reset', 'kura_modem_reset.py')
        if b"'paired-outcome'" not in script:
            raise ValueError('Core cannot verify the original persisted modem request')
        if b"'ready-gps'" not in script:
            raise ValueError('Core does not implement the paired modem location protocol')
    if REQUIRE_DHCP:
        script = check_actor(Path('/usr/libexec/kura-dhcp-service'), 'kura-dhcp-service', 'kura_dhcp_service.py')
        if b"'paired-outcome'" not in script:
            raise ValueError('Core cannot verify the persisted DHCP configuration')
    if REQUIRE_BIND:
        script = check_actor(Path('/usr/libexec/kura-bind-service'), 'kura-bind-service', 'kura_bind_service.py')
        if not all(marker in script for marker in (b"'paired-outcome'", b"'compare-config'")):
            raise ValueError('Core cannot verify the persisted BIND request and current configuration')


def check_actor(directory, unit_name, script_name):
    proof = json.loads(asset(directory / 'cohort.json'))
    if (type(proof['schema']) is not int or proof['schema'] != 1
            or not re.fullmatch(r'[0-9a-f]{64}', proof['mainUnitSha256'])):
        raise ValueError('Invalid Core modem broker cohort')
    script_path = directory / script_name
    script = asset(script_path)
    for path, contents in (
        (script_path, script),
        (UNITS / f'{unit_name}.socket', asset(UNITS / f'{unit_name}.socket')),
        (UNITS / f'{unit_name}@.service', asset(UNITS / f'{unit_name}@.service')),
    ):
        if hashlib.sha256(contents).hexdigest() != proof['files'][path.name]:
            raise ValueError('Core modem broker asset fingerprint changed')
    return script


try:
    check()
except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
    sys.exit('Cannot unpack Networking modem provider: first install the paired Core modem brokers. ' + str(error))
