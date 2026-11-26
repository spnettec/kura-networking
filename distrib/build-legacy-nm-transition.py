#!/usr/bin/env python3
# Copyright (c) 2026 YOFC IOT and others
# SPDX-License-Identifier: EPL-2.0
"""Build a one-time conffile bridge from an exact current networking deb.

The bridge is only for the old package-owned ordinary NM policy. Install it
with --force-confold, then upgrade to its exact normal base archive. No file is
diverted, relocated or copied from the live system. The normal package remains
free of active NM configuration. dpkg retains the obsolete conffile afterward.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

SOURCE = Path(__file__).resolve().parent
POLICY = 'etc/NetworkManager/conf.d/99-kura-nm.conf'
BEGIN = b'# BEGIN LEGACY NM POLICY GUARD\n'
END = b'# END LEGACY NM POLICY GUARD\n'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'}


def run(*command):
    return subprocess.check_output(command, env=ENV)


def guard(preinst, version):
    if preinst.count(BEGIN) != 1 or preinst.count(END) != 1:
        raise ValueError('The normal preinst must contain exactly one policy guard.')
    start = preinst.index(BEGIN)
    end = preinst.index(END) + len(END)
    binding = ('NM_POLICY_TRANSITION_VERSION=' + shlex.quote(version) + '\n').encode()
    return preinst[:start] + BEGIN + binding + (SOURCE / 'deb/legacy-nm-policy-preinst').read_bytes() + END + preinst[end:]


def build(package, expected_sha256, output):
    if sys.platform != 'linux' or os.geteuid() != 0:
        raise ValueError('Build this archive in a disposable Linux Root packaging environment.')
    info = package.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError('The base archive must be an ordinary single-link file.')
    sha = hashlib.sha256(package.read_bytes()).hexdigest()
    if not re.fullmatch(r'[0-9a-f]{64}', expected_sha256) or sha != expected_sha256:
        raise ValueError('The current base archive SHA256 does not match.')
    name, version, arch = run('dpkg-deb', '-f', str(package), 'Package', 'Version', 'Architecture').decode().splitlines()
    # Multiple-field output includes field names; a single-field query does not.
    name = name.removeprefix('Package: ')
    version = version.removeprefix('Version: ')
    arch = arch.removeprefix('Architecture: ')
    if name != 'kura-networking' or arch != 'all' or '~nmpolicyretain' in version:
        raise ValueError('Expected a normal all-architecture kura-networking candidate.')
    run('dpkg', '--validate-version', version)
    # A hyphen here would move dpkg's final upstream/revision separator.
    bridge_version = version + '~nmpolicyretain1'
    run('dpkg', '--compare-versions', bridge_version, 'lt', version)
    with tarfile.open(fileobj=io.BytesIO(run('dpkg-deb', '--fsys-tarfile', str(package)))) as archive:
        for entry in archive:
            path = Path(entry.name)
            if path.is_absolute() or '..' in path.parts or str(path) == POLICY:
                raise ValueError('Unexpected path or active NM policy in the normal package.')
            if not (entry.isfile() or entry.isdir()) or entry.uid != 0 or entry.gid != 0 or entry.mode & 0o022:
                raise ValueError('Networking code payload must contain only protected Root files/directories.')
    with tarfile.open(fileobj=io.BytesIO(run('dpkg-deb', '--ctrl-tarfile', str(package)))) as archive:
        for entry in archive:
            path = Path(entry.name)
            if path.is_absolute() or '..' in path.parts or not (entry.isfile() or entry.isdir()):
                raise ValueError('Unsafe control archive.')
    output.mkdir(parents=True, exist_ok=True)
    result = output / f'{name}-{bridge_version}_{arch}.deb'
    receipt = result.with_suffix('.json')
    if result.exists() or receipt.exists():
        raise ValueError('Refusing to replace an existing transition artifact.')
    with tempfile.TemporaryDirectory(prefix='kura-nm-policy-') as directory:
        tree = Path(directory) / 'package'
        run('dpkg-deb', '--raw-extract', str(package), str(tree))
        control = tree / 'DEBIAN'
        for filename in ['preinst', 'postinst', 'prerm', 'postrm']:
            if (control / filename).read_bytes() != (SOURCE / 'deb/control' / filename).read_bytes():
                raise ValueError(f'The base {filename} does not match current source.')
        if (control / 'conffiles').exists() and (control / 'conffiles').read_bytes().strip():
            raise ValueError('Unexpected conffiles in the normal package.')
        template = tree / 'opt/eclipse/kura/libexec/addons/networking/99-kura-nm.conf'
        if template.read_bytes() != (SOURCE / 'src/main/resources/scripts/99-kura-nm.conf').read_bytes():
            raise ValueError('The base NM template does not match current source.')
        (control / 'preinst').write_bytes(guard((control / 'preinst').read_bytes(), bridge_version))
        conffiles = control / 'conffiles'
        conffiles.write_text('/' + POLICY + '\n')
        conffiles.chmod(0o644)
        text = (control / 'control').read_text()
        text, changed = re.subn(r'^Version: .+$', 'Version: ' + bridge_version, text, flags=re.MULTILINE)
        if changed != 1:
            raise ValueError('Expected one package Version field.')
        (control / 'control').write_text(text)
        target = tree / POLICY
        parent = tree
        for part in Path(POLICY).parts[:-1]:
            parent /= part
            if not parent.exists():
                parent.mkdir()
                parent.chmod(0o755)
        shutil.copy2(template, target)
        run('dpkg-deb', '--root-owner-group', '--build', str(tree), str(result))
    data = dict(package=str(result), sha256=hashlib.sha256(result.read_bytes()).hexdigest(),
                basePackage=str(package), baseSha256=sha, normalVersion=version,
                transitionVersion=bridge_version, transitionOnly=True,
                requiresForceConfold=True, changesNetworkAuthority=False,
                policyConffile='/' + POLICY)
    with receipt.open('x') as stream:
        stream.write(json.dumps(data, indent=2) + '\n')
    return data


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base-package', required=True, type=Path)
    parser.add_argument('--base-sha256', required=True)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(build(args.base_package, args.base_sha256, args.output), indent=2))
