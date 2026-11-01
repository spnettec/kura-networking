#!/usr/bin/env python3
"""No host network commands, snapshot rewrites, or automatic writer authorization."""
from pathlib import Path
import re
import shutil
import sys
import zipfile

BUNDLES = {
    'org.eclipse.kura.management.bridge': '5s',
    'org.eclipse.kura.netplan': '5s',
    'org.eclipse.kura.net.configuration': '4s',
    'org.eclipse.kura.rest.network.configuration.provider': '5s',
    'org.eclipse.kura.rest.network.status.provider': '5s',
}


def stage(build, version):
    if not re.fullmatch(r'[0-9][a-zA-Z0-9.+~:-]*', version):
        raise ValueError('Invalid package version')
    root, control = build / 'root', build / 'control'
    for folder in (root, control):
        if folder.is_symlink():
            raise ValueError('Refusing symlink build output')
        if folder.exists():
            shutil.rmtree(folder)
        folder.mkdir(parents=True)
    seen = set()
    for jar in sorted((build / 'plugins').glob('*.jar')):
        with zipfile.ZipFile(jar) as archive:
            text = archive.read('META-INF/MANIFEST.MF').decode().replace('\r\n', '\n')
        text = re.sub(r'\n ', '', text)
        headers = dict(line.split(': ', 1) for line in text.split('\n\n', 1)[0].splitlines() if ': ' in line)
        name = headers['Bundle-SymbolicName'].split(';', 1)[0]
        if name not in BUNDLES or name in seen:
            raise ValueError('Unexpected or duplicate bundle: ' + name)
        seen.add(name)
        destination = root / 'opt/eclipse/kura/siblings/networking-netplan' / BUNDLES[name]
        destination.mkdir(parents=True, exist_ok=True)
        shutil.copy2(jar, destination / jar.name)
    if seen != BUNDLES.keys():
        raise ValueError('Missing required bundles: ' + str(BUNDLES.keys() - seen))
    (control / 'control').write_text(f'''Package: kura-networking-netplan
Version: {version}
Section: misc
Priority: optional
Architecture: all
Maintainer: YOFC Kura maintainers
Depends: kura-core-netplan (>= 6.0.0~), kura-core-netplan (<< 7.0.0~), netplan.io, systemd
Conflicts: kura-networking, kura-firewall-only
Description: Kura bridge and Netplan agent adapter
 Installs OSGi adapters only. Does not acquire or change OS network ownership.
''')
    (control / 'prerm').write_text('''#!/bin/sh
set -eu
case "${1:-}" in
  remove|upgrade|deconfigure)
    if [ -d /run/systemd/system ]; then systemctl stop kura-netplan.service; fi
    ;;
esac
''')
    (control / 'prerm').chmod(0o755)
    # No mutable registry or network install/uninstall scripts. The core generator discovers siblings.
    print('Staged five Netplan adapter bundles; no network lifecycle actions')


if __name__ == '__main__':
    stage(Path(sys.argv[1]), sys.argv[2])
