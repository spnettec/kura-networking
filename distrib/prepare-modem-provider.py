#!/usr/bin/env python3
# SPDX-License-Identifier: EPL-2.0
"""Publish the exact built provider alongside its Debian payload."""
from hashlib import file_digest
import json
from pathlib import Path
import sys
from zipfile import ZipFile


def write_cohort(jar, output):
    with ZipFile(jar) as archive:
        raw = archive.read('META-INF/MANIFEST.MF').decode().replace('\r\n', '\n').replace('\n ', '')
        fields = raw.split('\n\n', 1)[0].splitlines()
        if ('Kura-Modem-Protocol: 1' not in fields
                or not any(line.startswith('Bundle-SymbolicName: org.eclipse.kura.linux.net;') for line in fields)
                or b'/opt/eclipse/kura/bin/kura_modem_driver.py' not in archive.read(
                    'org/eclipse/kura/linux/net/modem/UsbModemDriver.class')):
            raise ValueError('Staged Networking provider does not implement the paired modem protocol')
    with jar.open('rb') as source:
        proof = dict(schema=1, modemProtocol=1, provider=jar.name,
                     sha256=file_digest(source, 'sha256').hexdigest())
    output.write_text(json.dumps(proof, sort_keys=True) + '\n')


def embed_preinst(control):
    token = 'raise RuntimeError("Kura modem broker admission was not embedded")'
    preinst = control.read_text()
    if preinst.count(token) != 1:
        raise ValueError('Expected exactly one Networking admission script placeholder')
    helper = Path(__file__).with_name('verify-modem-broker.py').read_text()
    control.write_text(preinst.replace(token, helper.rstrip()))


if __name__ == '__main__':
    if len(sys.argv) != 4:
        raise SystemExit('Expected the staged Networking JAR, proof path and staged preinst')
    write_cohort(Path(sys.argv[1]), Path(sys.argv[2]))
    embed_preinst(Path(sys.argv[3]))
