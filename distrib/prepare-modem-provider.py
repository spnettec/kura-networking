#!/usr/bin/env python3
# SPDX-License-Identifier: EPL-2.0
"""Publish the exact built provider alongside its Debian payload."""
import argparse
from hashlib import file_digest
import json
from pathlib import Path
from zipfile import ZipFile


def write_cohort(jar, output, bundle, protocol, implementation, client):
    with ZipFile(jar) as archive:
        raw = archive.read('META-INF/MANIFEST.MF').decode().replace('\r\n', '\n').replace('\n ', '')
        fields = raw.split('\n\n', 1)[0].splitlines()
        if (f'Kura-{protocol}-Protocol: 1' not in fields
                or not any(line.startswith(f'Bundle-SymbolicName: {bundle};') for line in fields)
                or client not in archive.read(implementation)):
            raise ValueError(f'Staged Networking provider does not implement the paired {protocol} protocol')
    with jar.open('rb') as source:
        proof = {'schema': 1, protocol.lower() + 'Protocol': 1, 'provider': jar.name,
                 'sha256': file_digest(source, 'sha256').hexdigest()}
    output.write_text(json.dumps(proof, sort_keys=True) + '\n')


def embed_preinst(control):
    token = 'raise RuntimeError("Kura modem broker admission was not embedded")'
    preinst = control.read_text()
    if preinst.count(token) != 1:
        raise ValueError('Expected exactly one Networking admission script placeholder')
    helper = Path(__file__).with_name('verify-modem-broker.py').read_text()
    control.write_text(preinst.replace(token, helper.rstrip()))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('modem_jar', type=Path)
    parser.add_argument('modem_proof', type=Path)
    parser.add_argument('preinst', type=Path)
    parser.add_argument('--bind-jar', type=Path)
    parser.add_argument('--bind-proof', type=Path)
    args = parser.parse_args()
    if bool(args.bind_jar) != bool(args.bind_proof):
        parser.error('Provide both the staged BIND JAR and its proof destination')
    write_cohort(args.modem_jar, args.modem_proof, 'org.eclipse.kura.linux.net', 'Modem',
                 'org/eclipse/kura/linux/net/modem/UsbModemDriver.class',
                 b'/opt/eclipse/kura/bin/kura_modem_driver.py')
    if args.bind_jar:
        write_cohort(args.bind_jar, args.bind_proof, 'org.eclipse.kura.linux.systemd.provider', 'Bind',
                     'org/eclipse/kura/internal/linux/systemd/net/dns/LinuxDnsServerSystemD.class',
                     b'/opt/eclipse/kura/bin/kura_bind_service.py')
    embed_preinst(args.preinst)
