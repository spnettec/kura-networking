#!/usr/bin/env python3
# SPDX-License-Identifier: EPL-2.0
"""Publish the exact built provider alongside its Debian payload."""
import argparse
from hashlib import file_digest, sha256
import json
import tarfile
from pathlib import Path
from zipfile import ZipFile

FIREWALL_SOURCE_NAME = 'kura-firewall-policy-0.1.19'
FIREWALL_SOURCE_SHA = '2e8a1aa8a4995ed11fdebd4650019a2ef926f8aa6cb3edb3464554a701a68ba8'
FIREWALL_SOURCE_REVISION = 'f30239ba8a5930cef5843787212ead8a70a9e73f'


def firewall_maintenance_source():
    base = Path(__file__).parent
    archive = base / 'src/firewall-policy' / (FIREWALL_SOURCE_NAME + '.crate')
    with archive.open('rb') as source:
        if file_digest(source, 'sha256').hexdigest() != FIREWALL_SOURCE_SHA:
            raise ValueError('Unpaired firewall maintenance source archive')
    with tarfile.open(archive) as source:
        prefix = FIREWALL_SOURCE_NAME + '/'
        vcs = json.load(source.extractfile(prefix + '.cargo_vcs_info.json'))
        if vcs != {'git': {'sha1': FIREWALL_SOURCE_REVISION}, 'path_in_vcs': 'crates/firewall-policy'}:
            raise ValueError('Unpaired firewall maintenance source revision')
        locked = source.extractfile(prefix + 'package-maintenance.py').read()
    installed = (base / 'src/main/resources/scripts/kura_firewall_maintenance.py').read_bytes()
    if installed != locked:
        raise ValueError('Firewall maintenance helper differs from its locked source crate')
    return installed.decode().rstrip()


def write_cohort(jar, output, bundle, protocol, implementation, client, *, policy_hash=None):
    with ZipFile(jar) as archive:
        raw = archive.read('META-INF/MANIFEST.MF').decode().replace('\r\n', '\n').replace('\n ', '')
        fields = raw.split('\n\n', 1)[0].splitlines()
        if (f'Kura-{protocol}-Protocol: 1' not in fields
                or not any(line.startswith(f'Bundle-SymbolicName: {bundle};') for line in fields)
                or client not in archive.read(implementation)):
            raise ValueError(f'Staged Networking provider does not implement the paired {protocol} protocol')
    names = {'Modem': 'modemProtocol', 'Bind': 'bindProtocol',
             'Bind-Configuration': 'bindConfigurationProtocol', 'Bind-Outcome': 'bindOutcomeProtocol',
             'Dhcp': 'dhcpProtocol', 'Dhcp-Nm': 'dhcpNmProtocol', 'Wifi-Nm': 'wifiNmProtocol',
             'Modem-Reset': 'modemResetProtocol', 'Modem-Location': 'modemLocationProtocol'}
    with jar.open('rb') as source:
        proof = {'schema': 1, names[protocol]: 1, 'provider': jar.name,
                 'sha256': file_digest(source, 'sha256').hexdigest()}
    if policy_hash is not None:
        proof['policySha256'] = policy_hash
    output.write_text(json.dumps(proof, sort_keys=True) + '\n')


def embed_preinst(control, *, require_location, require_dhcp, require_bind):
    token = 'raise RuntimeError("Kura modem broker admission was not embedded")'
    preinst = control.read_text()
    if preinst.count(token) != 1:
        raise ValueError('Expected exactly one Networking admission script placeholder')
    helper = Path(__file__).with_name('verify-modem-broker.py').read_text()
    source = helper.rstrip()
    for flag, enabled in (('REQUIRE_LOCATION', require_location), ('REQUIRE_DHCP', require_dhcp),
                          ('REQUIRE_BIND', require_bind)):
        gate = f'{flag} = True'
        if source.count(gate) != 1:
            raise ValueError(f'Expected exactly one Networking admission gate for {flag}')
        source = source.replace(gate, f'{flag} = {enabled!r}')
    preinst = preinst.replace(token, source)
    if not require_dhcp:
        placeholder = 'raise RuntimeError("Kura capability reader was not embedded")'
        if preinst.count(placeholder) != 1:
            raise ValueError('Expected the firewall-only bootstrap reader')
        options = Path(__file__).parent / 'src/main/resources/scripts/kura_network_options.py'
        preinst = preinst.replace(placeholder, options.read_text().rstrip())
    control.write_text(preinst)


def embed_firewall_maintenance(directory):
    guard = firewall_maintenance_source()
    entry = '    boot = pending_restore()'
    if guard.count(entry) != 1:
        raise ValueError('Expected the locked firewall maintenance entrypoint')
    guard = guard.replace(entry, entry + ''' or os.path.lexists(
        '/var/lib/kura-management-nm-writer/firewall/networking-baseline/pending.json')''')
    compile(guard, 'verify-firewall-boot-maintenance.py', 'exec')
    for hook in ('preinst', 'prerm', 'postinst', 'postrm'):
        control = directory / hook
        first, _, body = control.read_text().partition('\n')
        if first != '#!/bin/bash' or 'KURA_FIREWALL_BOOT_MAINTENANCE' in body:
            raise ValueError(f'Unexpected Networking control script: {hook}')
        admission = f"""if firewall_admission=$(/usr/bin/python3 -I -B - {hook} "${{1:-}}" <<'KURA_FIREWALL_BOOT_MAINTENANCE'
{guard}
KURA_FIREWALL_BOOT_MAINTENANCE
); then
    case "$firewall_admission" in
        preserve) exit 0 ;;
        '') ;;
        *) exit 1 ;;
    esac
else
    exit "$?"
fi
"""
        control.write_text(f'{first}\n{admission}\n{body}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('modem_jar', type=Path)
    parser.add_argument('modem_proof', type=Path)
    parser.add_argument('preinst', type=Path)
    parser.add_argument('--bind-jar', type=Path)
    parser.add_argument('--bind-proof', type=Path)
    parser.add_argument('--bind-config-proof', type=Path)
    parser.add_argument('--bind-outcome-proof', type=Path)
    parser.add_argument('--dhcp-proof', type=Path)
    parser.add_argument('--dhcp-nm-jar', type=Path)
    parser.add_argument('--dhcp-nm-proof', type=Path)
    parser.add_argument('--wifi-nm-proof', type=Path)
    parser.add_argument('--modem-reset-proof', type=Path)
    parser.add_argument('--modem-location-proof', type=Path)
    parser.add_argument('--wifi-policy', type=Path)
    args = parser.parse_args()
    if bool(args.wifi_nm_proof) != bool(args.wifi_policy) or (args.wifi_nm_proof and not args.dhcp_nm_jar):
        parser.error('Provide the staged NM JAR and Networking policy for the Wi-Fi proof')
    if len(set(map(bool, (args.dhcp_proof, args.dhcp_nm_jar, args.dhcp_nm_proof)))) != 1:
        parser.error('Provide the staged NM JAR and both DHCP proof destinations')
    if len(set(map(bool, (args.bind_jar, args.bind_proof, args.bind_config_proof, args.bind_outcome_proof)))) != 1:
        parser.error('Provide the staged BIND JAR and all proof destinations')
    write_cohort(args.modem_jar, args.modem_proof, 'org.eclipse.kura.linux.net', 'Modem',
                 'org/eclipse/kura/linux/net/modem/UsbModemDriver.class',
                 b'/opt/eclipse/kura/bin/kura_modem_driver.py')
    if args.bind_jar:
        path = 'org/eclipse/kura/internal/linux/systemd/net/dns/'
        with ZipFile(args.bind_jar) as archive:
            if (b'paired-outcome:scoped:' not in archive.read(path + 'LinuxDnsServerSystemD.class')
                    or path + 'BindRequest.class' not in archive.namelist()):
                raise ValueError('BIND provider lacks the original request recovery protocol')
        write_cohort(args.bind_jar, args.bind_proof, 'org.eclipse.kura.linux.systemd.provider', 'Bind',
                     'org/eclipse/kura/internal/linux/systemd/net/dns/LinuxDnsServerSystemD.class',
                     b'/opt/eclipse/kura/bin/kura_bind_service.py')
        write_cohort(args.bind_jar, args.bind_config_proof, 'org.eclipse.kura.linux.systemd.provider',
                     'Bind-Configuration',
                     'org/eclipse/kura/internal/linux/systemd/net/dns/LinuxDnsServerSystemD.class',
                     b'kura_bind_config.py')
        write_cohort(args.bind_jar, args.bind_outcome_proof, 'org.eclipse.kura.linux.systemd.provider',
                     'Bind-Outcome',
                     'org/eclipse/kura/internal/linux/systemd/net/dns/LinuxDnsServerSystemD.class',
                     b'kura_bind_outcomes.py')
    if args.dhcp_proof:
        with ZipFile(args.modem_jar) as archive:
            if (b'paired-outcome:apply:' not in archive.read('org/eclipse/kura/linux/net/dhcp/ManagedDhcpClient.class')
                    or 'org/eclipse/kura/linux/net/util/PendingNetworkOperation.class' not in archive.namelist()):
                raise ValueError('DHCP provider lacks its persistent sender or original-model query')
        write_cohort(args.modem_jar, args.dhcp_proof, 'org.eclipse.kura.linux.net', 'Dhcp',
                     'org/eclipse/kura/linux/net/dhcp/ManagedDhcpClient.class',
                     b'/opt/eclipse/kura/bin/kura_dhcp_service.py')
        write_cohort(args.dhcp_nm_jar, args.dhcp_nm_proof, 'org.eclipse.kura.nm', 'Dhcp-Nm',
                     'org/eclipse/kura/nm/configuration/monitor/DhcpServerMonitor.class',
                     b'org/eclipse/kura/linux/net/dhcp/ManagedDhcpClient')
    if args.wifi_nm_proof:
        route = 'org/eclipse/kura/nm/'
        with ZipFile(args.dhcp_nm_jar) as archive:
            if b'RequestScan' not in archive.read(route + 'NetworkManagerWirelessScan.class'):
                raise ValueError('Staged Wi-Fi provider does not call the NetworkManager scan method')
        rules = args.wifi_policy.read_bytes()
        if not rules or b'fi.w1.wpa_supplicant1' in rules:
            raise ValueError('The Networking release still contains the direct WPA grant')
        write_cohort(args.dhcp_nm_jar, args.wifi_nm_proof, 'org.eclipse.kura.nm', 'Wifi-Nm',
                     route + 'NMDbusConnector.class', b'NetworkManagerWirelessScan',
                     policy_hash=sha256(rules).hexdigest())
    if args.modem_reset_proof:
        route = 'org/eclipse/kura/nm/'
        with ZipFile(args.dhcp_nm_jar) as archive:
            if (b'resetModem' not in archive.read(route + 'ModemTaskScheduler.class')
                    or b'ModemResetClient' not in archive.read(route + 'NMDbusConnector.class')):
                raise ValueError('The scheduled ModemManager reset is missing the paired client')
            if (b'ModemOperationStore' not in archive.read(route + 'ModemResetClient.class')
                    or not {route + 'ModemOperationStore.class', route + 'ModemOperationStore$Operation.class'}
                    <= set(archive.namelist())):
                raise ValueError('The modem client is missing its persistent sender')
        write_cohort(args.dhcp_nm_jar, args.modem_reset_proof, 'org.eclipse.kura.nm', 'Modem-Reset',
                     route + 'ModemResetClient.class', b'/opt/eclipse/kura/bin/kura_modem_reset.py')
    if args.modem_location_proof:
        route = 'org/eclipse/kura/nm/'
        with ZipFile(args.dhcp_nm_jar) as archive:
            if b'configureLocation' not in archive.read(route + 'NMDbusConnector.class'):
                raise ValueError('The ModemManager GPS policy is missing the paired client')
        write_cohort(args.dhcp_nm_jar, args.modem_location_proof, 'org.eclipse.kura.nm', 'Modem-Location',
                     route + 'ModemResetClient.class', b'ready-gps')
    embed_preinst(args.preinst, require_location=args.modem_location_proof is not None,
                  require_dhcp=args.dhcp_proof is not None, require_bind=args.bind_jar is not None)
    # Both postrm hooks run after dpkg has removed the installed helper.
    postrm = args.preinst.with_name('postrm')
    content = postrm.read_text()
    placeholder = 'false # KURA_EMBED_SIBLING_REGISTRY'
    if content.count(placeholder) != 1:
        raise ValueError('Expected one Networking registry helper placeholder')
    registry = Path(__file__).parent / 'src/main/resources/scripts/sibling_registry.sh'
    postrm.write_text(content.replace(placeholder, registry.read_text().rstrip()))
    if not args.dhcp_proof:
        reader = Path(__file__).resolve().parents[1] / 'distrib-firewall/firewall-launcher-removal.py'
        source = reader.read_text().rstrip()
        placeholder = 'raise RuntimeError("Firewall launcher removal helper was not embedded")'
        for hook in ('prerm', 'postinst', 'postrm'):
            script = args.preinst.with_name(hook)
            content = script.read_text()
            if content.count(placeholder) != 1:
                raise ValueError(f'Expected one firewall-only launcher helper in {hook}')
            script.write_text(content.replace(placeholder, source))
    embed_firewall_maintenance(args.preinst.parent)
