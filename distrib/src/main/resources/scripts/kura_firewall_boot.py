# SPDX-License-Identifier: EPL-2.0
"""Validate and record each family of the legacy boot restore."""
from contextlib import ExitStack, contextmanager
import errno
import fcntl
from functools import partial
from hashlib import file_digest, sha256
import json
import os
import pwd
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import uuid


SITE = Path('/etc/sysconfig')
MARKERS = (Path('/etc/kura/firewall-owner-agent'),
           Path('/opt/eclipse/kura/framework/firewall-owner-agent'))
FAMILIES = ('iptables', 'ip6tables')
STATE = Path('/var/lib/kura-legacy-firewall/boot-restore')
DPKG_LOCK = Path('/var/lib/dpkg/lock')
LAUNCHER = '/opt/eclipse/kura/bin/firewall'
STANDALONE_SCAFFOLD = '/opt/eclipse/kura/bin/kura-firewall-scaffold'
EXTENSION = Path('/etc/init.d/firewall_cust')
FORWARDING = (Path('/proc/sys/net/ipv4/ip_forward'), Path('/proc/sys/net/ipv6/conf/all/forwarding'))
STANDARD = 'standard-configuration'
SCAFFOLD = 'firewall-only-scaffold'
NATIVE_READER = Path('/usr/libexec/kura-firewall-publish/worker')
CLASSIC_TABLES = {'filter', 'nat', 'mangle', 'raw', 'security'}
ENVIRONMENT = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'}
SAFE_OPEN = os.O_CLOEXEC | os.O_NOFOLLOW


def stamp(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_gid,
            value.st_nlink, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def snapshot(name, directory, metadata_only):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | SAFE_OPEN, dir_fd=directory)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or before.st_mode & 0o022
                or before.st_nlink != 1):
            raise ValueError(f'Unsafe site firewall rule file: {name}')
        raw = None if metadata_only else stream.read(before.st_size + 1)
        current = os.stat(name, dir_fd=directory, follow_symlinks=False)
        signature = stamp(before)
        if ((raw is not None and len(raw) != before.st_size)
                or signature != stamp(os.fstat(stream.fileno())) or signature != stamp(current)):
            raise ValueError(f'Site firewall rule file changed: {name}')
        return raw, signature


def snapshots(*, metadata_only=False):
    with ExitStack() as stack:
        parent = None
        for part in SITE.parts:
            try:
                fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | SAFE_OPEN, dir_fd=parent)
            except FileNotFoundError:
                return (None, None)
            stack.callback(os.close, fd)
            before = os.fstat(fd)
            if before.st_uid != 0 or before.st_mode & 0o022:
                raise ValueError('Unsafe site firewall rule directory')
            parent = fd
        return tuple(snapshot(name, parent, metadata_only) for name in FAMILIES)


def agent_owns_firewall():
    return any(os.path.lexists(path) for path in MARKERS)


@contextmanager
def dpkg_idle():
    # A filesystem-only installation on a non-Debian image has no dpkg database.
    if not os.path.lexists(DPKG_LOCK.parent):
        yield
        return
    for path in reversed(DPKG_LOCK.parents):
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('Unsafe Debian package database directory')
    fd = os.open(DPKG_LOCK, os.O_RDONLY | os.O_NONBLOCK | SAFE_OPEN)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or before.st_gid != 0
                or before.st_mode & 0o002 or before.st_nlink != 1):
            raise ValueError('Unsafe Debian package database lock')
        try:
            fcntl.lockf(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except OSError as error:
            if error.errno in (errno.EACCES, errno.EAGAIN):
                raise ValueError('Debian package maintenance is in progress') from error
            raise
        if not os.path.samestat(before, DPKG_LOCK.lstat()):
            raise ValueError('Debian package database lock changed')
        yield
    finally:
        os.close(fd)


@contextmanager
def boot_state(required):
    if not required and not os.path.lexists(STATE):
        yield None
        return
    for parent in reversed(STATE.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('Unsafe firewall boot state directory')
    try:
        STATE.mkdir(mode=0o700)
    except FileExistsError:
        pass
    fd = os.open(STATE, os.O_RDONLY | os.O_DIRECTORY | SAFE_OPEN)
    try:
        info = os.fstat(fd)
        if (info.st_uid != 0 or info.st_gid != 0 or stat.S_IMODE(info.st_mode) != 0o700
                or not os.path.samestat(info, STATE.lstat())):
            raise ValueError('Unsafe firewall boot state directory')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        os.fsync(fd)
        parent = os.open(STATE.parent, os.O_RDONLY | os.O_DIRECTORY | SAFE_OPEN)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
        yield fd
    finally:
        os.close(fd)


def identity(info):
    return [info.st_dev, info.st_ino]


def tool_binding(program):
    path = Path(program).resolve(strict=True)
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | SAFE_OPEN)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or before.st_mode & 0o022:
            raise ValueError('Unsafe firewall restore tool')
        digest = file_digest(stream, 'sha256').hexdigest()
        if stamp(before) != stamp(os.fstat(stream.fileno())) or stamp(before) != stamp(path.lstat()):
            raise ValueError('Firewall restore tool changed while reading')
        return [str(path), list(stamp(before)), digest]


def plan_binding(fd, profile, captured, operations):
    return {
        'root': identity(Path('/').stat()), 'state': identity(os.fstat(fd)),
        'namespace': identity(Path('/proc/self/ns/net').stat()),
        'bootId': str(uuid.UUID(Path('/proc/sys/kernel/random/boot_id').read_text().strip())),
        'profile': profile, 'helperSha256': sha256(Path(__file__).read_bytes()).hexdigest(),
        'inputs': [None if item is None else [sha256(item[0]).hexdigest(), list(item[1])] for item in captured],
        'operations': [[name, tool_binding(binary), tool_binding(saver)] for name, binary, saver, _ in operations],
    }


def saved_record(path, directory):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | SAFE_OPEN, dir_fd=directory)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, 'rb') as source:
        info = os.fstat(source.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or not 0 < info.st_size <= 8192):
            raise ValueError('Unsafe firewall boot record')
        data = source.read(8193)
        if len(data) != info.st_size or stamp(info) != stamp(os.fstat(source.fileno())):
            raise ValueError('Firewall boot record changed while reading')
        return json.loads(data)


def publish(directory, record):
    fd, path = tempfile.mkstemp(prefix='.restore-', dir=STATE)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(record, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(Path(path).name, 'pending.json', src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        if os.path.lexists(path):
            os.unlink(path)


def uses_nftables(program):
    # Debian alternatives normally resolve to a backend-specific multi-call binary.
    name = Path(program).resolve().name
    if name == 'xtables-nft-multi':
        return True
    if name == 'xtables-legacy-multi':
        return False
    version = subprocess.check_output([program, '--version'], env=ENVIRONMENT, timeout=5)
    if b'(nf_tables)' in version:
        return True
    if b'(legacy)' in version:
        return False
    raise ValueError(f'Unknown firewall readback backend: {program}')


def kernel_digest(program, claimed, reader):
    result = subprocess.run([program], capture_output=True, env=ENVIRONMENT, timeout=30)
    if result.stderr:
        sys.stderr.buffer.write(result.stderr)
    result.check_returncode()
    # iptables-nft can exit successfully after omitting native tables or base chains.
    incomplete = False
    for line in (result.stdout + b'\n' + (result.stderr or b'')).splitlines():
        if not line.startswith(b'# Table ') or b'incompatible' not in line:
            continue
        match = re.match(rb"^# Table `([a-z]+)' ", line)
        table = match[1].decode('ascii') if match else None
        if table not in CLASSIC_TABLES or table in claimed or reader is None:
            raise ValueError(f'Incomplete firewall readback from {program}: {line.decode(errors="replace")}')
        incomplete = True
    lines = []
    for line in result.stdout.splitlines():
        if line.startswith((b'# Generated by ', b'# Completed on ')):
            continue
        lines.append(re.sub(rb' \[\d+:\d+\]$', b' [0:0]', line) if line.startswith(b':') else line)
    legacy = sha256(b'\n'.join(lines)).hexdigest()
    if not incomplete and not uses_nftables(program):
        return legacy
    if reader is None or tool_binding(NATIVE_READER) != reader:
        raise ValueError('Missing or changed native firewall reader')
    family = {'iptables-save': 'ipv4', 'ip6tables-save': 'ipv6'}[Path(program).name]
    # A successful xtables rendering can silently omit individual native
    # expressions. Observe the entire family even when it produced no warning.
    value = subprocess.check_output([NATIVE_READER, '--read-family', family],
                                    stdin=subprocess.DEVNULL, env=ENVIRONMENT, timeout=8)
    if not re.fullmatch(rb'[0-9a-f]{64}\n', value):
        raise ValueError('Incomplete native firewall family observation')
    return sha256(b'Kura nftables boot observation v1\0' + legacy.encode('ascii') + value).hexdigest()


def restore_tables(raw):
    if b'\x00' in raw:
        return CLASSIC_TABLES.copy()
    tables = set()
    for line in raw.split(b'\n'):
        header = line.strip()
        if header.startswith(b'*'):
            match = re.fullmatch(rb'\*([a-z]+)', header)
            if not match:
                return CLASSIC_TABLES.copy()
            tables.add(match[1].decode('ascii'))
    return tables or CLASSIC_TABLES.copy()


def requests_forwarding(raw):
    # Restore files use double quotes for arguments. An example in a comment,
    # match value or chain declaration cannot select a forwarding chain.
    for line in raw.split(b'\n'):
        if b'forward-kura' not in line or not line.lstrip().startswith((b'-', b'[')):
            continue
        tokens = shlex.shlex(line.decode('latin-1'), posix=True)
        tokens.whitespace_split = True
        tokens.commenters = ''
        tokens.quotes = '"'
        for token in tokens:
            if token in ('-A', '--append'):
                if next(tokens, '') in ('forward-kura', 'forward-kura-pf', 'forward-kura-ipf'):
                    return True
                break
    return False


def restore_family(binary, raw, directory):
    subprocess.run([binary], input=raw, env=ENVIRONMENT, stdout=sys.stderr, check=True, timeout=30,
                   pass_fds=(directory,))


def named_tool_binding(name):
    executable = shutil.which(name, path=ENVIRONMENT['PATH'])
    if executable is None:
        raise ValueError(f'Missing {name} for standard firewall configuration')
    return [executable, tool_binding(executable)]


def standard_binding():
    return {
        'launcher': tool_binding(LAUNCHER),
        'shell': tool_binding('/bin/bash'),
        'extension': tool_binding(EXTENSION) if EXTENSION.is_file() else None,
        'commands': [named_tool_binding(name) for name in FAMILIES],
        'readbacks': [named_tool_binding(name + '-save') for name in FAMILIES],
    }


def configure_standard(binding, forwarding, directory):
    if binding != standard_binding():
        raise ValueError('Standard firewall configuration inputs changed')
    env = dict(os.environ, **ENVIRONMENT)
    subprocess.run(['/bin/bash', LAUNCHER, '--configure', *forwarding], check=True, env=env,
                   pass_fds=(directory,))


def standard_digest(binding, claims, reader):
    state = [kernel_digest(program[0], claims[family], reader)
             for family, program in zip(FAMILIES, binding['readbacks'], strict=True)]
    state.extend(path.read_text().strip() for path in FORWARDING)
    return sha256(json.dumps(state).encode('ascii')).hexdigest()


def standalone_binding():
    return {'launcher': tool_binding(STANDALONE_SCAFFOLD),
            'shell': tool_binding('/bin/bash'),
            'commands': [named_tool_binding(name) for name in FAMILIES],
            'readbacks': [named_tool_binding(name + '-save') for name in FAMILIES]}


def configure_standalone(binding, models, observed, directory):
    if binding != standalone_binding() or snapshots(metadata_only=True) != observed:
        raise ValueError('Standalone firewall configuration inputs changed')
    for family in models:
        subprocess.run(['/bin/bash', STANDALONE_SCAFFOLD, '--confirmed-scaffold', family], check=True,
                       env=dict(os.environ, **ENVIRONMENT), pass_fds=(directory,))


def confirmed_inputs(captured):
    missing = [(family, name) for family, name, site in zip(('ipv4', 'ipv6'), FAMILIES, captured, strict=True)
               if site is None]
    if not missing or not os.path.lexists(STATE.parent / 'publication'):
        return None, {}
    tip = json.loads(subprocess.check_output([NATIVE_READER, '--boot-model'], env=ENVIRONMENT, timeout=30))
    if (tip.get('schema') != 1 or not re.fullmatch('[0-9a-f]{64}', tip['rootScope'])
            or not isinstance(tip['models'], dict) or not set(tip['models']) <= {'ipv4', 'ipv6'}):
        raise ValueError('Unpaired firewall boot model')
    selected = {family: tip['models'][family] for family, _ in missing if family in tip['models']}
    if not selected:
        return None, {}
    binding = dict(rootScope=tip['rootScope'], models=selected)
    grants = tip.get('forwarding', {})
    if not isinstance(grants, dict) or not grants.keys() <= tip['models'].keys():
        raise ValueError('Unpaired boot forwarding approval')
    routing = {family: grants[family] for family in selected if family in grants}
    if routing:
        if not all(isinstance(op, str) and str(uuid.UUID(op)) == op for op in routing.values()):
            raise ValueError('Invalid original forwarding approval')
        binding['forwarding'] = routing
    return binding, read_confirmed_models(selected)


def shared_boot_model():
    """Export the original Networking publications for an independent baseline."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    try:
        from kura_firewall_maintenance import pending_publication, pending_restore
    finally:
        sys.path.pop(0)

    if not all(path.is_file() and not path.is_symlink() for path in (
            Path('/etc/kura/network-owner-agent'), MARKERS[0])):
        raise ValueError('Shared boot model requires the original native ownership markers')
    site = snapshots(metadata_only=True)
    if any(item is not None for item in site) or os.path.lexists(EXTENSION):
        raise ValueError('Site firewall inputs require their own boot publisher')
    if pending_restore() or pending_publication():
        raise ValueError('Original Networking publication must settle before shared boot')
    worker = tool_binding(NATIVE_READER)
    binding, models = confirmed_inputs(site)
    if (binding is None or set(binding['models']) != {'ipv4', 'ipv6'}
            or set(models) != {'confirmed-ipv4', 'confirmed-ipv6'}):
        raise ValueError('Both original Networking boot models are required')
    if (tool_binding(NATIVE_READER) != worker or snapshots(metadata_only=True) != site
            or os.path.lexists(EXTENSION) or pending_restore() or pending_publication()):
        raise ValueError('Original Networking publication changed during shared boot review')
    return dict(schemaVersion=1, rootScope=binding['rootScope'],
                modelSha256=binding['models'], models={
                    family: models['confirmed-' + family] for family in ('ipv4', 'ipv6')})


def read_confirmed_models(selected):
    account = pwd.getpwnam('kurad')
    folder = os.open(STATE.parent / 'rules', os.O_RDONLY | os.O_DIRECTORY | SAFE_OPEN)
    try:
        directory = os.fstat(folder)
        if (directory.st_uid, directory.st_gid) != (account.pw_uid, account.pw_gid) or stat.S_IMODE(directory.st_mode) != 0o700:
            raise ValueError('Unpaired saved firewall directory')
        inputs = {}
        for family, name in zip(('ipv4', 'ipv6'), FAMILIES, strict=True):
            if family not in selected:
                continue
            with os.fdopen(os.open(name, os.O_RDONLY | os.O_NONBLOCK | SAFE_OPEN, dir_fd=folder), 'rb') as stream:
                info = os.fstat(stream.fileno())
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != account.pw_uid or info.st_gid != account.pw_gid
                        or info.st_nlink != 1
                        or stat.S_IMODE(info.st_mode) != 0o600 or not 0 < info.st_size <= 256 * 1024):
                    raise ValueError('Unpaired saved firewall file')
                raw = stream.read(info.st_size + 1)
                if (len(raw) != info.st_size or sha256(raw).hexdigest() != selected[family]
                        or stamp(info) != stamp(os.fstat(stream.fileno()))
                        or stamp(info) != stamp(os.stat(name, dir_fd=folder, follow_symlinks=False))):
                    raise ValueError('Saved firewall model differs from the confirmed publication')
                inputs['confirmed-' + family] = raw.decode('utf-8')
        if not os.path.samestat(directory, (STATE.parent / 'rules').lstat()):
            raise ValueError('Saved firewall directory changed')
        return inputs
    finally:
        os.close(folder)


def check_publication_history(directory, binding):
    # The boot directory remains locked through both admission and dispatch.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    try:
        from kura_firewall_maintenance import pending_publication, pending_sender
    finally:
        sys.path.pop(0)
    history = STATE.parent / 'publication'
    if pending_publication(history):
        pending = saved_record('pending.json', directory)
        if (pending_sender(history.parent) or not resume_staged_receipt(directory, history, pending, binding)
                or pending_publication(history)):
            raise ValueError('Original firewall publication is pending')


def resume_staged_receipt(directory, history, pending, binding):
    # Only the exact native operation attested by this still-issued boot step may promote
    # its staged receipt. A missing receipt or a foreign Root never reaches a new dispatch.
    if not isinstance(pending, dict) or pending.get('issued') not in ('confirmed-ipv4', 'confirmed-ipv6'):
        return False
    name = pending['issued']
    family = name.removeprefix('confirmed-')
    operation = pending['nativeIds'][family]
    if not isinstance(operation, str) or str(uuid.UUID(operation)) != operation:
        raise ValueError('Invalid staged boot publication ID')
    if not os.path.lexists(history / (operation + '.staged')):
        return False
    recorded = pending['binding']
    confirmed = recorded.get('confirmed')
    if (binding.get('profile') not in ('networking', 'firewall-only') or confirmed is None
            or recorded != dict(binding, confirmed=confirmed)):
        raise ValueError('Staged boot receipt belongs to different startup inputs or tools')
    models = read_confirmed_models(confirmed['models'])
    confirmed_step(directory, pending, name, models[name], receipt=True)
    return True


def confirmed_step(directory, pending, name, model, *, receipt):
    family = name.removeprefix('confirmed-')
    confirmed = pending['binding']['confirmed']
    scope = confirmed['rootScope']
    operation = pending['nativeIds'][family]
    request = dict(schema=1, rootScope=scope, operationId=operation,
                   changes=[dict(family=family, previous=model, candidate=model)])
    expected = list(pending['nativeForwarding'])
    if len(expected) != 2 or any(value not in ('0', '1') for value in expected):
        raise ValueError('Invalid original forwarding state')
    source = confirmed.get('forwarding', {}).get(family)
    if source is not None:
        index = ('ipv4', 'ipv6').index(family)
        request.update(schema=2, bootForwardingSource=source, forwarding=dict(
            family=family, namespace=pending['binding']['namespace'], before=expected[index] == '1'))
        if receipt:
            expected[index] = '1'
    if [path.read_text().strip() for path in FORWARDING] != expected:
        raise ValueError('Forwarding state changed during the original boot publication')
    raw = json.dumps(request, separators=(',', ':')).encode()
    mode = '--boot-receipt' if receipt else '--boot-step'
    result = json.loads(subprocess.check_output([NATIVE_READER, mode, str(directory)], input=raw+b'\n',
                                                pass_fds=(directory,), env=ENVIRONMENT, timeout=40))
    if (result.get('state') not in ('APPLIED', 'UNCHANGED') or result.get('operationId') != operation
            or (source is not None and result.get('forwardingEnabled') is not True)
            or result.get('rootScope') != scope or result.get('requestSha256') != sha256(raw).hexdigest()):
        raise ValueError(f'Unresolved original boot publication {operation}')
    return result


def restore_and_record(directory, binding, steps, native=None):
    native = native or {}
    pending = saved_record('pending.json', directory)
    continuing = pending is not None
    if not continuing:
        if not steps:
            return
        # The standard readback covers both families. Check visibility before recording
        # an intent or changing either family on a gateway with native nftables rules.
        checks = steps[-1:] if steps[-1][0] in (STANDARD, SCAFFOLD) else steps
        for _, _, readback in checks:
            readback()
        pending = dict(schema=1, operationId=str(uuid.uuid4()), binding=binding, completed={}, issued=None)
        if native:
            pending['nativeForwarding'] = None
            pending['nativeIds'] = {name.removeprefix('confirmed-'): str(uuid.uuid4()) for name in native}
        publish(directory, pending)
    extra = {'nativeIds', 'nativeForwarding'} if native else set()
    if (not isinstance(pending, dict) or set(pending) != extra | {'schema', 'operationId', 'binding', 'completed', 'issued'}
            or type(pending['schema']) is not int or pending['schema'] != 1 or pending['binding'] != binding):
        raise ValueError('Pending firewall restore belongs to different inputs, Root, boot or namespace')
    original = pending['operationId']
    if not isinstance(original, str) or str(uuid.UUID(original)) != original:
        raise ValueError('Invalid firewall boot operation ID')
    completed = pending['completed']
    if (not isinstance(completed, dict) or set(completed) != {item[0] for item in steps[:len(completed)]}
            or not all(isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value)
                       for value in completed.values())):
        raise ValueError('Invalid completed firewall restore prefix')
    if native:
        ids = pending['nativeIds']
        if (not isinstance(ids, dict) or set(ids) != set(binding['confirmed']['models'])
                or len(set(ids.values())) != len(ids)
                or not all(isinstance(v, str) and str(uuid.UUID(v)) == v for v in ids.values())):
            raise ValueError('Invalid original boot publication IDs')
    issued = pending['issued']
    if issued in native and len(completed) < len(steps) and steps[len(completed)][0] == issued:
        confirmed_step(directory, pending, issued, native[issued], receipt=True)
        completed[issued] = steps[len(completed)][2]()
        pending['issued'] = None
        publish(directory, pending)
    if pending['issued'] is not None:
        raise ValueError(f'Firewall restore {original} has an unresolved issued step; preserve its original record')
    # Standard configuration can change both earlier observations. Its final
    # readback supersedes them once it has a durable receipt.
    # A standard or native step reads both families and both forwarding controls.
    last_check = max((i for i, (name, _, _) in enumerate(steps)
                      if name in completed and (name in (STANDARD, SCAFFOLD) or name in native)), default=0)
    checks_and_steps = steps[last_check:]
    for name, apply, readback in checks_and_steps:
        if name in completed:
            if readback() != completed[name]:
                raise ValueError(f'Live {name} rules changed since firewall restore {original} completed this family')
            continue
        if continuing:
            # A different table may have become opaque while this step was undispatched.
            readback()
        if agent_owns_firewall():
            raise ValueError(f'Firewall ownership changed before restoring {name}')
        pending['issued'] = name
        if name in native:
            pending['nativeForwarding'] = [path.read_text().strip() for path in FORWARDING]
        publish(directory, pending)
        if name in native:
            confirmed_step(directory, pending, name, native[name], receipt=False)
            confirmed_step(directory, pending, name, native[name], receipt=True)
        else:
            apply(directory)
        completed[name] = readback()
        pending['issued'] = None
        publish(directory, pending)
    receipt = original + '.json'
    if os.path.lexists(STATE / receipt):
        raise ValueError('Original completed firewall boot record already exists')
    os.rename('pending.json', receipt, src_dir_fd=directory, dst_dir_fd=directory)
    if os.path.lexists(STATE / CLOSED_FALLBACK):
        os.unlink(CLOSED_FALLBACK, dir_fd=directory)      # the site rules are back; the gateway is no longer closed
    os.fsync(directory)


def restore(profile):
    if agent_owns_firewall():
        return 'owned'
    captured = snapshots()
    operations = []
    for name, original in zip(FAMILIES, captured, strict=True):
        if original is None:
            continue
        raw, _ = original
        if profile == 'firewall-only' and (b'ETH_INTERFACE_' in raw or b'WIFI_INTERFACE_' in raw):
            print(f'Skipping placeholder firewall rules: {SITE / name}', file=sys.stderr)
            continue
        binary = shutil.which(name + '-restore', path=ENVIRONMENT['PATH'])
        if binary is None:
            if profile == 'firewall-only':
                print(f'Skipping {SITE / name}: {name}-restore is not available', file=sys.stderr)
                continue
            raise ValueError(f'Missing {name}-restore')
        saver = shutil.which(name + '-save', path=ENVIRONMENT['PATH'])
        if saver is None:
            raise ValueError(f'Missing {name}-save for firewall restore readback')
        operations.append((name, binary, saver, raw))
    for _, binary, _, raw in operations:
        subprocess.run([binary, '--test'], input=raw, env=ENVIRONMENT, stdout=sys.stderr, check=True, timeout=30)
    original = tuple((None, item[1]) if item is not None else None for item in captured)
    forwarding = tuple('1' if item and requests_forwarding(item[0]) else '0' for item in captured)
    standalone = profile == 'firewall-only' and None in captured and os.path.lexists(STATE.parent / 'publication')
    with boot_state(bool(operations) or profile == 'networking' or standalone) as directory:
        if snapshots(metadata_only=True) != original:
            raise ValueError('Site firewall inputs changed during boot preflight')
        if agent_owns_firewall():
            return 'owned'
        if directory is not None:
            binding = plan_binding(directory, profile, captured, operations)
            reader = tool_binding(NATIVE_READER) if NATIVE_READER.exists() else None
            if reader is not None:
                binding['nativeReader'] = reader
            if profile == 'networking':
                binding['standard'] = standard_binding()
            if standalone:
                if reader is None or subprocess.check_output(
                        [NATIVE_READER, '--supports-firewall-only-boot'], env=ENVIRONMENT, timeout=5) != b'1\n':
                    raise ValueError('Standalone firewall requires a paired native boot worker')
                binding['scaffold'] = standalone_binding()
            check_publication_history(directory, binding)
            claims = {family: set() for family in FAMILIES}
            for name, _, _, raw in operations:
                # The restore parser has already accepted these inputs. Restrict
                # legacy writes to tables it can fully represent.
                claims[name].update(restore_tables(raw))
            steps = [(name, partial(restore_family, binary, raw),
                      partial(kernel_digest, saver, claims[name], reader)) for name, binary, saver, raw in operations]
            native = {}
            if profile == 'networking':
                standard = binding['standard']
                for tables in claims.values():
                    tables.update(CLASSIC_TABLES if standard.get('extension') else ('filter', 'nat', 'mangle'))
                steps.append((STANDARD, partial(configure_standard, standard, forwarding),
                              partial(standard_digest, standard, claims, reader)))
            selected = None
            if profile == 'networking' or standalone:
                selected, native = confirmed_inputs(captured)
            if selected:
                binding['confirmed'] = selected
                if standalone:
                    scaffold = binding['scaffold']
                    models = selected['models']
                    for name, family in zip(FAMILIES, ('ipv4', 'ipv6'), strict=True):
                        if family in models:
                            claims[name].update(('filter', 'nat', 'mangle'))
                    steps.append((SCAFFOLD, partial(configure_standalone, scaffold, models, original),
                                  partial(standard_digest, scaffold, claims, reader)))
                readback = partial(standard_digest, binding.get('scaffold', binding.get('standard')), claims, reader)
                steps.extend((name, None, readback) for name in native)
            restore_and_record(directory, binding, steps, native)
            if selected and selected.get('forwarding'):
                forwarding = tuple('1' if family in selected['forwarding'] else value
                                   for family, value in zip(('ipv4', 'ipv6'), forwarding, strict=True))
    return ' '.join(forwarding)


CLOSED_FALLBACK = 'closed-fallback.json'
DISPOSITIONS = 'dispositions'
DISPOSITIONS_PATH = STATE / DISPOSITIONS
FALLBACK_ACCEPT = (
    ('INPUT', '-i', 'lo'),
    ('INPUT', '-m', 'conntrack', '--ctstate', 'ESTABLISHED,RELATED'),
    ('INPUT', '-p', 'icmp'),
    ('INPUT', '-p', 'udp', '--dport', '68'),      # DHCP client
    ('INPUT', '-p', 'tcp', '--dport', '22'),      # the operator's way in when nothing else answers
)


def closed_fallback_rules(family):
    """A refused restore leaves the kernel with whatever the boot produced, which is no filtering at all.
    The gateway then runs open until the next boot pairs its Root again. Until then it runs closed:
    loopback, replies to its own connections (the management channel is an outbound connection of the
    agent), ICMP, the DHCP client and SSH. User decision of 2026-12-07."""
    rules = []
    if family == 'ip6tables':
        rules.append(('INPUT', '-p', 'ipv6-icmp'))  # neighbour discovery is not optional
    rules.extend(FALLBACK_ACCEPT)
    # Every rule is an accept. A rule without a target only counts: with INPUT at DROP that is a closed loopback
    # too, and the Kura recovery listener, the local REST and every reply to the agent are gone (R380, first build).
    return [tuple(rule) + ('-j', 'ACCEPT') for rule in rules]


def apply_closed_fallback(reason):
    """Run with the lock of a site restore refused. Returns the applied rules for the receipt."""
    applied = {}
    for family in FAMILIES:
        binary = shutil.which(family, path=ENVIRONMENT['PATH'])
        if binary is None:
            continue
        commands = [['-w', '5', '-P', 'INPUT', 'DROP'], ['-w', '5', '-P', 'FORWARD', 'DROP'],
                    ['-w', '5', '-P', 'OUTPUT', 'ACCEPT'], ['-w', '5', '-F'], ['-w', '5', '-X']]
        for table in ('nat', 'mangle', 'raw'):
            commands.extend((['-w', '5', '-t', table, '-F'], ['-w', '5', '-t', table, '-X']))
        rules = []
        for rule in closed_fallback_rules(family):
            commands.append(['-w', '5', '-A'] + list(rule))
            rules.append(list(rule))
        for command in commands:
            subprocess.run([binary] + command, env=ENVIRONMENT, stdout=sys.stderr, check=True, timeout=30)
        applied[family] = rules
    record = {'schema': 1, 'reason': reason, 'applied': applied,
              'forwarding': {str(path): path.read_text().strip() for path in FORWARDING if os.path.exists(path)}}
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = STATE / CLOSED_FALLBACK
    with open(target, 'w', opener=lambda path, flags: os.open(path, flags, 0o600)) as stream:
        json.dump(record, stream, sort_keys=True)
        stream.write('\n')
    return applied


def boot_id():
    return Path('/proc/sys/kernel/random/boot_id').read_text().strip()


def dispositions_directory():
    try:
        info = DISPOSITIONS_PATH.lstat()
    except FileNotFoundError:
        DISPOSITIONS_PATH.mkdir(mode=0o700)
        info = DISPOSITIONS_PATH.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_gid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError('Unsafe firewall disposition directory')


def write_disposition(directory, name, record):
    """A Root receipt next to the record it disposes of: the record is kept, never deleted."""
    dispositions_directory()
    fd = os.open(DISPOSITIONS_PATH, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        target = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=fd)
        with os.fdopen(target, 'w', encoding='utf-8') as stream:
            json.dump(record, stream, sort_keys=True)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.fsync(fd)
    finally:
        os.close(fd)
    return DISPOSITIONS_PATH / name


def closed_fallback_record(directory):
    if not os.path.lexists(STATE / CLOSED_FALLBACK):
        return None
    fd = os.open(CLOSED_FALLBACK, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600:
            raise ValueError('Unsafe closed fallback record')
        return json.loads(stream.read(65537))


def disposition(action):
    """The Root-authorized way out of a restore the product refuses to continue by itself.

    abandon-restore / complete-restore: a boot restore interrupted on another boot left pending.json, and every
    later restore refuses it as belonging to different inputs, Root, boot or namespace (R342). The record is
    checked, kept under dispositions/ with a receipt, and the site rules are either left to the next boot
    (abandon) or restored right now (complete).
    adopt-publication: the publication history is complete but was written under another Root scope, because
    the root device number changed (R374). Every record is verified against the scope it was written under,
    the history is archived with a Root receipt, and a new history starts under the current scope (nothing is
    written when the history is current already)."""
    if os.geteuid() != 0:
        raise ValueError('A firewall disposition requires Root')
    if action == 'adopt-publication':
        record = adopt_publication()
        if record.get('alreadyCurrent'):
            return record
        try:
            record['restore'] = restore('networking')
            record['siteRules'] = 'restored now'
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            # The refusal had left the gateway closed. Whatever keeps the restore from running now, the boot
            # restore of the next boot runs before Kura and starts from the new history.
            record['restoreRefused'] = str(error)
            record['siteRules'] = 'closed until the next boot restores them'
        return record
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    try:
        from kura_firewall_maintenance import pending_publication
    finally:
        sys.path.pop(0)
    with boot_state(True) as directory:
        pending = saved_record('pending.json', directory)
        fallback = closed_fallback_record(directory)
        if action == 'status':
            return {'schema': 1, 'boot': boot_id(), 'pendingRestore': pending, 'closedFallback': fallback,
                    'pendingPublication': pending_publication()}
        if pending is None:
            raise ValueError('No pending boot restore to dispose of')
        operation = pending.get('operationId') if isinstance(pending, dict) else None
        if (not isinstance(pending, dict) or pending.get('schema') != 1 or not isinstance(operation, str)
                or str(uuid.UUID(operation)) != operation):
            raise ValueError('Invalid pending firewall restore record')
        name = str(uuid.uuid4())
        record = {'schema': 1, 'action': action, 'boot': boot_id(), 'time': time.time(), 'pending': pending,
                  'closedFallback': fallback}
        dispositions_directory()
        os.rename('pending.json', DISPOSITIONS + '/' + name + '.pending.json', src_dir_fd=directory, dst_dir_fd=directory)
        receipt = write_disposition(directory, name + '.json', record)
        os.fsync(directory)
    if action == 'complete-restore':
        record['restore'] = restore('networking')
        rewrite_disposition(receipt, record)
    record['receipt'] = str(receipt.relative_to(STATE.parent))
    return record


def rewrite_disposition(receipt, record):
    fd = os.open(receipt, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, 'w', encoding='utf-8') as stream:
        json.dump(record, stream, sort_keys=True)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())


def adopt_publication():
    """Root's way out when the publication history was written under another Root scope (R374).

    The native worker proves every publication against the scope it was written under, and refuses the whole
    history as soon as its own scope differs; it also refuses any record type it does not know. So a history
    cannot be carried over by a receipt: it is verified complete under its own scope, archived next to the
    publication directory with a Root receipt (nothing is deleted), and the gateway keeps a new, empty history
    under the current scope, as on a first install. The site rules return with the next boot restore at the
    latest; the disposition tries to restore them right away."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    try:
        from kura_firewall_maintenance import complete_publication, publication_scope, read_record
    finally:
        sys.path.pop(0)
    history = STATE.parent / 'publication'
    archive_root = STATE.parent / 'publication-history'
    for parent in reversed(history.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_gid != 0 or info.st_mode & 0o022:
            raise ValueError('Unsafe firewall publication directory')
    fd = os.open(history, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if info.st_uid != 0 or info.st_gid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError('Unsafe firewall publication directory')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        names = os.listdir(fd)
        intents = sorted(name.split('.')[0] for name in names if name.endswith('.intent'))
        results = {name.split('.')[0] for name in names if name.endswith('.result')}
        scopes = set()
        for operation in intents:
            try:
                intent = json.loads(read_record(fd, operation + '.intent'))
                if not isinstance(intent, dict):
                    raise ValueError('Invalid firewall publication intent')
                own = intent.get('rootScope')
                complete = own is not None and complete_publication(fd, operation, own)
            except (OSError, TypeError, KeyError, RecursionError) as error:
                raise ValueError(f'Firewall publication {operation} cannot be verified: {error}') from error
            if not complete:
                raise ValueError(f'Firewall publication {operation} is not complete under the scope it was written in')
            scopes.add(own)
        if not names:
            return {'schema': 1, 'action': 'adopt-publication', 'alreadyCurrent': True, 'count': 0}     # a new history, nothing to adopt
        if set(intents) != results or any(not re.fullmatch(r'[0-9a-f-]{36}\.(intent|result)', n) for n in names):
            raise ValueError('The firewall publication history is not a complete set of intents and results')
        current = publication_scope(info)
        if scopes == {current}:
            # written under the current scope already: nothing to adopt
            return {'schema': 1, 'action': 'adopt-publication', 'alreadyCurrent': True, 'count': len(intents)}
        try:
            archive_root.mkdir(mode=0o700)
        except FileExistsError:
            pass
        root_fd = os.open(archive_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            root_info = os.fstat(root_fd)
            if root_info.st_uid != 0 or root_info.st_gid != 0 or stat.S_IMODE(root_info.st_mode) != 0o700:
                raise ValueError('Unsafe firewall publication archive directory')
            name = str(uuid.uuid4())
            os.mkdir(name, 0o700, dir_fd=root_fd)
            archive_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root_fd)
            try:
                for entry in sorted(names):
                    os.rename(entry, entry, src_dir_fd=fd, dst_dir_fd=archive_fd)      # the directory keeps its identity
                os.fsync(fd)
                os.fsync(archive_fd)
                record = {'schema': 1, 'action': 'adopt-publication', 'fromScopes': sorted(scopes), 'toScope': current,
                          'count': len(intents), 'records': sorted(names), 'boot': boot_id(), 'time': time.time()}
                target = os.open('adoption.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                                 0o600, dir_fd=archive_fd)
                with os.fdopen(target, 'w', encoding='utf-8') as stream:
                    json.dump(record, stream, sort_keys=True)
                    stream.write('\n')
                    stream.flush()
                    os.fsync(stream.fileno())
                os.fsync(archive_fd)
            finally:
                os.close(archive_fd)
            os.fsync(root_fd)
        finally:
            os.close(root_fd)
        record['archive'] = 'publication-history/' + name
        return record
    finally:
        os.close(fd)


def main():
    profile = sys.argv[1] if len(sys.argv) == 2 else None
    dispositions = {'disposition-status': 'status', 'disposition-abandon-restore': 'abandon-restore',
                    'disposition-complete-restore': 'complete-restore', 'disposition-adopt-publication': 'adopt-publication'}
    attempted = False
    try:
        if os.geteuid() != 0 or len(sys.argv) != 2 or profile not in (
                'networking', 'firewall-only', 'shared-model', *dispositions):
            raise ValueError('Invalid site firewall boot entrypoint')
        if profile in dispositions:
            with dpkg_idle():
                print(json.dumps(disposition(dispositions[profile]), sort_keys=True))
            return
        with dpkg_idle():
            attempted = True     # the package lock is held: a refusal from here on means the site rules are not in effect
            if profile == 'shared-model':
                print(json.dumps(shared_boot_model(), ensure_ascii=False, separators=(',', ':')))
            else:
                print(restore(profile))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f'Cannot restore site firewall rules: {error}', file=sys.stderr)
        if attempted and profile in ('networking', 'firewall-only') and not agent_owns_firewall():
            # The restore was refused: the site rules are not in effect and the Kura publications of this boot
            # are refused too. (A call that could not even take the package lock changed nothing and closes
            # nothing: package maintenance may be restoring by itself.)
            # are refused too. Leave the kernel closed instead of open, and say so (R374: a Root whose device
            # number changed; R342: an interrupted restore; anything else that stops the restore).
            try:
                applied = apply_closed_fallback(str(error))
                print('Closed fallback rules applied until the site rules can be restored again: '
                      f'{ {family: len(rules) for family, rules in applied.items()} }', file=sys.stderr)
            except (OSError, ValueError, subprocess.SubprocessError) as fallback_error:
                print(f'Closed fallback rules could not be applied: {fallback_error}', file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()
