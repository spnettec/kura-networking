#!/usr/bin/env python3
#
# Copyright (c) 2026 Eurotech and/or its affiliates and others
#
# This program and the accompanying materials are made
# available under the terms of the Eclipse Public License 2.0
# which is available at https://www.eclipse.org/legal/epl-2.0/
#
# SPDX-License-Identifier: EPL-2.0
#

import argparse
import logging
import os
from pathlib import Path
import re
import stat
import tempfile
import xml.etree.ElementTree as ET

FIREWALL_PID = "org.eclipse.kura.net.admin.FirewallConfigurationService"
CLOSING_TAG = "</esf:configurations>"

FIREWALL_CONFIGURATION = """    <esf:configuration pid="org.eclipse.kura.net.admin.FirewallConfigurationService">
        <esf:properties>
            <esf:property array="false" encrypted="false" name="firewall.open.ports" type="String">
                <esf:value>22,tcp,,,,,,#;443,tcp,,,,,,#;4443,tcp,,,,,,#;5002,tcp,127.0.0.1/32,,,,,#;8000,tcp,,,,,,#;</esf:value>
            </esf:property>
            <esf:property array="false" encrypted="false" name="firewall.port.forwarding" type="String">
                <esf:value></esf:value>
            </esf:property>
            <esf:property array="false" encrypted="false" name="firewall.nat" type="String">
                <esf:value></esf:value>
            </esf:property>
        </esf:properties>
    </esf:configuration>
"""


def identity(value):
    return tuple(getattr(value, key) for key in (
        "st_dev", "st_ino", "st_uid", "st_gid", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns"))


def prepare(snapshot_path):
    path = Path(snapshot_path)
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_uid != os.geteuid():
        raise ValueError("Snapshot must be a single regular file owned by the application identity")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as snapshot:
        raw = snapshot.read()
        opened = os.fstat(snapshot.fileno())
    if identity(opened) != identity(before):
        raise ValueError("Snapshot changed while being read")
    content = raw.decode("utf-8")
    root = ET.fromstring(content)
    if root.tag.rsplit("}", 1)[-1] != "configurations":
        raise ValueError("Unsupported snapshot document")
    if any(node.tag.rsplit("}", 1)[-1] == "configuration" and node.get("pid") == FIREWALL_PID for node in root):
        return path, before, None
    position = content.rfind(CLOSING_TAG)
    if position < 0:
        raise ValueError("Unsupported snapshot closing tag")
    updated = (content[:position] + FIREWALL_CONFIGURATION + content[position:]).encode("utf-8")
    ET.fromstring(updated)
    return path, before, updated


def update(plans):
    # Validate every selected input before changing the baseline or latest file.
    # This is an atomic per-file bootstrap edit, not a key rotation/re-encryption
    # transaction and not a multi-file crash recovery protocol.
    for path, before, updated in plans:
        if updated is None:
            logging.info("%s already contains firewall configuration", path)
            continue
        if identity(path.lstat()) != identity(before):
            raise ValueError("Snapshot changed before replacement")
        fd, temporary = tempfile.mkstemp(prefix=".firewall-snapshot-", dir=path.parent)
        try:
            with os.fdopen(fd, "wb") as snapshot:
                os.fchown(snapshot.fileno(), before.st_uid, before.st_gid)
                os.fchmod(snapshot.fileno(), stat.S_IMODE(before.st_mode))
                snapshot.write(updated)
                snapshot.flush()
                os.fsync(snapshot.fileno())
            if identity(path.lstat()) != identity(before):
                raise ValueError("Snapshot changed before replacement")
            os.replace(temporary, path)
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
        logging.info("%s: added firewall-only configuration", path)


def selected(directory):
    if not directory.exists():
        return []
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError("Snapshot directory is not a regular directory")
    candidates = {}
    for path in directory.glob("snapshot_*.xml"):
        match = re.fullmatch(r"snapshot_(0|[1-9][0-9]*)\.xml", path.name)
        if match:
            candidates[int(match[1])] = path
    numbers = ({0} if 0 in candidates else set()) | ({max(candidates)} if candidates else set())
    return [candidates[number] for number in sorted(numbers)]


def main():
    logging.basicConfig(format="[customize_firewall_snapshot.py] %(levelname)s %(message)s", level=logging.INFO)
    parser = argparse.ArgumentParser()
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("snapshot", nargs="?", type=Path)
    choice.add_argument("--directory", type=Path, help="Check and edit only baseline plus largest numeric snapshot")
    args = parser.parse_args()
    paths = selected(args.directory) if args.directory is not None else [args.snapshot]
    update([prepare(path) for path in paths])


if __name__ == "__main__":
    main()
