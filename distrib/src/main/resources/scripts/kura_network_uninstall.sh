#!/bin/bash
# Copyright (c) 2026 YOFC IOT and others
# SPDX-License-Identifier: EPL-2.0

set -euo pipefail
[ "${1:-}" = remove ] && [ "${2:-}" = /opt/eclipse ] && [ "${3:-}" = kura ] || exit 1
CODE_DIR=/opt/eclipse/kura/libexec/addons/networking
source "$CODE_DIR/sibling_registry.sh"
update_sibling_registry check networking /opt/eclipse kura

# Removal is not a rollback of an unknown historical handover. Never flush
# all kernel rules, restore guessed backups, remove leases, change renderer
# or rewrite global PAM/D-Bus/polkit configuration here.
python3 -I "$CODE_DIR/kura_network_unit.py" check
bash "$CODE_DIR/kura_network_options.sh" remove
python3 -I "$CODE_DIR/kura_network_unit.py" remove
systemctl daemon-reload
update_sibling_registry remove networking /opt/eclipse kura
echo "Kura networking code removed; system networking and retained data preserved."
