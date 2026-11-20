#!/bin/bash
# Copyright (c) 2026 YOFC IOT and others
# SPDX-License-Identifier: EPL-2.0

set -euo pipefail
STATUS=${1:-}
BASE_DIR=${2:-}
KURA_SYMLINK=${3:-}
[ "$BASE_DIR" = /opt/eclipse ] && [ "$KURA_SYMLINK" = kura ] || exit 1
[ "$STATUS" = install ] || [ "$STATUS" = upgrade ] || exit 1
CODE_DIR="$BASE_DIR/$KURA_SYMLINK/libexec/addons/networking"
source "$CODE_DIR/sibling_registry.sh"
update_sibling_registry check networking "$BASE_DIR" "$KURA_SYMLINK"

# Installing a provider is not a handover of the system network. Keep the
# administrator's NM profiles, Netplan/cloud-init renderer, services, DNS,
# firewall and snapshots. A code upgrade cannot infer a legacy handover.
python3 -I "$CODE_DIR/kura_firewall_state.py"
python3 -I "$CODE_DIR/kura_network_unit.py" "$STATUS"
systemctl daemon-reload
bash "$CODE_DIR/kura_network_options.sh" "$STATUS"
update_sibling_registry install networking "$BASE_DIR" "$KURA_SYMLINK"
echo "Kura networking code installed; system networking and snapshots preserved."
