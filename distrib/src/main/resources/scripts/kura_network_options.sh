#!/bin/bash
# Copyright (c) 2026 YOFC IOT and others
# SPDX-License-Identifier: EPL-2.0

exec /usr/bin/python3 -I -B "${BASH_SOURCE[0]%/*}/kura_network_options.py" "$@"
