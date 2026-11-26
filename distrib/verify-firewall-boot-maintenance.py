# SPDX-License-Identifier: EPL-2.0
from pathlib import Path
import runpy

if __name__ == '__main__':
    runpy.run_path(str(Path(__file__).parent / 'src/main/resources/scripts/kura_firewall_maintenance.py'), run_name='__main__')
