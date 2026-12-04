"""The start-up step of a Nest release before R1 (0.2.207), in a test VM
(pre-r1-generation-vm.nix): the real `recover_boot` of 0.2.205
(pre-r1-runtime/), which tiaris-nest-first-boot runs at every start before
the Nest service, the web server and SSH may start. Only its state files live
where the harness keeps them (boot-entry-harness.py).

    TIARIS_PRE_R1_RUNTIME=<pre-r1-runtime> pre-r1-start.py
"""
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, os.environ['TIARIS_PRE_R1_RUNTIME'])
import appliance_state as state
import generation_update as update

ROOT = Path('/var/lib/boot-entry-test')
state.STATUS = update.STATUS = ROOT / 'status'
for name in ('PENDING', 'PREPARE', 'COMMIT', 'ROLLBACK', 'INSTALLED', 'KNOWN'):
    setattr(update, name, ROOT / 'control' / getattr(update, name).name)
update.ROOTS = ROOT / 'roots'
update.recover_boot()
print('PRE_R1_STARTED ' + json.dumps(state.current(), sort_keys=True), flush=True)
