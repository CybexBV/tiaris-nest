# Start-up code of Nest 0.2.205

`appliance_state.py` and `generation_update.py` of Nest 0.2.205 (tag
`v0.2.205`, commit 6382583), unchanged: the last release before R1 (0.2.207),
whose start-up code reads only NixOS 26.05's boot entry names
(`nixos-generation-N.conf`). `pre-r1-generation-vm.nix` starts this code from
an entry NixOS 26.11's installer renamed, and checks that no such entry stays
in the boot menu after an update. Never edit these files: the VM test checks
their SHA-256.

    git show v0.2.205:nixos-appliance/runtime/appliance_state.py
    git show v0.2.205:nixos-appliance/runtime/generation_update.py
