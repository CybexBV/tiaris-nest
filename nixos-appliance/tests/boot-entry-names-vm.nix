# The appliance update across NixOS 26.11's systemd-boot entry names, with the
# real installers, bootctl, EFI variables and systemd-boot.
#
# The VM runs NixOS 26.05 (nixpkgs 74cc63f, the pin before the move). Its
# update candidates are 26.05 systems too, but `cross` and `next` install
# their boot loader with NixOS 26.11's installer (`nixpkgsNext`, the release
# pin ddb397f): it names every entry after the SHA-256 of its contents and
# renames all entries it keeps, as the first 26.11 Nest release's switch does.
# `back` is a 26.05 installer again (the next update after a rollback over the
# crossing). boot-entry-harness.py runs the real update code (activate,
# commit, recover_boot); the script restarts the VM where the code asks for a
# restart, or cuts the power.
#
#   nix-build nixos-appliance/tests/boot-entry-names-vm.nix -A driver
{ nixpkgs ? builtins.fetchTarball {
    url = "https://github.com/NixOS/nixpkgs/archive/74cc63f702f7d60a557e152a57b40fb1fd0f72ac.tar.gz";
    sha256 = "102brk31m46v3p5n630zdl230ni0hjxrigc6n601k10rds8dqyfi";
  }
, nixpkgsNext ? builtins.fetchTarball { inherit (import ../../release/nixpkgs.nix) url sha256; }
}:
let
  loader = {
    boot.loader.systemd-boot.enable = true;
    boot.loader.systemd-boot.configurationLimit = 4; # as system.nix
    boot.loader.efi.canTouchEfiVariables = true;
    boot.loader.timeout = 3;
  };
  # NixOS 26.11's boot loader installer for this machine's ESP.
  next = import (nixpkgsNext + "/nixos/lib/eval-config.nix") {
    system = "x86_64-linux";
    modules = [
      loader
      {
        fileSystems."/" = { device = "/dev/vda"; fsType = "ext4"; };
        fileSystems."/boot" = { device = "/dev/vda1"; fsType = "vfat"; };
        system.stateVersion = "26.05";
      }
    ];
  };
  installer2611 = next.config.system.build.installBootLoader;
  runtime = ../runtime;
in
import (nixpkgs + "/nixos/tests/make-test-python.nix") ({ pkgs, lib, ... }: {
  name = "tiaris-nest-boot-entry-names";
  nodes.machine = { lib, ... }: {
    imports = [ loader ];
    system.stateVersion = "26.05";
    virtualisation.useBootLoader = true;
    virtualisation.useEFIBoot = true;
    virtualisation.memorySize = 1024;
    system.switch.enable = true;
    environment.systemPackages = [ pkgs.python3 ];
    environment.etc."boot-entry-test/variant".text = "base";
    # A boot loader VM holds only its own closure.
    environment.etc."boot-entry-test/runtime".source = runtime;
    environment.etc."boot-entry-test/harness.py".source = ./boot-entry-harness.py;
    specialisation = lib.genAttrs [ "g2" "g3" "cross" "next" "back" ] (name: {
      inheritParentConfig = true;
      configuration = {
        environment.etc."boot-entry-test/variant".text = lib.mkForce name;
        # The candidates of the crossing install the boot loader as NixOS 26.11 does.
        system.build.installBootLoader = lib.mkIf (name == "cross" || name == "next") (lib.mkForce installer2611);
      };
    });
  };
  testScript = ''
    import json

    harness_command = "TIARIS_RUNTIME=/etc/boot-entry-test/runtime python3 -B /etc/boot-entry-test/harness.py"

    def harness(*arguments, ok=True):
        command = harness_command + " " + " ".join(arguments)
        if ok:
            output = machine.succeed(command + " 2>&1")
        else:
            status, output = machine.execute(command + " 2>&1")
            assert status != 0, output
        print(output)
        lines = [line for line in output.splitlines() if line.startswith("HARNESS_STATE ")]
        return json.loads(lines[-1][len("HARNESS_STATE "):]) if lines else None

    def variant():
        return machine.succeed("cat /etc/boot-entry-test/variant").strip()

    systems = {}

    def system(name):
        return systems[name]

    def restart():
        machine.shutdown()
        machine.start()
        machine.wait_for_unit("multi-user.target")

    def hashed(name):
        return name.startswith("nixos-") and len(name) == len("nixos-") + 64 + len(".conf") and "generation" not in name

    def update_to(name):
        """A whole update that stays: arm, start the candidate, commit."""
        armed = harness("arm", system(name))
        assert armed["oneshot"] != armed["default"], armed
        assert armed["default"] == armed["current"]["loader_entry"], armed
        restart()
        assert variant() == name, variant()
        committed = harness("commit")
        assert committed["status"][:2] == ["succeeded", "committed"], committed
        assert committed["default"] == committed["current"]["loader_entry"], committed
        return armed, committed

    machine.start()
    machine.wait_for_unit("multi-user.target")
    assert variant() == "base"
    for name in ("g2", "g3", "cross", "next", "back"):
        systems[name] = machine.succeed(f"readlink -f /run/current-system/specialisation/{name}").strip()

    with subtest("a Nest on NixOS 26.05 names its entries after generations"):
        initial = harness("init")
        assert initial["known"] == ["1"], initial
        update_to("g2")
        _, committed = update_to("g3")
        assert committed["known"] == ["3", "2", "1"], committed
        assert committed["current"]["loader_entry"] == "nixos-generation-3.conf", committed
        assert not any(hashed(name) for name in committed["files"]), committed

    with subtest("a power cut right after the 26.11 installer starts the source from its copy"):
        machine.execute(harness_command + " arm " + system("cross") + " --cut-after-installer")
        cut = harness("state")
        assert cut["prepare"], cut
        assert cut["default"] == "tiaris-nest-source.conf", cut
        assert all(hashed(name) for name in cut["files"] if name != "tiaris-nest-source.conf"), cut
        assert "default nixos-" in cut["loader_conf"], cut
        machine.crash()
        machine.start()
        machine.wait_for_unit("multi-user.target")
        assert variant() == "g3", variant()
        recovered = harness("recover")
        assert recovered["selected"] == "tiaris-nest-source.conf", recovered
        assert recovered["status"][:2] == ["failed", "interrupted_preparation"], recovered
        assert recovered["generations"] == [1, 2, 3], recovered
        assert recovered["default"] == recovered["current"]["loader_entry"], recovered
        assert hashed(recovered["default"]), recovered
        assert "tiaris-nest-source.conf" not in recovered["files"], recovered

    with subtest("a candidate of the crossing that does not start falls back to the renamed source"):
        armed = harness("arm", system("cross"))
        assert all(hashed(name) for name in armed["files"]), armed
        assert armed["default"] == armed["current"]["loader_entry"], armed
        assert armed["oneshot"] != armed["default"] and hashed(armed["oneshot"]), armed
        # The candidate never starts: the one-shot is gone, the default stays.
        machine.succeed("bootctl set-oneshot '''")
        restart()
        assert variant() == "g3", variant()
        recovered = harness("recover")
        assert recovered["status"][:2] == ["rolled_back", "boot_fallback"], recovered
        assert recovered["generations"] == [1, 2, 3], recovered
        assert recovered["selected"] == armed["default"], recovered

    with subtest("the next update after it, with a 26.05 installer, fails its checks and goes back"):
        armed = harness("arm", system("back"))
        assert armed["oneshot"] == "nixos-generation-4.conf", armed
        assert armed["default"] == "nixos-generation-3.conf", armed
        assert any(hashed(name) for name in armed["files"]), armed
        restart()
        assert variant() == "back", variant()
        harness("commit", "--unhealthy", ok=False)
        restart()
        assert variant() == "g3", variant()
        recovered = harness("recover")
        assert recovered["status"] == ["rolled_back", "boot_fallback", "local_health_failed"], recovered
        assert recovered["generations"] == [1, 2, 3], recovered
        assert all(row[1] in ("1", "2", "3") for row in recovered["entries"]), recovered

    with subtest("the crossing update stays, and the oldest generation goes with its entries"):
        armed, committed = update_to("cross")
        assert all(hashed(name) for name in armed["files"]), armed
        assert committed["generations"] == [2, 3, 4], committed
        assert committed["known"] == ["4", "3", "2"], committed
        assert all(row[1] in ("2", "3", "4") for row in committed["entries"]), committed
        assert hashed(committed["current"]["loader_entry"]), committed

    with subtest("the next update on 26.11 keeps the names and prunes by what entries start"):
        before = {row[1]: row[0] for row in harness("state")["entries"]}
        armed, committed = update_to("next")
        assert {row[1]: row[0] for row in armed["entries"] if row[1] in ("3", "4")} == {k: v for k, v in before.items() if k in ("3", "4")}, (before, armed)
        assert committed["generations"] == [3, 4, 5], committed
        assert all(row[1] in ("3", "4", "5") for row in committed["entries"]), committed
        restart()
        assert variant() == "next", variant()
  '';
}) { system = "x86_64-linux"; }
