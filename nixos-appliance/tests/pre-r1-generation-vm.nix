# A generation of a release before R1 (0.2.207) kept across NixOS 26.11's
# boot entry rename, with the real start-up code of 0.2.205
# (pre-r1-runtime/), the real installers, bootctl, EFI variables and
# systemd-boot.
#
# Production's Nests went 0.2.205 -> 0.2.211 (R1) -> 0.2.213 and kept all
# three generations. The crossing's 26.11 installer renamed 0.2.205's entry
# too, and 0.2.205's start-up step refuses the new name, so that generation
# could no longer start its Nest service, web server or SSH. The VM plays it
# out: generation 1 is 0.2.205, generation 2 R1 (a 26.05 installer), the
# crossing installs with NixOS 26.11's (`nixpkgsNext`). The update code of
# 0.2.213 and older arms (`--older`); the crossing commits with this
# release's code, which retires generation 1. The way back to R1 still
# starts. boot-entry-harness.py runs the update code, pre-r1-start.py the
# start-up step of 0.2.205.
#
# Before the commit a sweep only hides generation 1: the candidate fails,
# and R1's own rollback restores records that still name it, whole. Then
# retirement is made hard on purpose: generation 1 has lost its record (as
# older code's cut-off cleanup could leave it), so only the release its
# system installs says what it is; the sweep after the commit fails to
# delete it, and the next is cut off by a power cut right after its profile
# link went. The next start finishes it from the sweep's journal, store root
# too. (Between R1's arming and the candidate's first sweep the renamed
# entry is on the menu: code already installed does that, nothing here can.)
#
#   nix-build nixos-appliance/tests/pre-r1-generation-vm.nix -A driver
{ nixpkgs ? builtins.fetchTarball {
    url = "https://github.com/NixOS/nixpkgs/archive/74cc63f702f7d60a557e152a57b40fb1fd0f72ac.tar.gz";
    sha256 = "102brk31m46v3p5n630zdl230ni0hjxrigc6n601k10rds8dqyfi";
  }
, nixpkgsNext ? builtins.fetchTarball { inherit (import ../../release/nixpkgs.nix) url sha256; }
}:
# The start-up code of 0.2.205 exactly as released (pre-r1-runtime/README.md).
assert builtins.hashFile "sha256" ./pre-r1-runtime/appliance_state.py
  == "9881a1645aa900dfdd4df6a6d0053d8d2e50f0b0a6b12a6aad5becb365853ae5";
assert builtins.hashFile "sha256" ./pre-r1-runtime/generation_update.py
  == "20f390f6857616b0cf2db149ad13b2b9d4e0f582274709411030a6a05f3124e2";
let
  # What module.nix's activation installs as the system's release.
  releaseOf = pkgs: release: ''
    install -d -m0755 /usr/share/tiaris-nest
    install -m0444 ${pkgs.writeText "nest-system-inputs.json" (builtins.toJSON { schema = "tiaris.nest.system-inputs.v3"; release_id = release; })} /usr/share/tiaris-nest/appliance-release.json
  '';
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
in
import (nixpkgs + "/nixos/tests/make-test-python.nix") ({ pkgs, lib, ... }: {
  name = "tiaris-nest-pre-r1-generation";
  nodes.machine = { lib, pkgs, ... }: {
    imports = [ loader ];
    system.stateVersion = "26.05";
    virtualisation.useBootLoader = true;
    virtualisation.useEFIBoot = true;
    virtualisation.memorySize = 1024;
    system.switch.enable = true;
    environment.systemPackages = [ pkgs.python3 ];
    environment.etc."boot-entry-test/variant".text = "base";
    system.activationScripts.tiaris-nest-release = releaseOf pkgs "0.2.205";
    environment.etc."boot-entry-test/runtime".source = ../runtime;
    environment.etc."boot-entry-test/harness.py".source = ./boot-entry-harness.py;
    environment.etc."boot-entry-test/pre-r1-runtime".source = ./pre-r1-runtime;
    environment.etc."boot-entry-test/pre-r1-start.py".source = ./pre-r1-start.py;
    specialisation = lib.genAttrs [ "r1" "cross" ] (name: {
      inheritParentConfig = true;
      configuration = {
        environment.etc."boot-entry-test/variant".text = lib.mkForce name;
        system.activationScripts.tiaris-nest-release = lib.mkForce (releaseOf pkgs ({ r1 = "0.2.211"; cross = "0.2.213"; }.${name}));
        system.build.installBootLoader = lib.mkIf (name == "cross") (lib.mkForce installer2611);
      };
    });
  };
  testScript = ''
    import json

    harness_command = "TIARIS_RUNTIME=/etc/boot-entry-test/runtime python3 -B /etc/boot-entry-test/harness.py"
    start_command = ("TIARIS_PRE_R1_RUNTIME=/etc/boot-entry-test/pre-r1-runtime "
                     "python3 -B /etc/boot-entry-test/pre-r1-start.py")

    def harness(*arguments):
        output = machine.succeed(harness_command + " " + " ".join(arguments) + " 2>&1")
        print(output)
        lines = [line for line in output.splitlines() if line.startswith("HARNESS_STATE ")]
        return json.loads(lines[-1][len("HARNESS_STATE "):])

    def pre_r1_start(ok=True):
        if ok:
            output = machine.succeed(start_command + " 2>&1")
        else:
            status, output = machine.execute(start_command + " 2>&1")
            assert status != 0, output
        print(output)
        return output

    def variant():
        return machine.succeed("cat /etc/boot-entry-test/variant").strip()

    def restart():
        machine.shutdown()
        machine.start()
        machine.wait_for_unit("multi-user.target")

    def hashed(name):
        return name.startswith("nixos-") and len(name) == len("nixos-") + 64 + len(".conf") and "generation" not in name

    def entry_of(report, generation, toplevel):
        # A generation also has entries for its specialisations: the one
        # that starts the generation's own system.
        rows = [row[0] for row in report["entries"] if row[1] == generation and row[2] == toplevel]
        assert len(rows) == 1, report
        return rows[0]

    machine.start()
    machine.wait_for_unit("multi-user.target")
    assert variant() == "base"
    systems = {name: machine.succeed(f"readlink -f /run/current-system/specialisation/{name}").strip()
               for name in ("r1", "cross")}
    systems["base"] = machine.succeed("readlink -f /run/current-system").strip()

    with subtest("0.2.205 starts from the entry name it knows"):
        initial = harness("init", "--release", "0.2.205")
        assert initial["known"] == ["1"], initial
        assert initial["current"]["loader_entry"] == "nixos-generation-1.conf", initial
        assert "PRE_R1_STARTED" in pre_r1_start()

    with subtest("0.2.205 updates to R1, which keeps it"):
        harness("arm", systems["r1"], "--release", "0.2.211", "--older")
        restart()
        assert variant() == "r1", variant()
        committed = harness("commit", "--release", "0.2.211", "--older")
        assert committed["status"][:2] == ["succeeded", "committed"], committed
        assert committed["known"] == ["2", "1"], committed
        assert not any(hashed(name) for name in committed["files"]), committed

    with subtest("R1 arms the crossing; 0.2.205 cannot start from its renamed entry"):
        armed = harness("arm", systems["cross"], "--release", "0.2.213", "--older")
        assert all(hashed(name) for name in armed["files"]), armed
        renamed = entry_of(armed, "1", systems["base"])
        machine.succeed(f"bootctl set-oneshot {renamed}")
        restart()
        assert variant() == "base", variant()
        output = pre_r1_start(ok=False)
        assert "booted loader entry is not an appliance generation" in output, output
        # The next start is the source's again: the candidate never ran.
        restart()
        assert variant() == "r1", variant()
        recovered = harness("recover", "--older")
        assert recovered["status"][:2] == ["rolled_back", "boot_fallback"], recovered
        assert recovered["known"] == ["2", "1"], recovered

    with subtest("before the commit a sweep only hides 0.2.205; R1's rollback finds it whole"):
        harness("arm", systems["cross"], "--release", "0.2.213", "--older")
        restart()
        assert variant() == "cross", variant()
        started = harness("recover", "--release", "0.2.213")
        assert started["status"][:2] == ["health_checking", "booted_candidate"], started
        hidden = harness("sweep", "--release", "0.2.213")
        assert hidden["generations"] == [1, 2, 3], hidden
        assert "1" not in [row[1] for row in hidden["entries"]], hidden
        assert hidden["known"] == ["2", "1"], hidden
        status, output = machine.execute(harness_command + " commit --release 0.2.213 --unhealthy 2>&1")
        print(output)
        assert status != 0 and "rollback_pending" in harness("state")["status"], output
        restart()
        assert variant() == "r1", variant()
        back = harness("recover", "--older")
        assert back["status"][:2] == ["rolled_back", "boot_fallback"], back
        # The records R1 sealed name generations that are all still there.
        assert back["known"] == ["2", "1"], back
        assert back["generations"] == [1, 2], back
        assert "1" not in [row[1] for row in back["entries"]], back

    with subtest("0.2.205 loses its record; its system still says what it is"):
        forgotten = harness("forget", "1")
        assert forgotten["known"] == ["2"], forgotten
        assert forgotten["generations"] == [1, 2], forgotten
        assert "good-1" in forgotten["roots"], forgotten

    with subtest("R1 arms the crossing again; the candidate commits, a failing sweep waits"):
        harness("arm", systems["cross"], "--release", "0.2.213", "--older")
        restart()
        assert variant() == "cross", variant()
        started = harness("recover", "--release", "0.2.213")
        assert started["status"][:2] == ["health_checking", "booted_candidate"], started
        committed = harness("commit", "--release", "0.2.213")
        assert committed["status"][:2] == ["succeeded", "committed"], committed
        assert committed["generations"] == [1, 2, 3], committed
        output = machine.succeed(harness_command + " sweep --release 0.2.213 --fail-retire 2>&1")
        print(output)
        assert "Retiring generations that cannot start waits for the next pass" in output, output
        assert harness("state")["generations"] == [1, 2, 3]

    with subtest("the sweep is cut off after the profile generation went"):
        status, output = machine.execute(harness_command + " sweep --release 0.2.213 --cut-retire 2>&1")
        print(output)
        assert status != 0 and "PowerCut" in output, output
        cut = harness("state")
        assert cut["status"][:2] == ["succeeded", "committed"], cut
        assert cut["generations"] == [2, 3], cut
        # Nothing but the journal says what generation 1 was: its record went
        # earlier, its profile link now. Its root and renamed entry remain.
        assert cut["retiring"] == ["1"], cut
        assert "good-1" in cut["roots"], cut
        assert "1" in [row[1] for row in cut["entries"]], cut

    with subtest("the next start finishes it, and 0.2.205 leaves the boot menu"):
        restart()
        assert variant() == "cross", variant()
        harness("recover", "--release", "0.2.213")
        committed = harness("sweep", "--release", "0.2.213")
        assert committed["status"][:2] == ["succeeded", "committed"], committed
        assert committed["retiring"] == [], committed
        assert "good-1" not in committed["roots"], committed
        assert committed["known"] == ["3", "2"], committed
        assert committed["generations"] == [2, 3], committed
        assert sorted(row[1] for row in committed["entries"]) == ["2", "3"], committed
        assert len(committed["files"]) == 2, committed
        # The entry files bootctl finds on the ESP ("loader" rows are what the
        # firmware listed when this boot started).
        listed = json.loads(machine.succeed("bootctl --json=short list"))
        assert sorted(item["id"] for item in listed if item.get("type") == "type1") == sorted(committed["files"]), listed

    with subtest("the way back to R1 starts under its new name"):
        r1 = entry_of(committed, "2", systems["r1"])
        machine.succeed(f"bootctl set-oneshot {r1}")
        restart()
        assert variant() == "r1", variant()
        back = harness("recover")
        assert back["selected"] == r1, back
        assert back["current"]["system_generation"] == "2", back
        restart()
        assert variant() == "cross", variant()
  '';
}) { system = "x86_64-linux"; }
