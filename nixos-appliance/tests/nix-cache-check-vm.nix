# A power cut can leave Nix's fetcher cache no longer a database; every later
# Nix call of the daemon then fails at once ("file is not a database"), so no
# Blueprint builds. The appliance's own start-up unit (evaluated from the real
# module) removes only damaged cache databases, the daemon's as its user and
# root's as root, never through a link, and the same Nix call works again.
{ nixpkgs ? builtins.fetchTarball (let pin = import ../../release/nixpkgs.nix; in { inherit (pin) url sha256; }) }:
let
  configurations = import ./console-config.nix { inherit nixpkgs; };
  unit = configurations.installed.systemd.services.tiaris-nest-nix-cache-check;
  daemon = configurations.installed.systemd.services.tiaris-nest;
  # Runs once per boot, before the daemon's first Nix call.
  ordered = builtins.elem "tiaris-nest.service" unit.wantedBy
    && builtins.elem "tiaris-nest.service" unit.before
    && unit.serviceConfig.User == daemon.serviceConfig.User
    && unit.serviceConfig.RemainAfterExit;
in
assert ordered;
import (nixpkgs + "/nixos/tests/make-test-python.nix") ({ pkgs, ... }: {
  name = "tiaris-nest-nix-cache-check";
  nodes.machine = { ... }: {
    system.stateVersion = "26.05";
    users.groups.tiaris-nest = { };
    users.users.tiaris-nest = { isSystemUser = true; group = "tiaris-nest"; };
    environment.systemPackages = [ pkgs.sqlite ];
    systemd.services.nix-cache-check.serviceConfig = {
      inherit (unit.serviceConfig) Type User Group UMask ExecStart;
    };
  };
  testScript = ''
    cache = "/var/cache/tiaris-nest/agent/cache"
    home = "/var/cache/tiaris-nest/agent/home"
    nix = (
        f"runuser -u tiaris-nest -- env HOME={home} XDG_CACHE_HOME={cache} NIX_USER_CONF_FILES=/dev/null "
        "nix --extra-experimental-features 'nix-command flakes' --option accept-flake-config false "
        "eval --raw path:/srv/flake#x"
    )

    machine.wait_for_unit("multi-user.target")
    machine.succeed(f"install -d -o tiaris-nest -g tiaris-nest -m 0700 /var/cache/tiaris-nest /var/cache/tiaris-nest/agent {cache} {home}")
    machine.succeed("mkdir -p /srv/flake && echo '{ outputs = { self }: { x = \"works\"; }; }' > /srv/flake/flake.nix && chmod -R a+rX /srv")

    with subtest("a fetcher cache a power cut left without its header stops every Nix call"):
        assert machine.succeed(nix) == "works"
        machine.succeed(f"ls {cache}/nix/fetcher-cache-v*.sqlite")
        machine.succeed(f"for f in {cache}/nix/fetcher-cache-v*.sqlite; do dd if=/dev/zero of=$f bs=4096 count=1 conv=notrunc status=none; done")
        error = machine.fail(f"{nix} 2>&1")
        assert "file is not a database" in error, error

    with subtest("the unit removes only damaged cache databases"):
        machine.succeed(f"install -d -o tiaris-nest -g tiaris-nest -m 0700 {cache}/nix/eval-cache-v6")
        machine.succeed(f"runuser -u tiaris-nest -- sqlite3 {cache}/nix/eval-cache-v6/intact.sqlite 'create table t(x); insert into t values (1);'")
        machine.succeed(f"runuser -u tiaris-nest -- sh -c 'head -c 8192 /dev/urandom > {cache}/nix/eval-cache-v6/damaged.sqlite'")
        machine.succeed(f"runuser -u tiaris-nest -- touch {cache}/nix/fetcher-cache-v4.sqlite-journal")
        machine.succeed(f"install -d -o tiaris-nest -g tiaris-nest -m 0700 {cache}/nix/tarball-cache-v2")
        machine.succeed(f"runuser -u tiaris-nest -- touch {cache}/nix/tarball-cache-v2/HEAD")
        machine.succeed("head -c 4096 /dev/zero > /srv/outside.sqlite")
        machine.succeed(f"ln -s /srv/outside.sqlite {cache}/nix/linked.sqlite")
        machine.succeed("mkdir -p /root/.cache/nix && head -c 8192 /dev/urandom > /root/.cache/nix/fetcher-cache-v4.sqlite")
        machine.succeed("sqlite3 /root/.cache/nix/kept.sqlite 'create table t(x);'")
        machine.succeed("systemctl start nix-cache-check.service")
        print(machine.succeed("journalctl -u nix-cache-check.service --no-pager"))
        machine.fail(f"ls {cache}/nix/fetcher-cache-v*.sqlite*")
        machine.fail(f"test -e {cache}/nix/tarball-cache-v2")
        machine.fail(f"test -e {cache}/nix/eval-cache-v6/damaged.sqlite")
        machine.fail("test -e /root/.cache/nix/fetcher-cache-v4.sqlite")
        machine.succeed(f"test -f {cache}/nix/eval-cache-v6/intact.sqlite")
        machine.succeed("test -f /root/.cache/nix/kept.sqlite")
        machine.succeed(f"test -L {cache}/nix/linked.sqlite && test -s /srv/outside.sqlite")

    with subtest("the same Nix call works again, and a healthy cache stays"):
        assert machine.succeed(nix) == "works"
        machine.succeed(f"install -d -o tiaris-nest -g tiaris-nest -m 0700 {cache}/nix/tarball-cache-v2")
        machine.succeed("systemctl start nix-cache-check.service")
        machine.succeed(f"ls {cache}/nix/fetcher-cache-v*.sqlite")
        machine.succeed(f"test -d {cache}/nix/tarball-cache-v2")
        assert machine.succeed(nix) == "works"
  '';
}) { system = "x86_64-linux"; }
