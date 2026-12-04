{ nixpkgs, pkgs, common }:
{
  assistTurn = import ./assist-turn-vm.nix { inherit nixpkgs; };
  console = import ./console-vm.nix { inherit nixpkgs; inherit (common) installerKiosk; };
  blueprintCachePolicy = import ./blueprint-cache-policy.nix { inherit nixpkgs pkgs; };
  # The VM stays on NixOS 26.05; `nixpkgs` (the pin) installs the crossing.
  bootEntryNames = import ./boot-entry-names-vm.nix { nixpkgsNext = nixpkgs; };
  # A generation before R1 kept across the rename, with 0.2.205's start-up code.
  preR1Generation = import ./pre-r1-generation-vm.nix { nixpkgsNext = nixpkgs; };
  daemonPath = import ./daemon-path-vm.nix { inherit nixpkgs; };
  # A power cut left Nix's fetcher cache damaged: the start-up unit removes it.
  nixCacheCheck = import ./nix-cache-check-vm.nix { inherit nixpkgs; };
  sshPolicy = import ./ssh-policy-vm.nix { inherit nixpkgs common; };
  firstBoot = import ./first-boot-vm.nix { inherit nixpkgs common; };
  installPermissions = import ./install-permissions-vm.nix { inherit nixpkgs common; };
  networkOrdering = import ./network-ordering-vm.nix { inherit nixpkgs common; };
  networkReconfigure = import ./network-reconfigure-vm.nix { inherit nixpkgs common; };
  runtime = import (nixpkgs + "/nixos/tests/make-test-python.nix") ({ pkgs, ... }: {
    name = "tiaris-nest-nixos-runtime-policy";
    nodes.machine = { config, lib, ... }: {
      imports = [ ../module.nix ];
      services.tiaris-nest = { enable = true; appliance = common; };
      # Deliberately no installed STATE: this VM proves fail-closed service and
      # trust policy without manufacturing enrollment or candidate success.
      system.stateVersion = "26.05";
      services.timesyncd.enable = lib.mkForce false;
      environment.etc."qualification/nginx-command".text = config.systemd.services.nginx.serviceConfig.ExecStart;
      environment.etc."qualification/build.nix".text = ''
        builtins.derivation {
          name = "tiaris-untrusted-daemon-build";
          system = "x86_64-linux";
          builder = (builtins.storePath "${pkgs.bash}") + "/bin/bash";
          args = [ "-c" "echo tiaris-daemon-build > $out" ];
        }
      '';
      environment.etc."qualification/network.json".text = builtins.toJSON {
        network = { version = 2; renderer = "networkd"; ethernets.tiaris-nest = {
          match.macaddress = "02:00:00:00:00:42"; set-name = "enp-test"; dhcp4 = false; dhcp6 = false;
          addresses = [ "192.0.2.42/24" ]; routes = [ { to = "default"; via = "192.0.2.1"; } ];
          nameservers.addresses = [ "192.0.2.53" ];
        }; };
      };
      environment.etc."qualification/config.toml".text = ''
        [server]
        listen_addr = "127.0.0.1:8080"
        public_base_url = "http://192.0.2.42"
        [paths]
        data_dir = "/var/lib/tiaris-nest/state/agent"
        database_path = "/var/lib/tiaris-nest/state/agent/tiaris-nest.sqlite"
        boot_assets_dir = "/var/cache/tiaris-nest/www"
        static_dir = "/var/cache/tiaris-nest/www/assets"
        tftp_dir = "/var/cache/tiaris-nest/tftp"
        [auth]
        admin_token = "public-qualification-fixture-only"
        [build]
        work_dir = "/var/cache/tiaris-nest/build"
        output_dir = "/var/cache/tiaris-nest/build-outputs"
        nix_binary = "/usr/bin/nix"
        manage_source_url_template = "tarball+file:///usr/share/tiaris-nest/manage-source/{revision}.tar"
        [cache]
        root_dir = "/var/cache/tiaris-nest/www/cache"
        private_key_path = "/var/lib/tiaris-nest/state/agent/cache-private.pem"
        public_key_path = "/var/lib/tiaris-nest/state/agent/cache-public.pem"
        [update]
        trusted_public_key = "${common.releasePublicKey}"
        [manage]
        enabled = true
        api_url = "https://192.0.2.1"
        organization_id = "00000000-0000-4000-8000-000000000001"
        organization_slug = "qualification"
        state_path = "/var/lib/tiaris-nest/state/agent/manage-state.json"
      '';
    };
    testScript = ''
      def permit_component(unit):
          # Dependency lists cannot be subtracted using a systemd drop-in.
          # Preserve the real packaged service command and credentials, while
          # replacing this unit only inside the isolated component-test VM.
          machine.succeed(f"sed '/^Requires=/d' /etc/systemd/system/{unit}.service > /tmp/{unit}.service")
          machine.succeed(f"cp /tmp/{unit}.service /run/systemd/system/qualification-{unit}.service")

      machine.start()
      machine.wait_for_unit("multi-user.target")
      machine.succeed("test $(id -u tiaris-nest) = 985")
      machine.succeed("test $(stat -c %U /nix/store) = root")
      machine.succeed("grep -q 'trusted-users = root' /etc/nix/nix.conf")
      machine.fail("systemctl is-active tiaris-nest.service")
      machine.fail("systemctl is-active sshd.service")
      machine.succeed("test -f /usr/share/tiaris-nest/system-identity.json")
      machine.succeed("test $(stat -c %a /usr/share/tiaris-nest/manage-source) = 755")
      machine.succeed("test $(stat -c %h /usr/share/tiaris-nest/manage-source/*.tar) = 1")
      machine.succeed("mkdir -p /run/nginx /var/log/nginx")
      machine.succeed(machine.succeed("cat /etc/qualification/nginx-command").strip() + " -t")
      machine.succeed("runuser -u tiaris-nest -- sh -c 'printf public-asset > /var/cache/tiaris-nest/www/assets/qualification.txt; chmod 0644 /var/cache/tiaris-nest/www/assets/qualification.txt'")
      # The installed-state test above proved startup is blocked. Permit only
      # nginx in this disposable fixture to exercise its real worker identity.
      permit_component("nginx")
      machine.succeed("systemctl daemon-reload && systemctl start qualification-nginx")
      machine.wait_for_open_port(80)
      machine.succeed("curl --noproxy '*' --fail --silent --show-error http://127.0.0.1/assets/qualification.txt | grep -Fx public-asset")
      machine.fail("runuser -u nginx -- test -r /var/lib/tiaris-nest/state/agent/manage-state.json")
      machine.fail("runuser -u tiaris-nest -- touch /nix/store/tiaris-unauthorized-write")
      machine.succeed("runuser -u tiaris-nest -- touch /var/cache/tiaris-nest/appliance-updates/inbox/allowed")
      machine.fail("runuser -u tiaris-nest -- touch /var/cache/tiaris-nest/appliance-updates/private/forbidden")
      machine.wait_for_unit("nix-daemon.socket")
      machine.succeed("runuser -u tiaris-nest -- nix store ping --store daemon")
      machine.succeed("runuser -u tiaris-nest -- nix-build /etc/qualification/build.nix --no-out-link | xargs cat | grep -Fx tiaris-daemon-build")
      machine.succeed("ip link add enp-test type dummy")
      machine.succeed("ip link set enp-test address 02:00:00:00:00:42 up")
      # networkd starts only after the approved plan is rendered
      # (tiaris-nest-network-render), so the plan is in place first, as on
      # an installed Nest.
      machine.succeed("install -d -m0750 -o root -g tiaris-nest /var/lib/tiaris-nest/control")
      machine.succeed("install -m0600 /etc/qualification/network.json /var/lib/tiaris-nest/control/netplan-approved.json")
      machine.succeed("install -m0600 /etc/qualification/network.json /etc/netplan/90-tiaris-nest.yaml")
      machine.succeed("/usr/lib/tiaris-nest/tiaris-nest-netplan-activate")
      machine.wait_until_succeeds("ip -4 address show dev enp-test | grep -F 192.0.2.42/24")
      machine.succeed("printf '192.0.2.0/24\\n2001:db8::/32\\n' > /var/lib/tiaris-nest/control/management-cidrs.txt")
      machine.succeed("chmod 0640 /var/lib/tiaris-nest/control/management-cidrs.txt")
      machine.succeed("/usr/lib/tiaris-nest/tiaris-nest-firewall")
      machine.succeed("/usr/lib/tiaris-nest/tiaris-nest-firewall")
      machine.succeed("nft list table inet tiaris_nest | grep -F 'tcp dport 22 drop'")
      machine.succeed("ln -s /usr/share/tiaris-nest/manage-source /tmp/unsafe-source-directory")
      machine.fail("${pkgs.python3}/bin/python3 ${../runtime/source-copy.py} ${common.sourceArchive} /tmp/unsafe-source-directory")
      # This is a local service-component fixture, not an enrolled-install test:
      # retain the earlier fail-closed proof, then bypass only that dependency
      # so real packaged binaries can probe their actual HTTP and TFTP assets.
      machine.succeed("install -d -m0750 -o root -g tiaris-nest /var/lib/tiaris-nest/state")
      machine.succeed("install -d -m0700 -o tiaris-nest -g tiaris-nest /var/lib/tiaris-nest/state/agent /var/lib/tiaris-nest/state/inbox /var/cache/tiaris-nest/agent/{home,cache,config,state,tmp} /var/cache/tiaris-nest/{build,build-outputs}")
      machine.succeed("install -d -m0755 -o tiaris-nest -g tiaris-nest /var/cache/tiaris-nest/www/cache")
      machine.succeed("install -d -m0755 -o root -g root /var/cache/tiaris-nest/tftp")
      machine.succeed("install -m0644 /usr/lib/ipxe/snponly.efi /var/cache/tiaris-nest/tftp/snponly.efi")
      machine.succeed("install -m0644 /usr/lib/ipxe/ipxe-amd64.efi /var/cache/tiaris-nest/tftp/ipxe.efi")
      machine.succeed("install -m0644 /usr/share/tiaris-nest/autoexec.ipxe /var/cache/tiaris-nest/tftp/autoexec.ipxe")
      machine.succeed("install -m0640 -o root -g tiaris-nest /etc/qualification/config.toml /etc/tiaris-nest/config.toml")
      machine.succeed("/usr/bin/tiaris-nest validate-appliance-config")
      permit_component("tftpd-hpa")
      permit_component("tiaris-nest")
      machine.succeed("systemctl daemon-reload && systemctl start qualification-tftpd-hpa qualification-tiaris-nest")
      machine.wait_for_open_port(8080)
      # NixOS readiness must include fresh, real PXE supervisor evidence. With
      # no authenticated inventory it cannot report ready just because HTTP
      # and TFTP are serving; the local component fixture then supplies one
      # complete document and runs the actual hardened supervisor.
      machine.fail("curl --fail --silent 'http://127.0.0.1:8080/healthz?tiaris_fresh=1'")
      machine.succeed("python3 -c 'import json,time; print(json.dumps({\"received_at\":int(time.time()),\"desired\":{\"schema\":\"tiaris.nest.pxe-discovery.v1\",\"server_device_id\":\"qualification\",\"complete\":True},\"bootloader_filename\":\"snponly.efi\"}))' > /var/lib/tiaris-nest/state/agent/pxe-discovery.json")
      machine.succeed("chown tiaris-nest:tiaris-nest /var/lib/tiaris-nest/state/agent/pxe-discovery.json && chmod 0600 /var/lib/tiaris-nest/state/agent/pxe-discovery.json")
      machine.succeed("systemctl restart tiaris-nest-pxe")
      machine.wait_until_succeeds("jq -e '.status == \"active\" and .reason == \"proxy_ready\"' /run/tiaris-nest-pxe/status.json", timeout=90)
      machine.succeed("ss -lunp | grep -F ':67 '")
      machine.wait_until_succeeds("curl --fail --silent 'http://127.0.0.1:8080/healthz?tiaris_fresh=1'")
      machine.succeed("chmod 0600 /var/cache/tiaris-nest/tftp/autoexec.ipxe")
      machine.fail("curl --fail --silent 'http://127.0.0.1:8080/healthz?tiaris_fresh=1'")
      machine.succeed("chmod 0644 /var/cache/tiaris-nest/tftp/autoexec.ipxe")
      machine.succeed("curl --fail --silent 'http://127.0.0.1:8080/healthz?tiaris_fresh=1'")
      # A week without Tiaris: the document only ages. The proxy keeps
      # answering computers and the Nest stays ready, reported as stale.
      # The aged file is the one Nest 0.2.177 wrote (no boot file beside the
      # document, the Nest's own row in `peers`): what a Nest finds that
      # updated from 0.2.177 and has not reached Tiaris since.
      machine.succeed("jq -c '.received_at -= 7 * 24 * 3600 | del(.bootloader_filename) | .desired.peers = [{server_device_id: .desired.server_device_id, address: \"192.0.2.4\", mac: \"02:00:00:00:00:01\", bootloader_filename: \"snponly.efi\", proxy_capable: true}] | .desired.clients = []' /var/lib/tiaris-nest/state/agent/pxe-discovery.json > /tmp/pxe-discovery.json")
      machine.succeed("install -m0600 -o tiaris-nest -g tiaris-nest /tmp/pxe-discovery.json /var/lib/tiaris-nest/state/agent/pxe-discovery.json")
      machine.wait_until_succeeds("jq -e '.status == \"active\" and .reason == \"inventory_stale\" and .eligible' /run/tiaris-nest-pxe/status.json", timeout=60)
      machine.succeed("ss -lunp | grep -F ':67 '")
      machine.succeed("curl --fail --silent 'http://127.0.0.1:8080/healthz?tiaris_fresh=1'")
      machine.succeed("systemctl stop tiaris-nest-pxe")
      machine.fail("curl --fail --silent 'http://127.0.0.1:8080/healthz?tiaris_fresh=1'")
      # What the updater asks of a candidate whose predecessor did not answer
      # network starts either: the same health, PXE left out.
      machine.succeed("curl --fail --silent 'http://127.0.0.1:8080/healthz?tiaris_fresh=1&tiaris_without_pxe=1'")
    '';
  }) { inherit (pkgs.stdenv.hostPlatform) system; };
}
