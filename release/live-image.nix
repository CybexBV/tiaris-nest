# A separate opt-in build. Reuse the release's source pin without adding
# the desktop to every ordinary install. Only a public CA enters the store.
{ manageRepo, liveTrustCertificate, sourceDateEpoch, system ? "x86_64-linux" }:
let
  source = builtins.fromJSON (builtins.readFile ./workstation-netboot-source.json);
  names = (builtins.fromJSON (builtins.readFile ./github-repositories.json)).tiaris.names;
  pin = import ./nixpkgs.nix;
  ca = builtins.toPath liveTrustCertificate;
  pem = builtins.readFile ca;
  live = import (manageRepo + "/deploy/nixos/tiaris-live-netboot.nix");
in
assert builtins.elem source.repository names;
assert builtins.match "[0-9a-f]{40}" source.revision != null;
assert builtins.match "[0-9a-f]{40}" pin.revision != null;
assert system == "x86_64-linux";
assert builtins.stringLength pem <= 16384;
assert builtins.match "-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n?" pem != null;
live {
  inherit system sourceDateEpoch;
  nixpkgs = builtins.fetchTarball { inherit (pin) url sha256; };
  repoRoot = manageRepo;
  manageSourceRevision = source.revision;
  runtimeVersion = source.runtime_version;
  nixpkgsRevision = pin.revision;
  liveTrustCertificates = [ ca ];
}
