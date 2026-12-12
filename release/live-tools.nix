# Trust material stays outside the Nix store. This shell contains only tools.
{ system ? "x86_64-linux" }:
let
  pin = import ./nixpkgs.nix;
  pkgs = import (builtins.fetchTarball { inherit (pin) url sha256; }) { inherit system; };
in pkgs.mkShellNoCC {
  packages = with pkgs; [ openssl python3 sbsigntool systemdUkify ];
  UKIFY_STUB = "${pkgs.systemd}/lib/systemd/boot/efi/linuxx64.efi.stub";
}
