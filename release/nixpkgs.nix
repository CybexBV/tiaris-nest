{
  revision = "74cc63f702f7d60a557e152a57b40fb1fd0f72ac";
  url = "https://github.com/NixOS/nixpkgs/archive/74cc63f702f7d60a557e152a57b40fb1fd0f72ac.tar.gz";
  sha256 = "102brk31m46v3p5n630zdl230ni0hjxrigc6n601k10rds8dqyfi";
  # The NixOS release of `revision` (its lib.trivial.release; the appliance
  # build asserts it) and its commit time, `lastModified` of
  # `nix flake metadata github:NixOS/nixpkgs/<revision> --json`. The Nest
  # follows the channel nixos-<release> and finds updates newer than this.
  release = "26.05";
  lastModified = 1783549019;
  # Pins of an earlier NixOS release this Nest still builds Blueprints on
  # while Tiaris moves organizations to `release`, one per line:
  #   { revision = "<40 hex>"; release = "26.05"; lastModified = <seconds>; }
  # Empty outside a move. docs/workstation-software-bases.md, "A new NixOS release".
  previous = [
  ];
}
