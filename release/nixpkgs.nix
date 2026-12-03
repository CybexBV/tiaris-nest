{
  revision = "ddb397fda8b255035d717e1d2b9170f57a8edfc7";
  url = "https://github.com/NixOS/nixpkgs/archive/ddb397fda8b255035d717e1d2b9170f57a8edfc7.tar.gz";
  sha256 = "0yfbj9wd1yr6njyzmhcyzfsmc669z8a501ap3364nynj9xs6pk0v";
  # The NixOS release of `revision` (its lib.trivial.release; the appliance
  # build asserts it) and its commit time, `lastModified` of
  # `nix flake metadata github:NixOS/nixpkgs/<revision> --json`. The Nest
  # follows the channel nixos-<release> and finds updates newer than this.
  release = "26.11";
  lastModified = 1796208495;
  # Pins of an earlier NixOS release this Nest still builds Blueprints on
  # while Tiaris moves organizations to `release`, one per line:
  #   { revision = "<40 hex>"; release = "26.05"; lastModified = <seconds>; }
  # Empty outside a move. docs/workstation-software-bases.md, "A new NixOS release".
  previous = [
    { revision = "74cc63f702f7d60a557e152a57b40fb1fd0f72ac"; release = "26.05"; lastModified = 1783549019; }
  ];
}
