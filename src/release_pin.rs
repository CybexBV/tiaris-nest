//! The nixpkgs pins of this Nest release, read from `release/nixpkgs.nix`
//! at build time (`build.rs`): the commit Blueprints build at, its NixOS
//! release (and with it the channel the software-update check follows) and
//! its commit time. Moving to the next NixOS release changes that file only.
//!
//! During a move, `previous` names the pin of the earlier release: Tiaris
//! still has Blueprints released on it until their software update moves
//! them, so this Nest keeps building and reporting it. Detected commits of
//! the earlier release stay buildable while a Blueprint job uses them, and a
//! replacement Nest checks a refused one against this pin
//! (`software_updates`); the channel check follows only this release.

/// One nixpkgs pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleasePin {
    /// The nixpkgs commit, 40 lowercase hex.
    pub commit: &'static str,
    /// The NixOS release name, such as `26.05`.
    pub release: &'static str,
    /// The commit time (`lastModified`), in seconds.
    pub last_modified: i64,
}

include!(concat!(env!("OUT_DIR"), "/release_pins.rs"));

impl ReleasePin {
    /// The NixOS channel of this pin's release, such as `nixos-26.05`.
    pub fn channel(&self) -> String {
        format!("nixos-{}", self.release)
    }
}

/// The channel this Nest follows: that of its own release.
pub fn channel() -> String {
    RELEASE_PIN.channel()
}

/// Every pin this Nest builds Blueprints at: its own first, then the earlier
/// release's during a move.
pub fn release_pins() -> impl Iterator<Item = &'static ReleasePin> {
    std::iter::once(&RELEASE_PIN).chain(PREVIOUS_RELEASE_PINS)
}

pub fn is_release_pin(commit: &str) -> bool {
    release_pins().any(|pin| pin.commit == commit)
}
