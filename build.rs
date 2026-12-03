use std::{env, fs, path::PathBuf};

/// One pin of `release/nixpkgs.nix`.
struct Pin {
    revision: String,
    release: String,
    last_modified: i64,
}

fn canonical_revision(revision: &str) -> bool {
    revision.len() == 40
        && revision
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

/// `26.05`, `26.11`: NixOS releases come out in May and November.
fn release_name(release: &str) -> bool {
    let bytes = release.as_bytes();
    bytes.len() == 5
        && bytes[..2].iter().all(u8::is_ascii_digit)
        && (&release[2..] == ".05" || &release[2..] == ".11")
}

/// The value of `name = <value>;` inside one line, quotes removed.
fn field<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let start = line.find(&format!("{name} = "))? + name.len() + 3;
    let value = &line[start..];
    let value = &value[..value.find(';')?];
    Some(value.trim_matches('"'))
}

fn main() {
    const PIN_FILE: &str = "release/nixpkgs.nix";
    println!("cargo:rerun-if-changed={PIN_FILE}");
    println!("cargo:rerun-if-env-changed=TIARIS_NEST_BUILD_MANAGE_ORIGIN");
    println!("cargo:rerun-if-env-changed=TIARIS_NEST_BUILD_LEGACY_MANAGE_ORIGIN");
    let source = fs::read_to_string(
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("Cargo manifest directory"))
            .join(PIN_FILE),
    )
    .expect("read canonical release nixpkgs pin");
    // Top-level fields are one per line; `previous` lists one pin per line
    // between `previous = [` and `];`.
    let mut top = Vec::new();
    let mut previous = Vec::new();
    let mut in_previous = false;
    for line in source.lines().map(str::trim) {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if in_previous {
            if line == "];" {
                in_previous = false;
            } else {
                assert!(
                    line.starts_with("{ ") && line.ends_with(" }"),
                    "release/nixpkgs.nix previous pins are one `{{ revision = ...; release = ...; lastModified = ...; }}` per line"
                );
                previous.push(Pin {
                    revision: field(line, "revision").expect("previous revision").into(),
                    release: field(line, "release").expect("previous release").into(),
                    last_modified: field(line, "lastModified")
                        .and_then(|value| value.parse().ok())
                        .expect("previous lastModified"),
                });
            }
        } else if line == "previous = [" {
            in_previous = true;
        } else if line == "previous = [ ];" {
        } else {
            top.push(line);
        }
    }
    assert!(
        !in_previous,
        "release/nixpkgs.nix previous list must end with `];`"
    );
    let single = |name: &str| {
        let values = top
            .iter()
            .filter(|line| line.starts_with(&format!("{name} = ")))
            .filter_map(|line| field(line, name))
            .collect::<Vec<_>>();
        assert_eq!(
            values.len(),
            1,
            "release/nixpkgs.nix must declare exactly one {name}"
        );
        values[0].to_string()
    };
    let current = Pin {
        revision: single("revision"),
        release: single("release"),
        last_modified: single("lastModified")
            .parse()
            .expect("release/nixpkgs.nix lastModified must be whole seconds"),
    };
    let revision = current.revision.as_str();
    assert!(
        canonical_revision(revision),
        "release/nixpkgs.nix revision must be a canonical lowercase 40-character commit"
    );
    assert!(
        source.contains(&format!(
            "url = \"https://github.com/NixOS/nixpkgs/archive/{revision}.tar.gz\";"
        )),
        "release nixpkgs URL must carry the exact declared revision"
    );
    for pin in std::iter::once(&current).chain(&previous) {
        assert!(
            canonical_revision(&pin.revision),
            "release/nixpkgs.nix pins must be canonical lowercase 40-character commits"
        );
        assert!(
            release_name(&pin.release),
            "release/nixpkgs.nix release must look like 26.05 or 26.11"
        );
        // After 2020-01-01 and before 2100: whole seconds, not milliseconds.
        assert!(
            (1_577_836_800..4_102_444_800).contains(&pin.last_modified),
            "release/nixpkgs.nix lastModified must be a commit time in seconds"
        );
    }
    for pin in &previous {
        // YY.MM names order like the releases themselves.
        assert!(
            pin.release < current.release && pin.revision != current.revision,
            "release/nixpkgs.nix previous pins must be of an earlier NixOS release"
        );
    }
    let literal = |pin: &Pin| {
        format!(
            "ReleasePin {{ commit: {:?}, release: {:?}, last_modified: {} }}",
            pin.revision, pin.release, pin.last_modified
        )
    };
    let generated = format!(
        "/// This Nest release's pin (`release/nixpkgs.nix`).\n\
         pub const RELEASE_PIN: ReleasePin = {};\n\
         /// Pins of earlier NixOS releases this Nest still builds during a move.\n\
         pub const PREVIOUS_RELEASE_PINS: &[ReleasePin] = &[{}];\n",
        literal(&current),
        previous.iter().map(literal).collect::<Vec<_>>().join(", ")
    );
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo output directory"));
    fs::write(out.join("release_pins.rs"), generated).expect("write release pins");
    println!("cargo:rustc-env=TIARIS_RELEASE_NIXPKGS_REVISION={revision}");
}
