// Copyright (c) 2026 Erick Bourgeois, quartier
// SPDX-License-Identifier: Apache-2.0

//! cloud-config built as typed data and serialized with serde-saphyr (ADR-0004).
//!
//! The document has a fixed set of keys. File contents travel base64 (`encoding: b64`)
//! so no byte of a rendered file is ever parsed as YAML. Files are written with
//! `defer: true`, after users and packages exist. `runcmd` holds argv arrays the renderer
//! builds from primitives only, never from a customer value, and starts with `set -e` so a
//! failed step (a digest mismatch above all) stops the boot (ADR-0009).

use serde::Serialize;

use crate::Error;
use crate::claims::Workload;
use crate::primitives::Package;
use crate::unit::ServiceType;

/// The fixed first line of the user-data.
pub const HEADER: &str = "#cloud-config\n";

/// The top-level cloud-config document. Field order is key order.
#[derive(Debug, Serialize)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each bool is a cloud-config key of that type"
)]
struct CloudConfig {
    hostname: String,
    preserve_hostname: bool,
    disable_root: bool,
    ssh_pwauth: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    groups: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    users: Vec<CcUser>,
    package_update: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    packages: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    write_files: Vec<CcFile>,
    runcmd: Vec<Vec<String>>,
}

/// A `users` entry: a locked system account with no shell and no home created.
#[derive(Debug, Serialize)]
struct CcUser {
    name: String,
    primary_group: String,
    system: bool,
    shell: &'static str,
    homedir: String,
    no_create_home: bool,
    lock_passwd: bool,
}

/// A `write_files` entry, content always base64.
#[derive(Debug, Serialize)]
struct CcFile {
    path: String,
    owner: String,
    permissions: String,
    encoding: &'static str,
    content: String,
    defer: bool,
}

/// Builds the user-data for `workloads` (primary first) on a VM named `hostname`.
/// The caller has checked the workloads and their claims.
pub(crate) fn render(hostname: &str, workloads: &[Workload]) -> Result<String, Error> {
    let mut doc = CloudConfig {
        hostname: hostname.to_owned(),
        preserve_hostname: false,
        disable_root: true,
        ssh_pwauth: false,
        groups: Vec::new(),
        users: Vec::new(),
        package_update: false,
        packages: Vec::new(),
        write_files: Vec::new(),
        runcmd: vec![argv(&["set", "-e"])],
    };
    let mut packages: Vec<&Package> = Vec::new();
    for w in workloads {
        for u in &w.users {
            doc.groups.push(u.name.to_string());
            doc.users.push(CcUser {
                name: u.name.to_string(),
                primary_group: u.name.to_string(),
                system: true,
                shell: "/usr/sbin/nologin",
                homedir: u.home.to_string(),
                no_create_home: true,
                lock_passwd: true,
            });
        }
        for p in &w.packages {
            if !packages.contains(&p) {
                packages.push(p);
            }
        }
        write_files(w, &mut doc.write_files)?;
        commands(w, &mut doc.runcmd)?;
    }
    doc.package_update = !packages.is_empty();
    doc.packages = packages.iter().map(|p| p.as_str().to_owned()).collect();
    if workloads.iter().any(|w| !w.units.is_empty()) {
        doc.runcmd.push(argv(&["systemctl", "daemon-reload"]));
    }
    for w in workloads {
        for u in &w.units {
            let mut cmd = argv(&["systemctl", "enable", "--now"]);
            if u.service_type == ServiceType::Oneshot {
                cmd.push("--no-block".to_owned());
            }
            cmd.push(u.name.file_name());
            doc.runcmd.push(cmd);
        }
    }

    let mut options = serde_saphyr::SerializerOptions::default();
    // Never fold or wrap a scalar: base64 stays one plain line, and no string changes
    // style with its length.
    options.prefer_block_scalars = false;
    let yaml =
        serde_saphyr::to_string_with_options(&doc, options).map_err(|e| Error::Serialize {
            format: "cloud-config",
            message: e.to_string(),
        })?;
    Ok(format!("{HEADER}{yaml}"))
}

/// The workload's files, unit files and checksum files, all base64.
fn write_files(w: &Workload, out: &mut Vec<CcFile>) -> Result<(), Error> {
    for u in &w.units {
        out.push(CcFile {
            path: u.name.path()?.to_string(),
            owner: "root:root".to_owned(),
            permissions: "0644".to_owned(),
            encoding: "b64",
            content: base64(u.to_unit_file()?.as_bytes()),
            defer: true,
        });
    }
    for f in &w.files {
        out.push(CcFile {
            path: f.path.to_string(),
            owner: format!("{}:{}", f.owner, f.group),
            permissions: f.mode.octal(),
            encoding: "b64",
            content: base64(&f.content),
            defer: true,
        });
    }
    for a in &w.artifacts {
        out.push(CcFile {
            path: a.checksum_path()?.to_string(),
            owner: "root:root".to_owned(),
            permissions: "0644".to_owned(),
            encoding: "b64",
            content: base64(&a.checksum_file()),
            defer: true,
        });
    }
    Ok(())
}

/// The workload's fixed commands: directories, then each artifact's download, digest
/// check and unpack.
fn commands(w: &Workload, out: &mut Vec<Vec<String>>) -> Result<(), Error> {
    for d in &w.directories {
        out.push(vec![
            "install".to_owned(),
            "-d".to_owned(),
            "-o".to_owned(),
            d.owner.to_string(),
            "-g".to_owned(),
            d.group.to_string(),
            "-m".to_owned(),
            d.mode.octal(),
            d.path.to_string(),
        ]);
    }
    for a in &w.artifacts {
        let dest = a.dest.as_str();
        out.push(argv(&[
            "curl",
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "--retry",
            "5",
            "--output",
            dest,
            a.url.as_str(),
        ]));
        out.push(argv(&[
            "sha512sum",
            "--check",
            "--strict",
            "--quiet",
            a.checksum_path()?.as_str(),
        ]));
        if let Some(into) = &a.unzip_into {
            out.push(argv(&["unzip", "-q", "-o", dest, "-d", into.as_str()]));
        }
    }
    Ok(())
}

fn argv(words: &[&str]) -> Vec<String> {
    words.iter().map(|&w| w.to_owned()).collect()
}

/// Standard base64 (RFC 4648, with padding).
pub(crate) fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> shift) & 0x3f) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Standard base64 decoding, for tests that read rendered files back.
    pub(crate) fn decode_base64(text: &str) -> Vec<u8> {
        let value = |c: u8| -> u32 {
            match c {
                b'A'..=b'Z' => u32::from(c - b'A'),
                b'a'..=b'z' => u32::from(c - b'a') + 26,
                b'0'..=b'9' => u32::from(c - b'0') + 52,
                b'+' => 62,
                b'/' => 63,
                _ => panic!("not base64: {c}"),
            }
        };
        let mut out = Vec::new();
        for chunk in text.as_bytes().chunks(4) {
            let pad = chunk.len() - chunk.iter().take_while(|&&c| c != b'=').count();
            let mut n = 0u32;
            for &c in chunk {
                n = (n << 6) | if c == b'=' { 0 } else { value(c) };
            }
            let bytes = n.to_be_bytes();
            out.extend_from_slice(&bytes[1..4 - pad]);
        }
        out
    }

    #[test]
    fn base64_matches_rfc_4648_vectors() {
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(plain.as_bytes()), encoded);
            assert_eq!(decode_base64(encoded), plain.as_bytes());
        }
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(decode_base64(&base64(&all)), all);
    }

    /// Whether `PyYAML`'s `SafeLoader`, which cloud-init reads user-data with, resolves the
    /// plain (unquoted) scalar `s` to a string. These are its implicit resolvers (YAML
    /// 1.1: bool, float, int, merge, null, timestamp, value), from `PyYAML`'s `resolver.py`.
    pub(crate) fn pyyaml_reads_as_string(s: &str) -> bool {
        const RESOLVERS: [&str; 7] = [
            r"^(?:yes|Yes|YES|no|No|NO|true|True|TRUE|false|False|FALSE|on|On|ON|off|Off|OFF)$",
            r"^(?:[-+]?(?:[0-9][0-9_]*)\.[0-9_]*(?:[eE][-+][0-9]+)?|\.[0-9][0-9_]*(?:[eE][-+][0-9]+)?|[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+\.[0-9_]*|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))$",
            r"^(?:[-+]?0b[0-1_]+|[-+]?0[0-7_]+|[-+]?(?:0|[1-9][0-9_]*)|[-+]?0x[0-9a-fA-F_]+|[-+]?[1-9][0-9_]*(?::[0-5]?[0-9])+)$",
            r"^(?:<<)$",
            r"^(?:~|null|Null|NULL|)$",
            r"^(?:[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]|[0-9][0-9][0-9][0-9]-[0-9][0-9]?-[0-9][0-9]?(?:[Tt]|[ \t]+)[0-9][0-9]?:[0-9][0-9]:[0-9][0-9](?:\.[0-9]*)?(?:[ \t]*(?:Z|[-+][0-9][0-9]?(?::[0-9][0-9])?))?)$",
            r"^(?:=)$",
        ];
        !RESOLVERS
            .iter()
            .any(|r| regex::Regex::new(r).unwrap().is_match(s))
    }

    #[test]
    fn the_pyyaml_oracle_knows_yaml_1_1() {
        for s in [
            "yes",
            "ON",
            "012",
            "0x1f",
            "1_000",
            "190:20",
            "1.5",
            "2026-12-05",
            "~",
            "<<",
        ] {
            assert!(!pyyaml_reads_as_string(s), "{s}");
        }
        for s in ["a", "1-2", "6-0", "2026-1-5", "y", "1e3", "ignite-0"] {
            assert!(pyyaml_reads_as_string(s), "{s}");
        }
    }

    proptest::proptest! {
        #[test]
        fn base64_round_trips(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512)) {
            proptest::prop_assert_eq!(decode_base64(&base64(&bytes)), bytes);
        }

        /// A hostname comes back from cloud-init's YAML as the same string: quoted, or a
        /// plain scalar that none of YAML 1.1's implicit types claims. The generator
        /// leans on the shapes those types match (digits, dates, octal, hex, booleans).
        #[test]
        fn a_hostname_comes_back_as_the_same_string(
            h in "[a-z0-9]([a-z0-9-]{0,20}[a-z0-9])?|[0-9]{1,8}|[0-9]{4}-[0-9]{2}-[0-9]{2}|0x[0-9a-f]{1,4}|0[0-7]{1,4}|0b[01]{1,6}|yes|no|on|off|true|false|null|[0-9]{1,3}e[0-9]"
        ) {
            let text = render(&h, &[]).unwrap();
            let line = text.lines().find_map(|l| l.strip_prefix("hostname: ")).unwrap();
            let parsed: serde_json::Value = serde_saphyr::from_str(&text).unwrap();
            proptest::prop_assert_eq!(&parsed["hostname"], &serde_json::Value::String(h.clone()));
            if !line.starts_with(['"', '\'']) {
                proptest::prop_assert_eq!(line, h.as_str());
                proptest::prop_assert!(pyyaml_reads_as_string(line), "{line} is not a string to cloud-init");
            }
        }
    }

    #[test]
    fn an_empty_render_is_a_header_and_fixed_keys() {
        let text = render("vm-0", &[]).unwrap();
        assert!(text.starts_with(HEADER));
        let parsed: serde_json::Value = serde_saphyr::from_str(&text).unwrap();
        assert_eq!(
            parsed,
            serde_json::json!({
                "hostname": "vm-0",
                "preserve_hostname": false,
                "disable_root": true,
                "ssh_pwauth": false,
                "package_update": false,
                "runcmd": [["set", "-e"]],
            })
        );
    }
}
