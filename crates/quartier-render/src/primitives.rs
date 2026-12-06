// Copyright (c) 2026 Erick Bourgeois, quartier
// SPDX-License-Identifier: Apache-2.0

//! The closed primitives a workload is made of: files, directories, users, artifacts and
//! packages (units live in [`crate::unit`]).
//!
//! Each primitive is a type whose constructor refuses anything outside its vocabulary, so
//! holding one is proof its fields are well formed. Paths are absolute, normalized and,
//! per workload, under an allow-list of prefixes ([`AllowList`]).

use std::fmt;

use crate::Error;

/// The longest path the renderer accepts, in bytes.
pub const MAX_PATH_LEN: usize = 1024;

/// An absolute, normalized path: `/` then segments of `[A-Za-z0-9._-]`, no empty, `.` or
/// `..` segment, no segment starting with `-`, no trailing slash.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SafePath(String);

impl SafePath {
    /// Checks `path` and wraps it. Nothing is normalized silently: a path that is not
    /// already in normal form is refused.
    pub fn new(path: &str) -> Result<Self, Error> {
        let refuse = |reason| {
            Err(Error::Path {
                path: path.to_owned(),
                reason,
            })
        };
        if path.len() > MAX_PATH_LEN {
            return refuse("longer than 1024 bytes");
        }
        let Some(rest) = path.strip_prefix('/') else {
            return refuse("not absolute");
        };
        if rest.is_empty() {
            return refuse("the root directory");
        }
        for segment in rest.split('/') {
            match segment {
                "" => return refuse("an empty segment or a trailing slash"),
                "." | ".." => return refuse("a `.` or `..` segment"),
                _ => {}
            }
            if segment.starts_with('-') {
                return refuse("a segment starting with `-`");
            }
            if !segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return refuse("a character outside [A-Za-z0-9._-]");
            }
        }
        Ok(Self(path.to_owned()))
    }

    /// The path as a string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The path with one more segment, checked again.
    pub fn join(&self, segment: &str) -> Result<Self, Error> {
        Self::new(&format!("{}/{segment}", self.0))
    }

    /// Whether `self` is `other` or lies beneath it (whole segments only).
    pub fn is_within(&self, other: &SafePath) -> bool {
        self.0 == other.0
            || self
                .0
                .strip_prefix(&other.0)
                .is_some_and(|rest| rest.starts_with('/'))
    }
}

impl fmt::Display for SafePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Checks a short lowercase name: `[a-z_][a-z0-9_-]` up to `max` bytes.
fn check_name(name: &str, max: usize) -> Result<(), &'static str> {
    let mut bytes = name.bytes();
    match bytes.next() {
        None => return Err("empty"),
        Some(b) if !(b.is_ascii_lowercase() || b == b'_') => {
            return Err("does not start with [a-z_]");
        }
        Some(_) => {}
    }
    if name.len() > max {
        return Err("too long");
    }
    if !bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-')) {
        return Err("a character outside [a-z0-9_-]");
    }
    Ok(())
}

/// A user or group name: `[a-z_][a-z0-9_-]{0,31}`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AccountName(String);

impl AccountName {
    /// Checks `name` and wraps it.
    pub fn new(name: &str) -> Result<Self, Error> {
        check_name(name, 32).map_err(|reason| Error::Primitive {
            kind: "account name",
            reason,
        })?;
        Ok(Self(name.to_owned()))
    }

    /// `root`, the only account a workload may name without declaring it.
    pub fn root() -> Self {
        Self("root".to_owned())
    }

    /// The name as a string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AccountName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// An application (workload) name, which also names its allowed directories:
/// `[a-z][a-z0-9-]{0,31}`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AppName(String);

impl AppName {
    /// Checks `name` and wraps it.
    pub fn new(name: &str) -> Result<Self, Error> {
        if name.starts_with('_') || name.contains('_') {
            return Err(Error::Primitive {
                kind: "app name",
                reason: "a character outside [a-z0-9-]",
            });
        }
        check_name(name, 32).map_err(|reason| Error::Primitive {
            kind: "app name",
            reason,
        })?;
        Ok(Self(name.to_owned()))
    }

    /// The name as a string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AppName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A file mode: permission bits only (no setuid, setgid or sticky bit), never
/// world-writable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Mode(u32);

impl Mode {
    /// Checks `bits` and wraps them.
    pub fn new(bits: u32) -> Result<Self, Error> {
        if bits > 0o777 {
            return Err(Error::Primitive {
                kind: "mode",
                reason: "setuid, setgid or sticky bit set",
            });
        }
        if bits & 0o002 != 0 {
            return Err(Error::Primitive {
                kind: "mode",
                reason: "world-writable",
            });
        }
        Ok(Self(bits))
    }

    /// Four octal digits, as cloud-config and `install -m` take them: `0640`.
    pub fn octal(self) -> String {
        format!("{:04o}", self.0)
    }
}

/// Where one workload may place things: `/etc/<app>`, `/opt/<app>`, `/var/lib/<app>`
/// (each directory itself and anything beneath it) and `/etc/systemd/system/<unit>.service`
/// for each unit the workload declares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowList {
    roots: Vec<SafePath>,
    unit_files: Vec<SafePath>,
}

impl AllowList {
    /// The allow-list for application `app` with units `units`.
    pub fn new(app: &AppName, units: &[UnitName]) -> Result<Self, Error> {
        let roots = ["/etc", "/opt", "/var/lib"]
            .iter()
            .map(|root| SafePath::new(&format!("{root}/{app}")))
            .collect::<Result<Vec<_>, _>>()?;
        let unit_files = units
            .iter()
            .map(UnitName::path)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self { roots, unit_files })
    }

    /// Refuses `path` unless it is under one of the allowed prefixes.
    pub fn check(&self, path: &SafePath) -> Result<(), Error> {
        if self.roots.iter().any(|root| path.is_within(root)) || self.unit_files.contains(path) {
            Ok(())
        } else {
            Err(Error::Path {
                path: path.as_str().to_owned(),
                reason: "outside the workload's allowed prefixes",
            })
        }
    }
}

/// A systemd service name without its `.service` suffix: `[a-z][a-z0-9-]{0,63}`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnitName(String);

impl UnitName {
    /// Checks `name` and wraps it.
    pub fn new(name: &str) -> Result<Self, Error> {
        let ok = name.len() <= 64
            && name.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if ok {
            Ok(Self(name.to_owned()))
        } else {
            Err(Error::Primitive {
                kind: "unit name",
                reason: "not [a-z][a-z0-9-]{0,63}",
            })
        }
    }

    /// The unit's file name, `<name>.service`.
    pub fn file_name(&self) -> String {
        format!("{}.service", self.0)
    }

    /// Where the unit file is written.
    pub fn path(&self) -> Result<SafePath, Error> {
        SafePath::new(&format!("/etc/systemd/system/{}", self.file_name()))
    }

    /// The name as a string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for UnitName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A file the renderer writes, base64-encoded in `write_files`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct File {
    /// Where it is written.
    pub path: SafePath,
    /// The owning user.
    pub owner: AccountName,
    /// The owning group.
    pub group: AccountName,
    /// The permission bits.
    pub mode: Mode,
    /// The bytes, exactly.
    pub content: Vec<u8>,
}

/// A directory the renderer creates (with `install -d`, which also fixes the owner and
/// mode of one that exists).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Directory {
    /// The directory.
    pub path: SafePath,
    /// The owning user.
    pub owner: AccountName,
    /// The owning group.
    pub group: AccountName,
    /// The permission bits.
    pub mode: Mode,
}

/// A system account for a workload: a group of the same name, no login shell, a locked
/// password, no home created, no sudo rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct User {
    /// The user and group name.
    pub name: AccountName,
    /// The home directory recorded in `/etc/passwd`; the workload declares it as a
    /// [`Directory`] if it should exist.
    pub home: SafePath,
}

/// An `https://` URL from a template: `https://host[:port]/path`, the host
/// `[A-Za-z0-9.-]`, the rest `[A-Za-z0-9._~/?=&%+:-]`. No user info, no fragment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpsUrl(String);

impl HttpsUrl {
    /// Checks `url` and wraps it.
    pub fn new(url: &str) -> Result<Self, Error> {
        let refuse = |reason| {
            Err(Error::Primitive {
                kind: "artifact url",
                reason,
            })
        };
        let Some(rest) = url.strip_prefix("https://") else {
            return refuse("not https://");
        };
        let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        let (host, port) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        if host.is_empty()
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        {
            return refuse("a missing or malformed host");
        }
        if port.is_some_and(|p| p.parse::<u16>().is_err()) {
            return refuse("a malformed port");
        }
        if path.len() < 2 {
            return refuse("no path");
        }
        if !path.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'.' | b'_' | b'~' | b'/' | b'?' | b'=' | b'&' | b'%' | b'+' | b':' | b'-'
                )
        }) {
            return refuse("a character outside the allowed set");
        }
        Ok(Self(url.to_owned()))
    }

    /// The URL as a string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The last path segment, without any query.
    pub fn file_name(&self) -> &str {
        let path = self.0.split('?').next().unwrap_or_default();
        path.rsplit('/').next().unwrap_or_default()
    }
}

/// A SHA-512 digest: 128 lowercase hex digits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sha512(String);

impl Sha512 {
    /// Checks `hex` and wraps it.
    pub fn new(hex: &str) -> Result<Self, Error> {
        if hex.len() == 128
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            Ok(Self(hex.to_owned()))
        } else {
            Err(Error::Primitive {
                kind: "sha512",
                reason: "not 128 lowercase hex digits",
            })
        }
    }

    /// The digest as hex.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The most leading path components a tarball unpack may strip.
pub const MAX_STRIP_COMPONENTS: u8 = 4;

/// How many leading path components `tar --strip-components` drops: `0..=4`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StripComponents(u8);

impl StripComponents {
    /// Checks `n` and wraps it.
    pub fn new(n: u8) -> Result<Self, Error> {
        if n <= MAX_STRIP_COMPONENTS {
            Ok(Self(n))
        } else {
            Err(Error::Primitive {
                kind: "strip components",
                reason: "more than 4",
            })
        }
    }

    /// The count.
    pub fn get(self) -> u8 {
        self.0
    }
}

/// How an artifact is unpacked once its digest checks, into a directory the workload
/// declares. Each choice renders as a fixed argv: only the paths (each a [`SafePath`])
/// and the strip count vary, and all come from the builder, never from a customer value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unpack {
    /// A zip: `unzip -q -o <dest> -d <into>`.
    Zip {
        /// The directory it is unpacked into.
        into: SafePath,
    },
    /// A gzip tarball: `tar --extract --gzip --no-same-owner --file <dest> --directory
    /// <into> --strip-components <n>`. GNU tar strips a leading `/` from member names and
    /// refuses members holding `..` by default; `--no-same-owner` leaves every file owned
    /// by root, whatever the archive records.
    TarGz {
        /// The directory it is unpacked into.
        into: SafePath,
        /// The leading components dropped from each member name.
        strip_components: StripComponents,
    },
}

impl Unpack {
    /// The directory the artifact is unpacked into.
    pub fn target(&self) -> &SafePath {
        match self {
            Self::Zip { into } | Self::TarGz { into, .. } => into,
        }
    }

    /// The command that unpacks the file at `dest`, as argv.
    pub fn argv(&self, dest: &SafePath) -> Vec<String> {
        match self {
            Self::Zip { into } => ["unzip", "-q", "-o", dest.as_str(), "-d", into.as_str()]
                .map(str::to_owned)
                .to_vec(),
            Self::TarGz {
                into,
                strip_components,
            } => {
                let mut w = [
                    "tar",
                    "--extract",
                    "--gzip",
                    "--no-same-owner",
                    "--file",
                    dest.as_str(),
                    "--directory",
                    into.as_str(),
                    "--strip-components",
                ]
                .map(str::to_owned)
                .to_vec();
                w.push(strip_components.get().to_string());
                w
            }
        }
    }
}

/// A download pinned by digest, placed at `dest` and optionally unpacked into a
/// directory the workload declares. The renderer writes `<dest>.sha512` and runs
/// `sha512sum --check` against it before anything reads the file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Artifact {
    /// Where it comes from.
    pub url: HttpsUrl,
    /// What it must hash to.
    pub sha512: Sha512,
    /// Where it is saved.
    pub dest: SafePath,
    /// How it is unpacked, if at all.
    pub unpack: Option<Unpack>,
}

impl Artifact {
    /// The checksum file the renderer writes beside `dest`.
    pub fn checksum_path(&self) -> Result<SafePath, Error> {
        SafePath::new(&format!("{}.sha512", self.dest))
    }

    /// The checksum file's content, in `sha512sum` format.
    pub fn checksum_file(&self) -> Vec<u8> {
        format!("{}  {}\n", self.sha512.as_str(), self.dest).into_bytes()
    }
}

/// A distribution package name, from the template only: `[a-z0-9][a-z0-9+.-]{1,127}`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Package(String);

impl Package {
    /// Checks `name` and wraps it.
    pub fn new(name: &str) -> Result<Self, Error> {
        let ok = (2..=128).contains(&name.len())
            && name
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && name.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'.' | b'-')
            });
        if ok {
            Ok(Self(name.to_owned()))
        } else {
            Err(Error::Primitive {
                kind: "package name",
                reason: "not [a-z0-9][a-z0-9+.-]{1,127}",
            })
        }
    }

    /// The name as a string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_normal_absolute_path_is_accepted() {
        assert_eq!(
            SafePath::new("/etc/ignite/ignite.xml").unwrap().as_str(),
            "/etc/ignite/ignite.xml"
        );
    }

    #[test]
    fn traversal_and_unnormalized_paths_are_refused() {
        for bad in [
            "",
            "/",
            "etc/ignite",
            "/etc/ignite/../shadow",
            "/etc/ignite/./x",
            "/etc//ignite",
            "/etc/ignite/",
            "/etc/ignite/x y",
            "/etc/ignite/$(id)",
            "/etc/ignite/a\nb",
            "/etc/ignite/-rf",
            "/etc/ignite/\u{e9}",
        ] {
            assert!(
                matches!(SafePath::new(bad), Err(Error::Path { .. })),
                "{bad:?} was accepted"
            );
        }
        assert!(SafePath::new(&format!("/{}", "a".repeat(MAX_PATH_LEN))).is_err());
    }

    #[test]
    fn within_compares_whole_segments() {
        let dir = SafePath::new("/etc/ignite").unwrap();
        assert!(SafePath::new("/etc/ignite").unwrap().is_within(&dir));
        assert!(SafePath::new("/etc/ignite/x").unwrap().is_within(&dir));
        assert!(!SafePath::new("/etc/ignite2").unwrap().is_within(&dir));
        assert!(!SafePath::new("/etc").unwrap().is_within(&dir));
    }

    fn allow() -> AllowList {
        AllowList::new(
            &AppName::new("ignite").unwrap(),
            &[UnitName::new("ignite").unwrap()],
        )
        .unwrap()
    }

    #[test]
    fn the_allow_list_accepts_the_apps_own_prefixes() {
        for ok in [
            "/etc/ignite",
            "/etc/ignite/ignite.xml",
            "/opt/ignite/apache-ignite-2.17.0-bin.zip",
            "/var/lib/ignite/work",
            "/etc/systemd/system/ignite.service",
        ] {
            allow().check(&SafePath::new(ok).unwrap()).unwrap();
        }
    }

    #[test]
    fn the_allow_list_refuses_everything_else() {
        for bad in [
            "/etc/passwd",
            "/etc/sudoers.d/ignite",
            "/etc/ignite2/x",
            "/etc/systemd/system/sshd.service",
            "/etc/systemd/system/ignite.service.d/override.conf",
            "/root/.ssh/authorized_keys",
            "/var/lib/other",
        ] {
            assert!(
                matches!(
                    allow().check(&SafePath::new(bad).unwrap()),
                    Err(Error::Path { .. })
                ),
                "{bad} was accepted"
            );
        }
    }

    #[test]
    fn names_are_checked() {
        AccountName::new("ignite").unwrap();
        AccountName::new("_svc-1").unwrap();
        for bad in ["", "Ignite", "1x", "a b", "a;b", &"a".repeat(33)] {
            assert!(AccountName::new(bad).is_err(), "{bad:?}");
        }
        AppName::new("ignite").unwrap();
        assert!(AppName::new("ig_nite").is_err());
        UnitName::new("ignite").unwrap();
        for bad in ["", "-x", "x.service", "x@y", "X"] {
            assert!(UnitName::new(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn modes_refuse_special_bits_and_world_write() {
        assert_eq!(Mode::new(0o640).unwrap().octal(), "0640");
        assert!(Mode::new(0o4755).is_err());
        assert!(Mode::new(0o1777).is_err());
        assert!(Mode::new(0o666).is_err());
    }

    #[test]
    fn urls_must_be_https_and_plain() {
        let u = HttpsUrl::new("https://downloads.example.com/x/app-1.0.zip").unwrap();
        assert_eq!(u.file_name(), "app-1.0.zip");
        for bad in [
            "http://example.com/x.zip",
            "https://",
            "https:///x",
            "https://example.com",
            "https://user@example.com/x",
            "https://example.com/x y",
            "https://example.com/x#f",
            "https://example.com:99999/x",
            "https://example.com/x'$(id)'",
            "file:///etc/shadow",
        ] {
            assert!(HttpsUrl::new(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn sha512_is_128_lowercase_hex() {
        Sha512::new(&"a".repeat(128)).unwrap();
        assert!(Sha512::new(&"A".repeat(128)).is_err());
        assert!(Sha512::new(&"a".repeat(127)).is_err());
        assert!(Sha512::new(&"g".repeat(128)).is_err());
    }

    #[test]
    fn artifact_checksum_file_is_sha512sum_format() {
        let a = Artifact {
            url: HttpsUrl::new("https://example.com/a.zip").unwrap(),
            sha512: Sha512::new(&"0".repeat(128)).unwrap(),
            dest: SafePath::new("/opt/app/a.zip").unwrap(),
            unpack: None,
        };
        assert_eq!(a.checksum_path().unwrap().as_str(), "/opt/app/a.zip.sha512");
        assert_eq!(
            a.checksum_file(),
            format!("{}  /opt/app/a.zip\n", "0".repeat(128)).into_bytes()
        );
    }

    #[test]
    fn package_names_are_debian_shaped() {
        Package::new("ca-certificates").unwrap();
        Package::new("libstdc++6").unwrap();
        for bad in ["", "a", "-x", "Unzip", "unzip curl", "x;id", "x=1.0"] {
            assert!(Package::new(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_zip_unpacks_with_a_fixed_argv() {
        let u = Unpack::Zip {
            into: SafePath::new("/opt/app").unwrap(),
        };
        assert_eq!(
            u.argv(&SafePath::new("/opt/app/a.zip").unwrap()),
            ["unzip", "-q", "-o", "/opt/app/a.zip", "-d", "/opt/app"]
        );
        assert_eq!(u.target().as_str(), "/opt/app");
    }

    #[test]
    fn a_gzip_tarball_unpacks_with_a_fixed_argv() {
        let u = Unpack::TarGz {
            into: SafePath::new("/opt/app/jre").unwrap(),
            strip_components: StripComponents::new(1).unwrap(),
        };
        assert_eq!(
            u.argv(&SafePath::new("/opt/app/jre.tar.gz").unwrap()),
            [
                "tar",
                "--extract",
                "--gzip",
                "--no-same-owner",
                "--file",
                "/opt/app/jre.tar.gz",
                "--directory",
                "/opt/app/jre",
                "--strip-components",
                "1"
            ]
        );
        assert_eq!(u.target().as_str(), "/opt/app/jre");
    }

    #[test]
    fn strip_components_is_bounded() {
        for n in 0..=MAX_STRIP_COMPONENTS {
            assert_eq!(StripComponents::new(n).unwrap().get(), n);
        }
        for n in [MAX_STRIP_COMPONENTS + 1, u8::MAX] {
            assert!(
                matches!(StripComponents::new(n), Err(Error::Primitive { .. })),
                "{n}"
            );
        }
    }
}
