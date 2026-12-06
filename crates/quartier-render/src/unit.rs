// Copyright (c) 2026 Erick Bourgeois, quartier
// SPDX-License-Identifier: Apache-2.0

//! A systemd service built from a typed struct and serialized by the renderer.
//!
//! Every value is checked before it is written: a control character (newline, carriage
//! return, NUL and the rest of Unicode `Cc`) would end the directive and start another,
//! so it is refused, never escaped. `ExecStart` is an argv vector, each element written
//! as one double-quoted word with systemd's escapes (`\\`, `\"`, `%%` for specifiers,
//! `$$` for variable expansion). The hardening block is fixed: a workload cannot turn it
//! off.

use std::fmt::Write as _;

use crate::Error;
use crate::primitives::{AccountName, SafePath, UnitName};

/// When systemd restarts the service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Restart {
    /// `Restart=no`.
    No,
    /// `Restart=on-failure`.
    OnFailure,
    /// `Restart=always`.
    Always,
}

impl Restart {
    fn as_str(self) -> &'static str {
        match self {
            Self::No => "no",
            Self::OnFailure => "on-failure",
            Self::Always => "always",
        }
    }
}

/// The service's `Type=`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceType {
    /// `Type=simple`: a long-running daemon.
    Simple,
    /// `Type=oneshot`: a task that runs to completion (enabled with `--no-block`, so a
    /// retrying task never holds up first boot).
    Oneshot,
}

impl ServiceType {
    fn as_str(self) -> &'static str {
        match self {
            Self::Simple => "simple",
            Self::Oneshot => "oneshot",
        }
    }
}

/// The hardening every unit gets, in order. Not configurable.
const HARDENING: &[&str] = &[
    "NoNewPrivileges=yes",
    "ProtectSystem=strict",
    "ProtectHome=yes",
    "PrivateTmp=yes",
    "PrivateDevices=yes",
    "ProtectKernelTunables=yes",
    "ProtectKernelModules=yes",
    "ProtectKernelLogs=yes",
    "ProtectControlGroups=yes",
    "ProtectClock=yes",
    "ProtectHostname=yes",
    "RestrictSUIDSGID=yes",
    "RestrictRealtime=yes",
    "RestrictNamespaces=yes",
    "LockPersonality=yes",
    "CapabilityBoundingSet=",
    "AmbientCapabilities=",
    "UMask=0027",
];

/// A systemd service unit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unit {
    /// The unit's name, without `.service`.
    pub name: UnitName,
    /// `Description=`.
    pub description: String,
    /// `Type=`.
    pub service_type: ServiceType,
    /// Units of the same workload this one needs (`Requires=` and `After=`).
    pub requires: Vec<UnitName>,
    /// `StartLimitIntervalSec=`; `Some(0)` never stops restarting.
    pub start_limit_interval_sec: Option<u32>,
    /// `ConditionPathExists=!<path>`: the unit is skipped when the path exists. A skipped
    /// unit is not a failed one, so a unit that `Requires=` it still starts; this makes a
    /// first-boot oneshot (generating a key, say) a no-op on every later boot. A
    /// [`SafePath`] holds no control character, `%` or whitespace, so the line cannot be
    /// broken or turned into a specifier.
    pub skip_if_exists: Option<SafePath>,
    /// `User=`: never root.
    pub user: AccountName,
    /// `Group=`.
    pub group: AccountName,
    /// `ExecStart=`, as argv; the first element is an absolute path.
    pub exec_start: Vec<String>,
    /// `Environment=` pairs, in order.
    pub environment: Vec<(String, String)>,
    /// `WorkingDirectory=`.
    pub working_directory: Option<SafePath>,
    /// `Restart=`.
    pub restart: Restart,
    /// `RestartSec=`, in seconds.
    pub restart_sec: u32,
    /// `LimitNOFILE=`.
    pub limit_nofile: Option<u64>,
    /// `ReadWritePaths=`: the only places the service may write (`ProtectSystem=strict`).
    pub read_write_paths: Vec<SafePath>,
}

impl Unit {
    fn refuse(&self, field: &'static str, reason: &'static str) -> Error {
        Error::Unit {
            unit: self.name.to_string(),
            field,
            reason,
        }
    }

    /// Refuses a value carrying a control character.
    fn plain(&self, field: &'static str, value: &str) -> Result<(), Error> {
        if value.chars().any(char::is_control) {
            Err(self.refuse(field, "contains a control character"))
        } else {
            Ok(())
        }
    }

    /// Serializes the unit file.
    pub fn to_unit_file(&self) -> Result<String, Error> {
        if self.user.as_str() == "root" || self.group.as_str() == "root" {
            return Err(self.refuse("User", "a service never runs as root"));
        }
        self.plain("Description", &self.description)?;
        let mut out = String::new();
        // Writing to a String cannot fail; `let _` keeps the builder free of unwraps.
        let _ = writeln!(out, "[Unit]");
        let _ = writeln!(out, "Description={}", self.description.replace('%', "%%"));
        let _ = writeln!(out, "Wants=network-online.target");
        let mut after = String::from("network-online.target");
        for r in &self.requires {
            after.push(' ');
            after.push_str(&r.file_name());
        }
        let _ = writeln!(out, "After={after}");
        if !self.requires.is_empty() {
            let names: Vec<String> = self.requires.iter().map(UnitName::file_name).collect();
            let _ = writeln!(out, "Requires={}", names.join(" "));
        }
        if let Some(sec) = self.start_limit_interval_sec {
            let _ = writeln!(out, "StartLimitIntervalSec={sec}");
        }
        if let Some(path) = &self.skip_if_exists {
            let _ = writeln!(out, "ConditionPathExists=!{path}");
        }
        let _ = writeln!(out);
        let _ = writeln!(out, "[Service]");
        let _ = writeln!(out, "Type={}", self.service_type.as_str());
        let _ = writeln!(out, "User={}", self.user);
        let _ = writeln!(out, "Group={}", self.group);
        let _ = writeln!(out, "ExecStart={}", self.exec_start_line()?);
        for (name, value) in &self.environment {
            let ok_name = name
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
            if !ok_name {
                return Err(self.refuse("Environment", "a name outside [A-Za-z_][A-Za-z0-9_]*"));
            }
            self.plain("Environment", value)?;
            let _ = writeln!(
                out,
                "Environment=\"{name}={}\"",
                escape(value, EscapeDollar::No)
            );
        }
        if let Some(dir) = &self.working_directory {
            let _ = writeln!(out, "WorkingDirectory={dir}");
        }
        let _ = writeln!(out, "Restart={}", self.restart.as_str());
        let _ = writeln!(out, "RestartSec={}", self.restart_sec);
        if let Some(n) = self.limit_nofile {
            let _ = writeln!(out, "LimitNOFILE={n}");
        }
        if !self.read_write_paths.is_empty() {
            let paths: Vec<&str> = self.read_write_paths.iter().map(SafePath::as_str).collect();
            let _ = writeln!(out, "ReadWritePaths={}", paths.join(" "));
        }
        for line in HARDENING {
            let _ = writeln!(out, "{line}");
        }
        let _ = writeln!(out);
        let _ = writeln!(out, "[Install]");
        let _ = writeln!(out, "WantedBy=multi-user.target");
        Ok(out)
    }

    /// The `ExecStart=` value: each argv element one double-quoted word.
    fn exec_start_line(&self) -> Result<String, Error> {
        let Some(program) = self.exec_start.first() else {
            return Err(self.refuse("ExecStart", "empty"));
        };
        SafePath::new(program)
            .map_err(|_| self.refuse("ExecStart", "the program is not a safe absolute path"))?;
        let mut words = Vec::with_capacity(self.exec_start.len());
        for arg in &self.exec_start {
            self.plain("ExecStart", arg)?;
            words.push(format!("\"{}\"", escape(arg, EscapeDollar::Yes)));
        }
        Ok(words.join(" "))
    }
}

/// Whether `$` is special where the value is written (`ExecStart=` yes,
/// `Environment=` no).
#[derive(Clone, Copy, PartialEq, Eq)]
enum EscapeDollar {
    Yes,
    No,
}

/// Escapes a control-character-free value for the inside of a systemd double-quoted word.
fn escape(value: &str, dollar: EscapeDollar) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            '$' if dollar == EscapeDollar::Yes => out.push_str("$$"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn unit() -> Unit {
        Unit {
            name: UnitName::new("app").unwrap(),
            description: "App 100%".to_owned(),
            service_type: ServiceType::Simple,
            requires: vec![],
            start_limit_interval_sec: None,
            skip_if_exists: None,
            user: AccountName::new("app").unwrap(),
            group: AccountName::new("app").unwrap(),
            exec_start: vec![
                "/opt/app/bin/run".to_owned(),
                "/etc/app/app.conf".to_owned(),
            ],
            environment: vec![("JAVA_OPTS".to_owned(), "-Xmx1g -Xms1g".to_owned())],
            working_directory: Some(SafePath::new("/var/lib/app").unwrap()),
            restart: Restart::OnFailure,
            restart_sec: 5,
            limit_nofile: Some(65536),
            read_write_paths: vec![SafePath::new("/var/lib/app").unwrap()],
        }
    }

    #[test]
    fn a_unit_serializes_with_quoted_argv_and_fixed_hardening() {
        let text = unit().to_unit_file().unwrap();
        assert!(text.starts_with("[Unit]\nDescription=App 100%%\n"));
        assert!(text.contains("\nExecStart=\"/opt/app/bin/run\" \"/etc/app/app.conf\"\n"));
        assert!(text.contains("\nEnvironment=\"JAVA_OPTS=-Xmx1g -Xms1g\"\n"));
        assert!(text.contains("\nUser=app\nGroup=app\n"));
        assert!(text.contains("\nReadWritePaths=/var/lib/app\n"));
        for line in HARDENING {
            assert!(text.contains(&format!("\n{line}\n")), "{line}");
        }
        assert!(text.ends_with("[Install]\nWantedBy=multi-user.target\n"));
    }

    #[test]
    fn a_oneshot_requires_its_service_and_never_stops_retrying() {
        let mut u = unit();
        u.name = UnitName::new("app-init").unwrap();
        u.service_type = ServiceType::Oneshot;
        u.requires = vec![UnitName::new("app").unwrap()];
        u.start_limit_interval_sec = Some(0);
        let text = u.to_unit_file().unwrap();
        assert!(text.contains(
            "\nAfter=network-online.target app.service\nRequires=app.service\n\
             StartLimitIntervalSec=0\n\n[Service]\nType=oneshot\n"
        ));
    }

    #[test]
    fn a_first_boot_oneshot_is_skipped_once_its_output_exists() {
        let mut u = unit();
        u.service_type = ServiceType::Oneshot;
        u.skip_if_exists = Some(SafePath::new("/var/lib/app/tls/node.p12").unwrap());
        let text = u.to_unit_file().unwrap();
        assert!(
            text.contains("\nConditionPathExists=!/var/lib/app/tls/node.p12\n\n[Service]\n"),
            "{text}"
        );
        assert_eq!(text.matches("ConditionPathExists=").count(), 1);
        assert!(!unit().to_unit_file().unwrap().contains("Condition"));
    }

    #[test]
    fn a_condition_path_cannot_carry_a_newline_or_specifier() {
        // The field is a SafePath: whatever would break the line or expand is refused
        // before a Unit can hold it.
        for bad in [
            "/var/lib/app/a\nExecStartPre=/bin/id",
            "/var/lib/app/a\rb",
            "/var/lib/app/a\0b",
            "/var/lib/app/%h",
            "/var/lib/app/a b",
            "!/var/lib/app/x",
            "/var/lib/app/../../etc/shadow",
        ] {
            assert!(SafePath::new(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn argv_specials_are_escaped_per_systemd() {
        let mut u = unit();
        u.exec_start.push("a\"b\\c %h $HOME ;".to_owned());
        let text = u.to_unit_file().unwrap();
        assert!(text.contains(" \"a\\\"b\\\\c %%h $$HOME ;\"\n"), "{text}");
    }

    #[test]
    fn environment_escapes_quotes_and_specifiers_not_dollars() {
        let mut u = unit();
        u.environment = vec![("X".to_owned(), "\"%u\" $Y".to_owned())];
        let text = u.to_unit_file().unwrap();
        assert!(
            text.contains("\nEnvironment=\"X=\\\"%%u\\\" $Y\"\n"),
            "{text}"
        );
    }

    #[test]
    fn a_newline_anywhere_is_refused() {
        let mut u = unit();
        u.description = "a\nExecStartPre=/bin/id".to_owned();
        assert!(matches!(
            u.to_unit_file(),
            Err(Error::Unit {
                field: "Description",
                ..
            })
        ));
        let mut u = unit();
        u.exec_start.push("a\nb".to_owned());
        assert!(matches!(
            u.to_unit_file(),
            Err(Error::Unit {
                field: "ExecStart",
                ..
            })
        ));
        let mut u = unit();
        u.environment = vec![("X".to_owned(), "a\rb".to_owned())];
        assert!(u.to_unit_file().is_err());
        let mut u = unit();
        u.environment = vec![("X".to_owned(), "a\0b".to_owned())];
        assert!(u.to_unit_file().is_err());
        let mut u = unit();
        u.description = "a\u{85}b".to_owned();
        assert!(u.to_unit_file().is_err());
    }

    #[test]
    fn a_refusal_names_the_field_not_the_value() {
        let mut u = unit();
        u.description = "secret\nvalue".to_owned();
        let message = u.to_unit_file().unwrap_err().to_string();
        assert!(!message.contains("secret"), "{message}");
    }

    #[test]
    fn a_relative_or_empty_program_is_refused() {
        let mut u = unit();
        u.exec_start = vec!["run".to_owned()];
        assert!(u.to_unit_file().is_err());
        u.exec_start = vec![];
        assert!(u.to_unit_file().is_err());
        u.exec_start = vec!["-/bin/run".to_owned()];
        assert!(u.to_unit_file().is_err());
    }

    #[test]
    fn bad_environment_names_and_root_are_refused() {
        let mut u = unit();
        u.environment = vec![("A=B".to_owned(), "x".to_owned())];
        assert!(u.to_unit_file().is_err());
        u.environment = vec![("1A".to_owned(), "x".to_owned())];
        assert!(u.to_unit_file().is_err());
        let mut u = unit();
        u.user = AccountName::root();
        assert!(u.to_unit_file().is_err());
    }

    /// Decodes a line of double-quoted words as systemd reads them, strictly: inside
    /// quotes `\\`, `\"` and `%%` (and `$$` where `dollar`) are the only sequences allowed,
    /// so a lone `\`, `%` or `$` (a live escape, specifier or variable) fails the test.
    /// Words are separated by single spaces; nothing appears outside quotes.
    pub(crate) fn systemd_words(line: &str, dollar: bool) -> Vec<String> {
        let mut words = Vec::new();
        let mut chars = line.chars().peekable();
        loop {
            assert_eq!(
                chars.next(),
                Some('"'),
                "a word opens with a quote: {line:?}"
            );
            let mut word = String::new();
            loop {
                match chars.next().expect("an unterminated word") {
                    '"' => break,
                    '\\' => match chars.next() {
                        Some(c @ ('\\' | '"')) => word.push(c),
                        other => panic!("a live escape \\{other:?} in {line:?}"),
                    },
                    '%' => {
                        assert_eq!(chars.next(), Some('%'), "a live specifier in {line:?}");
                        word.push('%');
                    }
                    '$' if dollar => {
                        assert_eq!(chars.next(), Some('$'), "a live variable in {line:?}");
                        word.push('$');
                    }
                    c => word.push(c),
                }
            }
            words.push(word);
            match chars.next() {
                None => return words,
                Some(' ') => {}
                Some(c) => panic!("{c:?} outside a word in {line:?}"),
            }
        }
    }

    /// The value of the one line `key=...` in a unit file.
    pub(crate) fn directive<'a>(text: &'a str, key: &str) -> &'a str {
        let prefix = format!("{key}=");
        text.lines()
            .find_map(|l| l.strip_prefix(&prefix))
            .unwrap_or_else(|| panic!("no {key}="))
    }

    proptest::proptest! {
        /// parse(render(x)) recovers x: every argv word and environment value without a
        /// control character comes back exactly as given, whatever quotes, backslashes,
        /// `%` or `$` it holds, and none of them is live.
        #[test]
        fn argv_and_environment_round_trip(
            args in proptest::collection::vec("[^\\p{Cc}]{0,24}", 0..4),
            value in "[^\\p{Cc}]{0,48}",
        ) {
            let mut u = unit();
            u.exec_start.truncate(1);
            u.exec_start.extend(args.iter().cloned());
            u.environment = vec![("APP_OPTS".to_owned(), value.clone())];
            let text = u.to_unit_file().unwrap();
            proptest::prop_assert_eq!(
                systemd_words(directive(&text, "ExecStart"), true),
                u.exec_start.clone()
            );
            proptest::prop_assert_eq!(
                systemd_words(directive(&text, "Environment"), false),
                vec![format!("APP_OPTS={value}")]
            );
        }
    }
}
