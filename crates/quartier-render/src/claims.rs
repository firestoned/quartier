// Copyright (c) 2026 Erick Bourgeois, quartier
// SPDX-License-Identifier: Apache-2.0

//! Workloads and their claims.
//!
//! A [`Workload`] is the closed set of primitives one application needs. Every port,
//! path, user and unit it uses is a [`Claim`], and claims are checked for conflicts
//! before anything is emitted: two claims of the same thing are refused, and across
//! workloads a path inside another workload's path is refused too. One workload renders
//! today; the check is written for a primary plus companions (roadmap 05, A5).

use std::collections::BTreeMap;
use std::fmt;

use crate::primitives::{
    AccountName, AllowList, AppName, Artifact, Directory, File, Package, SafePath, UnitName, User,
};
use crate::unit::Unit;
use crate::{Error, ServicePort};

/// Something a workload holds exclusively.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Claim {
    /// A TCP port it listens on.
    TcpPort(u16),
    /// A file or directory it writes.
    Path(SafePath),
    /// A system account it creates.
    User(AccountName),
    /// A systemd unit it installs.
    Unit(UnitName),
}

impl fmt::Display for Claim {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TcpPort(p) => write!(f, "tcp port {p}"),
            Self::Path(p) => write!(f, "path {p}"),
            Self::User(u) => write!(f, "user {u}"),
            Self::Unit(u) => write!(f, "unit {}", u.file_name()),
        }
    }
}

/// One application's primitives, as a workload builder produced them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Workload {
    /// The application name; it names the allowed directories.
    pub app: AppName,
    /// System accounts to create.
    pub users: Vec<User>,
    /// Directories to create, parents before children.
    pub directories: Vec<Directory>,
    /// Files to write.
    pub files: Vec<File>,
    /// Downloads, checked by digest.
    pub artifacts: Vec<Artifact>,
    /// Distribution packages (from the template only).
    pub packages: Vec<Package>,
    /// Services to install, enable and start.
    pub units: Vec<Unit>,
    /// Every TCP port the workload listens on.
    pub tcp_ports: Vec<u16>,
    /// The ports clients use, a subset of `tcp_ports`; the first is the readiness probe's.
    pub service_ports: Vec<ServicePort>,
}

impl Workload {
    /// Every claim, in a stable order.
    pub fn claims(&self) -> Result<Vec<Claim>, Error> {
        let mut claims = Vec::new();
        claims.extend(self.tcp_ports.iter().copied().map(Claim::TcpPort));
        claims.extend(self.users.iter().map(|u| Claim::User(u.name.clone())));
        for unit in &self.units {
            claims.push(Claim::Unit(unit.name.clone()));
            claims.push(Claim::Path(unit.name.path()?));
        }
        claims.extend(self.directories.iter().map(|d| Claim::Path(d.path.clone())));
        claims.extend(self.files.iter().map(|f| Claim::Path(f.path.clone())));
        for artifact in &self.artifacts {
            claims.push(Claim::Path(artifact.dest.clone()));
            claims.push(Claim::Path(artifact.checksum_path()?));
        }
        Ok(claims)
    }

    /// Checks the workload is self-consistent: every path under its allow-list, owners
    /// and unit accounts are its own users (or root, for owners), every client port is
    /// one it listens on, and every unpack target is a directory it declares.
    pub fn check(&self) -> Result<(), Error> {
        let unit_names: Vec<UnitName> = self.units.iter().map(|u| u.name.clone()).collect();
        let allow = AllowList::new(&self.app, &unit_names)?;
        let own = |name: &AccountName| self.users.iter().any(|u| &u.name == name);
        let owner_ok = |name: &AccountName| name.as_str() == "root" || own(name);
        let refuse = |reason: String| {
            Err(Error::Workload {
                app: self.app.to_string(),
                reason,
            })
        };

        for d in &self.directories {
            allow.check(&d.path)?;
            if !owner_ok(&d.owner) || !owner_ok(&d.group) {
                return refuse(format!("directory {} has a foreign owner", d.path));
            }
        }
        for f in &self.files {
            allow.check(&f.path)?;
            if !owner_ok(&f.owner) || !owner_ok(&f.group) {
                return refuse(format!("file {} has a foreign owner", f.path));
            }
        }
        for a in &self.artifacts {
            allow.check(&a.dest)?;
            allow.check(&a.checksum_path()?)?;
            if let Some(unpack) = &a.unpack
                && !self.directories.iter().any(|d| &d.path == unpack.target())
            {
                return refuse(format!(
                    "unpack target {} is not a declared directory",
                    unpack.target()
                ));
            }
        }
        for u in &self.units {
            if !own(&u.user) || !own(&u.group) {
                return refuse(format!("unit {} runs as an undeclared account", u.name));
            }
            if u.requires
                .iter()
                .any(|r| r == &u.name || !unit_names.contains(r))
            {
                return refuse(format!(
                    "unit {} requires a unit outside the workload",
                    u.name
                ));
            }
            for p in u
                .read_write_paths
                .iter()
                .chain(&u.working_directory)
                .chain(&u.skip_if_exists)
            {
                allow.check(p)?;
            }
        }
        for p in &self.service_ports {
            if !self.tcp_ports.contains(&p.port) {
                return refuse(format!("service port {} is not claimed", p.name));
            }
        }
        Ok(())
    }
}

/// Collects every workload's claims and refuses any conflict. Returns the claims in
/// order, primary first.
pub fn check_claims(workloads: &[Workload]) -> Result<Vec<Claim>, Error> {
    let mut seen: BTreeMap<Claim, &AppName> = BTreeMap::new();
    let mut paths: Vec<(SafePath, &AppName)> = Vec::new();
    let mut all = Vec::new();
    for workload in workloads {
        for claim in workload.claims()? {
            if let Some(first) = seen.get(&claim) {
                return Err(Error::Conflict {
                    claim: claim.to_string(),
                    first: first.to_string(),
                    second: workload.app.to_string(),
                });
            }
            if let Claim::Path(path) = &claim
                && let Some((other, owner)) = paths.iter().find(|(other, owner)| {
                    *owner != &workload.app && (path.is_within(other) || other.is_within(path))
                })
            {
                return Err(Error::Conflict {
                    claim: format!("{claim} (overlaps path {other})"),
                    first: owner.to_string(),
                    second: workload.app.to_string(),
                });
            }
            if let Claim::Path(path) = &claim {
                paths.push((path.clone(), &workload.app));
            }
            seen.insert(claim.clone(), &workload.app);
            all.push(claim);
        }
    }
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::{HttpsUrl, Mode, Sha512, StripComponents, Unpack};
    use crate::unit::Restart;

    fn workload(app: &str, port: u16) -> Workload {
        let name = AppName::new(app).unwrap();
        let account = AccountName::new(app).unwrap();
        let unit_name = UnitName::new(app).unwrap();
        let data = SafePath::new(&format!("/var/lib/{app}")).unwrap();
        Workload {
            app: name,
            users: vec![User {
                name: account.clone(),
                home: data.clone(),
            }],
            directories: vec![
                Directory {
                    path: data.clone(),
                    owner: account.clone(),
                    group: account.clone(),
                    mode: Mode::new(0o750).unwrap(),
                },
                Directory {
                    path: SafePath::new(&format!("/opt/{app}")).unwrap(),
                    owner: AccountName::root(),
                    group: AccountName::root(),
                    mode: Mode::new(0o755).unwrap(),
                },
            ],
            files: vec![File {
                path: SafePath::new(&format!("/etc/{app}/{app}.conf")).unwrap(),
                owner: AccountName::root(),
                group: account.clone(),
                mode: Mode::new(0o640).unwrap(),
                content: b"x".to_vec(),
            }],
            artifacts: vec![Artifact {
                url: HttpsUrl::new("https://example.com/a.zip").unwrap(),
                sha512: Sha512::new(&"0".repeat(128)).unwrap(),
                dest: SafePath::new(&format!("/opt/{app}/a.zip")).unwrap(),
                unpack: Some(Unpack::Zip {
                    into: SafePath::new(&format!("/opt/{app}")).unwrap(),
                }),
            }],
            packages: vec![],
            units: vec![Unit {
                name: unit_name,
                description: app.to_owned(),
                service_type: crate::unit::ServiceType::Simple,
                requires: vec![],
                start_limit_interval_sec: None,
                skip_if_exists: None,
                user: account.clone(),
                group: account,
                exec_start: vec![format!("/opt/{app}/run")],
                environment: vec![],
                working_directory: Some(data.clone()),
                restart: Restart::OnFailure,
                restart_sec: 5,
                limit_nofile: None,
                read_write_paths: vec![data],
            }],
            tcp_ports: vec![port],
            service_ports: vec![ServicePort {
                name: "main".to_owned(),
                port,
                probe: crate::Probe::Tcp,
            }],
        }
    }

    #[test]
    fn a_consistent_workload_checks_and_claims_everything() {
        let w = workload("app", 8080);
        w.check().unwrap();
        let claims = check_claims(&[w]).unwrap();
        assert!(claims.contains(&Claim::TcpPort(8080)));
        assert!(claims.contains(&Claim::User(AccountName::new("app").unwrap())));
        assert!(claims.contains(&Claim::Unit(UnitName::new("app").unwrap())));
        for p in [
            "/etc/systemd/system/app.service",
            "/var/lib/app",
            "/etc/app/app.conf",
            "/opt/app/a.zip",
            "/opt/app/a.zip.sha512",
        ] {
            assert!(
                claims.contains(&Claim::Path(SafePath::new(p).unwrap())),
                "{p}"
            );
        }
    }

    #[test]
    fn a_primary_and_a_distinct_companion_compose() {
        check_claims(&[workload("app", 8080), workload("otel", 4317)]).unwrap();
    }

    #[test]
    fn a_colliding_port_is_a_conflict() {
        let err = check_claims(&[workload("app", 8080), workload("otel", 8080)]).unwrap_err();
        assert_eq!(
            err,
            Error::Conflict {
                claim: "tcp port 8080".to_owned(),
                first: "app".to_owned(),
                second: "otel".to_owned()
            }
        );
    }

    #[test]
    fn a_colliding_path_user_or_unit_is_a_conflict() {
        // Same app twice: its user, unit and paths all collide; the first is reported.
        let err = check_claims(&[workload("app", 1), workload("app", 2)]).unwrap_err();
        assert!(matches!(err, Error::Conflict { .. }), "{err}");

        let mut other = workload("otel", 2);
        other.users[0].name = AccountName::new("app").unwrap();
        let err = check_claims(&[workload("app", 1), other]).unwrap_err();
        assert!(err.to_string().contains("user app"), "{err}");

        let mut other = workload("otel", 2);
        other.units[0].name = UnitName::new("app").unwrap();
        let err = check_claims(&[workload("app", 1), other]).unwrap_err();
        assert!(err.to_string().contains("unit app.service"), "{err}");

        let mut other = workload("otel", 2);
        other.files[0].path = SafePath::new("/etc/app/app.conf").unwrap();
        let err = check_claims(&[workload("app", 1), other]).unwrap_err();
        assert!(err.to_string().contains("path /etc/app/app.conf"), "{err}");
    }

    #[test]
    fn a_path_inside_another_workloads_path_is_a_conflict() {
        let mut other = workload("otel", 2);
        other.files[0].path = SafePath::new("/var/lib/app/otel.conf").unwrap();
        let err = check_claims(&[workload("app", 1), other]).unwrap_err();
        assert!(
            err.to_string().contains("overlaps path /var/lib/app"),
            "{err}"
        );
    }

    #[test]
    fn a_duplicate_inside_one_workload_is_a_conflict() {
        let mut w = workload("app", 1);
        w.tcp_ports.push(1);
        assert!(matches!(check_claims(&[w]), Err(Error::Conflict { .. })));
    }

    #[test]
    fn a_path_outside_the_allow_list_is_refused() {
        let mut w = workload("app", 1);
        w.files[0].path = SafePath::new("/etc/sudoers.d/app").unwrap();
        assert!(matches!(w.check(), Err(Error::Path { .. })));
        let mut w = workload("app", 1);
        w.directories[0].path = SafePath::new("/var/lib/otel").unwrap();
        assert!(matches!(w.check(), Err(Error::Path { .. })));
        let mut w = workload("app", 1);
        w.units[0].read_write_paths = vec![SafePath::new("/etc").unwrap()];
        assert!(matches!(w.check(), Err(Error::Path { .. })));
    }

    #[test]
    fn foreign_owners_and_accounts_are_refused() {
        let mut w = workload("app", 1);
        w.files[0].owner = AccountName::new("otel").unwrap();
        assert!(matches!(w.check(), Err(Error::Workload { .. })));
        let mut w = workload("app", 1);
        w.units[0].user = AccountName::new("otel").unwrap();
        assert!(matches!(w.check(), Err(Error::Workload { .. })));
    }

    #[test]
    fn a_unit_may_only_require_another_unit_of_its_workload() {
        let mut w = workload("app", 1);
        w.units[0].requires = vec![UnitName::new("sshd").unwrap()];
        assert!(matches!(w.check(), Err(Error::Workload { .. })));
        w.units[0].requires = vec![UnitName::new("app").unwrap()];
        assert!(matches!(w.check(), Err(Error::Workload { .. })));
    }

    #[test]
    fn an_unclaimed_service_port_or_undeclared_unpack_target_is_refused() {
        let mut w = workload("app", 1);
        w.service_ports[0].port = 2;
        assert!(matches!(w.check(), Err(Error::Workload { .. })));
        let mut w = workload("app", 1);
        w.artifacts[0].unpack = Some(Unpack::Zip {
            into: SafePath::new("/opt/app/sub").unwrap(),
        });
        assert!(matches!(w.check(), Err(Error::Workload { .. })));
        let mut w = workload("app", 1);
        w.artifacts[0].unpack = Some(Unpack::TarGz {
            into: SafePath::new("/opt/app/sub").unwrap(),
            strip_components: StripComponents::new(1).unwrap(),
        });
        assert!(matches!(w.check(), Err(Error::Workload { .. })));
    }

    #[test]
    fn a_tarball_unpacks_into_a_declared_directory() {
        let mut w = workload("app", 1);
        w.artifacts[0].unpack = Some(Unpack::TarGz {
            into: SafePath::new("/opt/app").unwrap(),
            strip_components: StripComponents::new(1).unwrap(),
        });
        w.check().unwrap();
    }

    #[test]
    fn a_unit_condition_path_outside_the_allow_list_is_refused() {
        let mut w = workload("app", 1);
        w.units[0].skip_if_exists = Some(SafePath::new("/var/lib/app/done").unwrap());
        w.check().unwrap();
        w.units[0].skip_if_exists = Some(SafePath::new("/etc/shadow").unwrap());
        assert!(matches!(w.check(), Err(Error::Path { .. })));
    }
}
