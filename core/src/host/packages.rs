use crate::host::{os_field, read_text, system_command, timed_command, timed_status};

pub(crate) struct PackageReport {
    pub(crate) version: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Manager {
    Pacman,
    Rpm,
}

fn manager(os: &str) -> Option<Manager> {
    let id = os_field(os, "ID")?;
    match id {
        "architecture" => Some(Manager::Pacman),
        "altlinux" | "alt" => Some(Manager::Rpm),
        _ => None,
    }
}

fn valid_package_name(package: &str) -> bool {
    let bytes = package.as_bytes();
    bytes.len() <= 128
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"@._+-".contains(byte))
}

fn installed_version(
    backend: Manager,
    package: &str,
    status: Option<i32>,
    stdout: &str,
    stderr: &str,
) -> Result<Option<String>, &'static str> {
    let absent = status == Some(1)
        && match backend {
            Manager::Pacman => {
                stdout.is_empty()
                    && stderr.trim_end() == format!("error: package '{package}' was not found")
            }
            Manager::Rpm => {
                let missing = format!("package {package} is not installed");
                (stderr.is_empty() && stdout.trim_end() == missing)
                    || (stdout.is_empty() && stderr.trim_end() == missing)
            }
        };
    if absent {
        return Ok(None);
    }
    if status != Some(0) || !stderr.is_empty() {
        return Err("installed package database query failed");
    }
    let version = match backend {
        Manager::Pacman => {
            let mut fields = stdout.split_whitespace();
            if fields.next() != Some(package) {
                return Err("unexpected package database response");
            }
            let version = fields.next().ok_or("package version is missing")?;
            if fields.next().is_some() {
                return Err("unexpected package database response");
            }
            version.to_owned()
        }
        Manager::Rpm => {
            let mut versions = Vec::new();
            for line in stdout.lines() {
                let (name, version) = line
                    .split_once('\t')
                    .ok_or("unexpected package database response")?;
                // rpm -q also accepts name-version-release selectors.
                if name == package {
                    versions.push(version);
                }
            }
            if versions.is_empty() && !stdout.is_empty() {
                return Ok(None);
            }
            if versions.is_empty()
                || versions
                    .iter()
                    .any(|version| version.is_empty() || version.chars().any(char::is_whitespace))
            {
                return Err("unexpected package database response");
            }
            versions.sort_unstable();
            versions.dedup();
            versions.join(", ")
        }
    };
    if version.len() > 256 || version.chars().any(char::is_control) {
        return Err("invalid package version in database response");
    }
    Ok(Some(version))
}

pub(crate) fn package_check(package: &str) -> Result<PackageReport, &'static str> {
    if !valid_package_name(package) {
        return Err("invalid package name");
    }
    let os = read_text("/etc/os-release", 16384).map_err(|_| "cannot read os-release")?;
    let backend = manager(&os).ok_or("package queries require ALT Linux or Arch Linux")?;
    query_package(backend, package)
}

pub(crate) fn package_check_alt(
    package: &str,
) -> Result<Result<PackageReport, &'static str>, &'static str> {
    if !valid_package_name(package) {
        return Err("invalid package name");
    }
    let os = read_text("/etc/os-release", 16384).map_err(|_| "cannot read os-release")?;
    if manager(&os) != Some(Manager::Rpm) {
        return Err("package assessment requires ALT Linux");
    }
    Ok(query_package(Manager::Rpm, package))
}

fn query_package(backend: Manager, package: &str) -> Result<PackageReport, &'static str> {
    let output = match backend {
        Manager::Pacman => system_command("/usr/bin/pacman", &["-Q", "--", package]),
        Manager::Rpm => system_command(
            "/usr/bin/rpm",
            &["-q", "--queryformat", "%{NAME}\t%{EVR}\n", "--", package],
        ),
    }
    .map_err(|_| "cannot launch package database query")?;
    let decode =
        |bytes| std::str::from_utf8(bytes).map_err(|_| "invalid package database response");
    let version = installed_version(
        backend,
        package,
        output.status.code(),
        decode(&output.stdout)?,
        decode(&output.stderr)?,
    )?;
    Ok(PackageReport { version })
}

fn valid_install_name(package: &str) -> bool {
    // apt interprets suffixes and regular-expression metacharacters in install arguments.
    valid_package_name(package)
        && package
            .as_bytes()
            .last()
            .is_some_and(u8::is_ascii_alphanumeric)
        && package
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
}

fn install_plan_is_additive(plan: &str, package: &str) -> bool {
    let mut installs = plan.lines().filter_map(|line| line.strip_prefix("Inst "));
    let names_target = installs.any(|line| line.split_whitespace().next() == Some(package));
    let no_removals = !plan
        .lines()
        .any(|line| line.starts_with("Remv ") || line.starts_with("Purg "));
    let no_upgrades = plan.lines().any(|line| {
        let Some(tail) = line
            .strip_prefix("0 upgraded, ")
            .or_else(|| line.strip_prefix("0 packages upgraded, "))
        else {
            return false;
        };
        let Some((added, tail)) = tail.split_once(" newly installed, 0 removed and ") else {
            return false;
        };
        added.parse::<u32>().is_ok_and(|count| count != 0)
            && tail
                .strip_suffix(" not upgraded.")
                .is_some_and(|count| count.parse::<u32>().is_ok())
    });
    names_target && no_removals && no_upgrades
}

pub(crate) fn package_install(package: &str) -> Result<PackageReport, &'static str> {
    if !valid_install_name(package) {
        return Err("package installation requires a literal package name");
    }
    let os = read_text("/etc/os-release", 16384).map_err(|_| "cannot read os-release")?;
    if manager(&os) != Some(Manager::Rpm) {
        return Err("package installation is supported only on ALT Linux");
    }

    let before = package_check(package)?;
    if before.version.is_some() {
        return Ok(before);
    }

    let args = ["--no-remove", "--no-upgrade", "install", package];
    let plan_args = ["--simulate", args[0], args[1], args[2], args[3]];
    let planned = timed_command("10s", "/usr/bin/apt-get", &plan_args)
        .map_err(|_| "cannot run ALT package installation preview")?;
    if !planned.status.success()
        || !planned.stderr.is_empty()
        || !std::str::from_utf8(&planned.stdout)
            .is_ok_and(|plan| install_plan_is_additive(plan, package))
    {
        return Err("installation preview did not confirm an additive transaction");
    }

    let status = timed_status(
        "90s",
        "/usr/bin/apt-get",
        &["--assume-yes", args[0], args[1], args[2], args[3]],
    )
    .map_err(|_| "cannot run ALT package installer")?;
    if !status.success() {
        return Err("ALT package installer failed or timed out");
    }
    let after = package_check(package)?;
    if after.version.is_none() {
        return Err("package is absent after installation");
    }
    Ok(after)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_names_reject_apt_expression_syntax() {
        assert!(valid_install_name("some-package"));
        for name in ["foo-", "foo+", "foo.bar", "foo=1", "foo/bar", "foo*"] {
            assert!(!valid_install_name(name));
        }
    }

    #[test]
    fn install_preview_requires_target_and_zero_upgrades_or_removals() {
        let good = "0 upgraded, 2 newly installed, 0 removed and 11 not upgraded.\nInst demo (1 repo)\nInst dependency (2 repo)\n";
        assert!(install_plan_is_additive(good, "demo"));
        assert!(!install_plan_is_additive(good, "unrelated"));
        assert!(!install_plan_is_additive(
            &good.replace("0 upgraded", "1 upgraded"),
            "demo"
        ));
        assert!(!install_plan_is_additive(
            &good.replace("0 removed", "1 removed"),
            "demo"
        ));
        assert!(!install_plan_is_additive(
            &format!("{good}Remv another [1]"),
            "demo"
        ));
    }

    #[test]
    fn package_backend_follows_the_host_distribution() {
        assert_eq!(
            manager("ID=\"altlinux\"\nVERSION_ID=11.0"),
            Some(Manager::Rpm)
        );
        assert_eq!(manager("ID=architecture"), Some(Manager::Pacman));
        assert_eq!(manager("ID=unknown\nID_LIKE=arch"), None);
        assert_eq!(manager("ID=debian"), None);
    }

    #[test]
    fn package_names_are_literal_and_start_with_an_alphanumeric_byte() {
        assert!(valid_package_name("libstdc++6"));
        for name in ["", "--help", "../../bash", "bash\nsh", "bash*"] {
            assert!(!valid_package_name(name));
        }
    }

    #[test]
    fn alt_p11_formatted_query_reports_missing_on_stderr() {
        let missing = "package demo is not installed\n";
        assert_eq!(
            installed_version(Manager::Rpm, "demo", Some(1), "", missing),
            Ok(None)
        );
        assert!(installed_version(
            Manager::Rpm,
            "demo",
            Some(1),
            "",
            &format!("error: cannot open Packages database\n{missing}")
        )
        .is_err());
        assert!(
            installed_version(Manager::Rpm, "demo", Some(1), "unexpected output", missing).is_err()
        );
        assert!(installed_version(Manager::Rpm, "demo", Some(2), "", missing).is_err());
    }

    #[test]
    fn package_absence_is_distinct_from_a_database_error() {
        let missing = "error: package 'demo' was not found\n";
        assert_eq!(
            installed_version(Manager::Pacman, "demo", Some(1), "", missing),
            Ok(None)
        );
        assert!(installed_version(
            Manager::Pacman,
            "demo",
            Some(1),
            "",
            &format!("database read error\n{missing}")
        )
        .is_err());
        let missing = "package demo is not installed\n";
        assert_eq!(
            installed_version(Manager::Rpm, "demo", Some(1), missing, ""),
            Ok(None)
        );
        assert!(installed_version(
            Manager::Rpm,
            "demo",
            Some(1),
            missing,
            "cannot open Packages database\n"
        )
        .is_err());
    }

    #[test]
    fn installed_versions_preserve_full_release() {
        assert_eq!(
            installed_version(Manager::Pacman, "demo", Some(0), "demo 1:2.0-3\n", ""),
            Ok(Some("1:2.0-3".to_owned()))
        );
        assert_eq!(
            installed_version(
                Manager::Rpm,
                "demo",
                Some(0),
                "demo\t1:2.0-alt1\ndemo\t1:2.0-alt1\n",
                ""
            ),
            Ok(Some("1:2.0-alt1".to_owned()))
        );
    }
}
