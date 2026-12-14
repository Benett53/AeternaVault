//! Backup jobs in the background on Linux: a systemd user timer that runs
//! `aeternavault-cli jobs run-due` every few minutes. The command runs the
//! jobs that are due (with the same rules as the window) and exits.
//!
//! Files: `~/.config/systemd/user/aeternavault.service` and `.timer`. Nothing
//! needs administrator rights; the timer runs while the user is logged in
//! (or always, with `loginctl enable-linger`).

use std::io;
use std::path::{Path, PathBuf};

pub use super::cli_executable;

pub const UNIT: &str = "aeternavault";

pub fn supported() -> bool {
    cfg!(target_os = "linux")
}

fn unit_dir() -> Option<PathBuf> {
    directories::BaseDirs::new().map(|b| b.config_dir().join("systemd").join("user"))
}

pub fn is_installed() -> bool {
    unit_dir().is_some_and(|dir| dir.join(format!("{UNIT}.timer")).is_file())
}

fn systemctl(args: &[&str]) -> io::Result<()> {
    let status = std::process::Command::new("systemctl")
        .arg("--user")
        .args(args)
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "systemctl --user {} failed ({status})",
            args.join(" ")
        )))
    }
}

/// Both units only act while the program is there: uninstalling a package
/// cannot remove files from a user's home, so they stay behind and do nothing.
fn condition(cli: &str) -> String {
    format!("ConditionFileIsExecutable={}\n", cli.replace('%', "%%"))
}

fn service_unit(cli: &Path) -> String {
    let cli = cli.display().to_string();
    format!(
        "[Unit]\nDescription=AeternaVault backup jobs\n{}\n[Service]\nType=oneshot\nExecStart=\"{cli}\" jobs run-due\nNice=10\nIOSchedulingClass=idle\n",
        condition(&cli)
    )
}

fn timer_unit(cli: &Path, every_minutes: u32) -> String {
    format!(
        "[Unit]\nDescription=Run due AeternaVault backup jobs\n{}\n[Timer]\nOnBootSec=3min\nOnUnitActiveSec={}min\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n",
        condition(&cli.display().to_string()),
        every_minutes.max(1)
    )
}

/// The program a service unit of this application starts.
fn unit_program(service: &str) -> Option<&str> {
    let line = service
        .lines()
        .find_map(|l| l.strip_prefix("ExecStart=\""))?;
    line.split_once('"').map(|(program, _)| program)
}

/// `unit` with the condition added, if it has none yet.
fn with_condition(unit: &str, cli: &str) -> Option<String> {
    if unit.contains("ConditionFileIsExecutable=") {
        return None;
    }
    let at = unit.find("\nDescription=")? + 1;
    let end = at + unit[at..].find('\n')? + 1;
    Some(format!(
        "{}{}{}",
        &unit[..end],
        condition(cli),
        &unit[end..]
    ))
}

/// Adds the condition to units written by earlier versions. Debug builds
/// leave the units of the installed program alone.
pub fn upgrade() {
    if cfg!(any(debug_assertions, test)) || !supported() || !super::system_changes_allowed() {
        return;
    }
    let Some(dir) = unit_dir() else {
        return;
    };
    let path = |ext: &str| dir.join(format!("{UNIT}.{ext}"));
    let Ok(service) = std::fs::read_to_string(path("service")) else {
        return;
    };
    let Some(cli) = unit_program(&service).map(str::to_string) else {
        return;
    };
    let mut changed = false;
    for ext in ["service", "timer"] {
        let file = path(ext);
        if let Ok(unit) = std::fs::read_to_string(&file)
            && let Some(new) = with_condition(&unit, &cli)
        {
            changed |= std::fs::write(&file, new).is_ok();
        }
    }
    if changed {
        let _ = systemctl(&["daemon-reload"]);
    }
}

/// Writes and starts the timer. `every_minutes` is how often due jobs are checked.
pub fn install(cli: &Path, every_minutes: u32) -> io::Result<PathBuf> {
    if !super::system_changes_allowed() {
        return Err(io::Error::other(
            "not changed in demo mode (AETERNAVAULT_PROFILE_ROOT is set)",
        ));
    }
    let dir = unit_dir().ok_or_else(|| io::Error::other("no home folder"))?;
    std::fs::create_dir_all(&dir)?;
    std::fs::write(dir.join(format!("{UNIT}.service")), service_unit(cli))?;
    std::fs::write(
        dir.join(format!("{UNIT}.timer")),
        timer_unit(cli, every_minutes),
    )?;
    systemctl(&["daemon-reload"])?;
    systemctl(&["enable", "--now", &format!("{UNIT}.timer")])?;
    tracing::info!("systemd timer for backup jobs installed");
    Ok(dir)
}

pub fn remove() -> io::Result<()> {
    if !super::system_changes_allowed() {
        return Err(io::Error::other(
            "not changed in demo mode (AETERNAVAULT_PROFILE_ROOT is set)",
        ));
    }
    let Some(dir) = unit_dir() else {
        return Ok(());
    };
    let _ = systemctl(&["disable", "--now", &format!("{UNIT}.timer")]);
    for ext in ["timer", "service"] {
        match std::fs::remove_file(dir.join(format!("{UNIT}.{ext}"))) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
            _ => {}
        }
    }
    let _ = systemctl(&["daemon-reload"]);
    tracing::info!("systemd timer for backup jobs removed");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn units_do_nothing_once_the_program_is_gone() {
        let cli = Path::new("/usr/bin/aeternavault-cli");
        for unit in [service_unit(cli), timer_unit(cli, 5)] {
            assert!(unit.contains("\nConditionFileIsExecutable=/usr/bin/aeternavault-cli\n"));
        }
        assert_eq!(
            unit_program(&service_unit(cli)),
            Some("/usr/bin/aeternavault-cli")
        );
    }

    #[test]
    fn older_units_get_the_condition_once() {
        let old =
            "[Unit]\nDescription=Run due AeternaVault backup jobs\n\n[Timer]\nOnBootSec=3min\n";
        let new = with_condition(old, "/opt/50%/cli").unwrap();
        assert!(new.contains("jobs\nConditionFileIsExecutable=/opt/50%%/cli\n\n[Timer]"));
        assert_eq!(with_condition(&new, "/opt/50%/cli"), None);
    }
}
