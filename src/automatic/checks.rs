//! Post-backup verification. A failed check always stops retention for this run.
use super::*;
use crate::engine::{snapshots, verify};

pub(super) struct Checks<'a> {
    pub paths: &'a AppPaths,
    pub config: &'a Config,
    pub key: Option<&'a VaultKey>,
    pub cancel: &'a CancelToken,
}

impl Checks<'_> {
    pub fn new_backup(&self, id: &str, run: &mut AutomaticRun) -> bool {
        let snapshot = snapshots::find(
            &self.config.destination,
            id,
            &platform::computer_name(),
            self.key,
        );
        self.check(id, snapshot.as_ref().map_err(|e| e.to_string()), false, run)
    }

    pub fn older_backup(
        &self,
        job: &Schedule,
        report: &BackupReport,
        run: &mut AutomaticRun,
    ) -> bool {
        let state = state::State::load(&self.paths.config_file);
        let entry = state.schedules.get(&job.id);
        if entry
            .and_then(|e| e.older_checked_at)
            .is_some_and(|at| Utc::now() - at < chrono::Duration::days(30))
        {
            return true;
        }
        let cursor = entry.and_then(|e| e.older_cursor);
        let snapshots = match snapshots::list(&self.config.destination, self.key) {
            Ok(all) => all,
            Err(err) => return self.check("archive", Err(err.to_string()), true, run),
        };
        // Start at the oldest eligible backup, then advance even if retention
        // has removed the previous one. Wrap when there is no newer candidate.
        let candidate = snapshots
            .iter()
            .filter_map(|s| {
                let h = s.header.as_ref()?;
                (s.computer.eq_ignore_ascii_case(&report.header.computer)
                    && h.job.as_deref() == Some(job.id.as_str())
                    && s.id != report.header.id
                    && h.started_at < report.header.started_at
                    && s.is_usable_base()
                    && !s.needs_unlock())
                .then_some((h.started_at, s))
            })
            .min_by_key(|(at, _)| (Some(*at) <= cursor, *at));
        let Some((started, snapshot)) = candidate else {
            return true;
        };
        let ok = self.check(&snapshot.id, Ok(snapshot), true, run);
        if !self.cancel.is_cancelled() {
            state::State::update(&self.paths.config_file, |state| {
                let entry = state.schedules.entry(job.id.clone()).or_default();
                entry.older_checked_at = Some(Utc::now());
                entry.older_cursor = Some(started);
            });
        }
        ok
    }

    fn check(
        &self,
        id: &str,
        snapshot: Result<&snapshots::SnapshotInfo, String>,
        older: bool,
        run: &mut AutomaticRun,
    ) -> bool {
        let result = snapshot.and_then(|s| {
            verify::verify(s, self.key, false, self.cancel, &mut |_| {}).map_err(|e| e.to_string())
        });
        let reason = match result {
            Ok(check) if !check.cancelled && !self.cancel.is_cancelled() => {
                crate::history::record(
                    &self.paths.config_file,
                    crate::history::Event::Verified {
                        snapshot: id.to_owned(),
                        files: check.files,
                        damaged: check.damaged.len() as u64,
                        missing: check.missing.len() as u64,
                        unreadable: check.unreadable.len() as u64,
                    },
                );
                if check.is_ok() {
                    tracing::info!("backup checked: {id}");
                    return true;
                }
                run.problems.add_check(&check);
                format!(
                    "{} damaged, {} missing and {} unreadable files",
                    check.damaged.len(),
                    check.missing.len(),
                    check.unreadable.len()
                )
            }
            Ok(_) => "cancelled".to_owned(),
            Err(err) => err,
        };
        // An older copy's condition does not invalidate today's backup.
        run.outcome = if self.cancel.is_cancelled() {
            AutomaticOutcome::Interrupted
        } else if older {
            AutomaticOutcome::CompleteWithNotes
        } else {
            AutomaticOutcome::Failed
        };
        let subject = if older { "older backup" } else { "new backup" };
        if !run.message.is_empty() {
            run.message.push_str("; ");
        }
        run.message
            .push_str(&format!("{subject} {id} verification failed: {reason}"));
        // Keep technical errors and potentially sensitive paths out of notifications.
        run.problems.error = match (Lang::resolve(self.config.language), older) {
            (Lang::De, true) => format!("Prüfung der älteren Sicherung {id} nicht erfolgreich."),
            (Lang::De, false) => format!("Sicherung {id} erstellt, Prüfung nicht erfolgreich."),
            (Lang::En, true) => format!("Verification of older backup {id} did not pass."),
            (Lang::En, false) => format!("Backup {id} created, verification did not pass."),
        };
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn run(outcome: AutomaticOutcome) -> AutomaticRun {
        AutomaticRun {
            at: Utc::now(),
            outcome,
            message: String::new(),
            files: 1,
            bytes: 42,
            schedule: "example".into(),
            problems: Default::default(),
        }
    }

    #[test]
    fn missing_index_or_cancellation_never_reports_success() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = AppPaths {
            config_file: tmp.path().join("config.toml"),
            log_dir: tmp.path().join("logs"),
            portable: true,
        };
        let config = Config {
            destination: tmp.path().to_owned(),
            ..Default::default()
        };
        let cancel = CancelToken::default();
        let checks = Checks {
            paths: &paths,
            config: &config,
            key: None,
            cancel: &cancel,
        };
        for expected in [AutomaticOutcome::Failed, AutomaticOutcome::Interrupted] {
            let mut r = run(AutomaticOutcome::Complete);
            assert!(!checks.new_backup("missing", &mut r));
            assert_eq!(r.outcome, expected);
            assert!(!r.outcome.is_success());
            assert!(!r.problems.error.is_empty());
            assert_eq!(Lang::En.automatic_result(&r), (false, r.problems.error));
            cancel.cancel();
        }
    }

    #[test]
    fn outages_are_deduplicated_per_job() {
        let offline = AutomaticOutcome::DestinationUnavailable;
        let mut state = state::State {
            last_automatic: Some(run(offline)),
            ..Default::default()
        };
        state.schedules.entry("a".into()).or_default().last_run = Some(run(offline));
        assert!(!repeated_outage(&state, Some("b"), offline));
        assert!(!repeated_outage(&state, None, offline));
        state.last_automatic = Some(run(AutomaticOutcome::Complete));
        assert!(repeated_outage(&state, Some("a"), offline));
        state.schedules.get_mut("a").unwrap().last_run = Some(run(AutomaticOutcome::Complete));
        assert!(!repeated_outage(&state, Some("a"), offline));
    }

    #[test]
    fn forecast_uses_the_displayed_destination_and_active_jobs() {
        let mut config = Config {
            destination: "daily".into(),
            schedules: vec![
                Schedule::default(),
                Schedule {
                    destination: Some("weekly".into()),
                    frequency: Frequency::Weekly,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let weekly = std::path::Path::new("weekly");
        let (times, assumed) = future_backup_times(&config, weekly);
        assert!(!assumed && (103..=105).contains(&times.len()));
        assert!(future_backup_times(&config, &config.destination).0.len() > 700);
        config.features.jobs = Some(false);
        assert!(future_backup_times(&config, weekly).1);
    }
}
