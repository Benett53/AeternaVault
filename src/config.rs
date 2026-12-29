//! User configuration, stored as a hand-editable TOML file.
//!
//! TOML was chosen over JSON because it allows comments and is forgiving to
//! edit in Notepad. Every field has a default (`#[serde(default)]`), so a
//! partial or older file still loads.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::paths::AppPaths;
use crate::platform;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LanguageSetting {
    #[default]
    Auto,
    En,
    De,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Appearance {
    #[default]
    System,
    Dark,
    /// Pure black background for OLED screens.
    Black,
    Light,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BackupMode {
    /// Copy every file again.
    Full,
    /// Copy only new and changed files; unchanged files are linked or referenced.
    #[default]
    Incremental,
}

/// What a restore does when a file already exists at the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConflictPolicy {
    /// Replace files that differ from the backup.
    #[default]
    ReplaceChanged,
    /// Never touch files that already exist.
    KeepExisting,
    /// Replace only if the existing file is older than the backed-up one.
    KeepNewer,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Source {
    pub name: String,
    pub path: PathBuf,
    pub enabled: bool,
    /// Additional exclude patterns for this source only.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// Individually chosen sub-folders and files (relative, `/`-separated).
    /// The nearest entry wins; `"."` stands for the whole folder.
    /// See [`crate::engine::selection`].
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub include_paths: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub exclude_paths: Vec<String>,
    /// With encryption of selected items: sub-folders and files (or `"."`)
    /// that are encrypted. The nearest entry wins, like the selection above.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub encrypt_paths: Vec<String>,
    /// Exceptions inside encrypted folders that stay unencrypted.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub plain_paths: Vec<String>,
}

impl Default for Source {
    fn default() -> Self {
        Self {
            name: String::new(),
            path: PathBuf::new(),
            enabled: true,
            exclude: Vec::new(),
            include_paths: Vec::new(),
            exclude_paths: Vec::new(),
            encrypt_paths: Vec::new(),
            plain_paths: Vec::new(),
        }
    }
}

impl Source {
    pub fn new(name: impl Into<String>, path: impl Into<PathBuf>, enabled: bool) -> Self {
        Self {
            name: name.into(),
            path: path.into(),
            enabled,
            ..Self::default()
        }
    }

    pub fn selection(&self) -> crate::engine::selection::Selection<'_> {
        crate::engine::selection::Selection::new(&self.include_paths, &self.exclude_paths)
    }

    pub fn is_partial(&self) -> bool {
        !self.include_paths.is_empty() || !self.exclude_paths.is_empty()
    }

    /// Display name, falling back to the folder name.
    pub fn display_name(&self) -> String {
        if !self.name.trim().is_empty() {
            return self.name.clone();
        }
        self.path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| self.path.display().to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Advanced {
    /// Flush every backed-up file to the disk before it counts as stored.
    /// Slower with many small files on USB drives, safe against power failures.
    pub flush_to_disk: bool,
    /// Skip OneDrive/cloud files that are not stored locally (reading them
    /// would trigger a download).
    pub skip_online_only_files: bool,
    /// In incremental mode, hard-link unchanged files from the previous backup
    /// so every backup folder is complete and browsable in Explorer.
    pub hardlink_unchanged: bool,
    /// Show a short confirmation before a backup or restore starts.
    pub confirm_before_start: bool,
    /// Compare SHA-256 checksums while restoring.
    pub verify_on_restore: bool,
    pub restore_conflict: ConflictPolicy,
    /// When a destination is chosen, create an `AeternaVault` folder inside it.
    pub destination_app_folder: bool,
    /// Draw the window with OpenGL instead of Direct3D 12 (for graphics drivers
    /// that show glitches). Takes effect on the next start.
    pub compatibility_graphics: bool,
    /// Every this many days, an incremental backup reads every stored copy it
    /// reuses and stores it again from the original if it is damaged
    /// ("health check"). A full backup counts as one. 0: never.
    pub health_check_days: u32,
    /// Register `.avault` files so a double-click opens the backups in AeternaVault.
    pub open_by_double_click: bool,
    /// "Back up with AeternaVault" in the Explorer context menu of folders.
    pub explorer_menu: bool,
}

impl Default for Advanced {
    fn default() -> Self {
        Self {
            flush_to_disk: true,
            skip_online_only_files: true,
            hardlink_unchanged: true,
            confirm_before_start: true,
            verify_on_restore: true,
            restore_conflict: ConflictPolicy::default(),
            destination_app_folder: true,
            compatibility_graphics: false,
            health_check_days: 30,
            open_by_double_click: true,
            explorer_menu: false,
        }
    }
}

/// An application chosen in AeternaVault 0.4 and older. Read once and turned
/// into folders (see [`Config::take_legacy_apps`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AppChoice {
    pub id: String,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Frequency {
    #[default]
    Daily,
    Weekly,
    /// Every few hours.
    Hourly,
    /// A few minutes after AeternaVault starts (with Windows: after signing in).
    #[serde(alias = "at-logon")]
    AtStart,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Weekday {
    Monday,
    Tuesday,
    Wednesday,
    Thursday,
    Friday,
    Saturday,
    #[default]
    Sunday,
}

impl Weekday {
    pub const ALL: [Weekday; 7] = [
        Weekday::Monday,
        Weekday::Tuesday,
        Weekday::Wednesday,
        Weekday::Thursday,
        Weekday::Friday,
        Weekday::Saturday,
        Weekday::Sunday,
    ];
}

/// One automatic backup. AeternaVault itself runs them while it is open or
/// waiting in the notification area (see [`crate::automatic`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Schedule {
    /// Stable identifier, used to remember when the schedule last ran.
    pub id: String,
    /// Optional name chosen by the user; a description is shown otherwise.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    pub enabled: bool,
    pub frequency: Frequency,
    /// "HH:MM", local time.
    pub time: String,
    pub weekday: Weekday,
    pub every_hours: u8,
    /// Run as soon as possible if the computer was off at the planned time.
    pub catch_up: bool,
    /// Moved to [`Background::only_on_ac_power`] in 0.4; still read from older files.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub only_on_ac_power: bool,
    /// Back up all ticked folders; otherwise only those in `folders`.
    pub all_folders: bool,
    /// Folders (by path) this schedule backs up when `all_folders` is off.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub folders: Vec<PathBuf>,
    /// A command run before the backup, e.g. a database dump into a folder
    /// that is backed up. If it fails, the backup does not run.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub before_command: String,
    /// Another destination for this job (empty: the general destination).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination: Option<PathBuf>,
    /// Read the new backup again afterwards and compare every file with its checksum.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub verify_after: bool,
    /// Rotate through older backups of this job, one every 30 days.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub verify_older: bool,
}

impl Default for Schedule {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            enabled: true,
            frequency: Frequency::Daily,
            time: "20:00".into(),
            weekday: Weekday::Sunday,
            every_hours: 4,
            catch_up: true,
            only_on_ac_power: false,
            all_folders: true,
            folders: Vec::new(),
            destination: None,
            before_command: String::new(),
            verify_after: false,
            verify_older: false,
        }
    }
}

impl Schedule {
    pub fn effective_destination<'a>(&'a self, general: &'a Path) -> &'a Path {
        self.destination
            .as_deref()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(general)
    }

    pub fn new_id() -> String {
        crate::engine::crypto::hex(&crate::engine::crypto::random_bytes::<4>())
    }

    /// Whether this schedule covers everything that is ticked.
    pub fn is_everything(&self) -> bool {
        self.all_folders
    }
}

/// Reads `schedule` either as the single table of AeternaVault 0.2 or as a
/// list of `[[schedule]]` tables.
fn schedules_compat<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Schedule>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        Many(Vec<Schedule>),
        One(Box<Schedule>),
    }
    Ok(match OneOrMany::deserialize(d)? {
        OneOrMany::Many(list) => list,
        // 0.2 always wrote a schedule table; a switched-off one is not worth keeping.
        OneOrMany::One(single) if single.enabled => vec![*single],
        OneOrMany::One(_) => Vec::new(),
    })
}

/// Removing old backups automatically.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Retention {
    /// Apply the rules after every backup.
    pub enabled: bool,
    /// Always keep this many of the newest backups.
    pub keep_last: u32,
    /// Keep the newest backup of each of the last … days,
    pub keep_daily: u32,
    /// … weeks,
    pub keep_weekly: u32,
    /// … and months.
    pub keep_monthly: u32,
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            enabled: false,
            keep_last: 3,
            keep_daily: 7,
            keep_weekly: 4,
            keep_monthly: 12,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Background {
    /// Keep running in the notification area when the window is closed.
    pub keep_running: bool,
    /// Whether the user has already been told that closing keeps the app running.
    pub close_hint_shown: bool,
    /// Automatic backups wait while a notebook runs on battery.
    pub only_on_ac_power: bool,
}

impl Default for Background {
    fn default() -> Self {
        Self {
            keep_running: true,
            close_hint_shown: false,
            only_on_ac_power: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EncryptionScope {
    /// Everything goes into the encrypted vault.
    #[default]
    Everything,
    /// Only marked folders and files (and, if chosen, application settings);
    /// the rest stays a normal, browsable backup.
    Selected,
}

/// Cipher used when an encrypted vault is set up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum CipherSetting {
    #[default]
    #[serde(rename = "xchacha20-poly1305")]
    XChaCha20Poly1305,
    #[serde(rename = "aes-256-gcm")]
    Aes256Gcm,
}

/// How expensive guessing the passphrase is made (Argon2id parameters).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyStrength {
    #[default]
    Standard,
    Strong,
    VeryStrong,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Encryption {
    /// New backups are written (fully or partly) into the encrypted vault.
    pub enabled: bool,
    pub scope: EncryptionScope,
    /// Method for a vault that is set up from now on. An existing vault keeps its own.
    pub cipher: CipherSetting,
    pub key_strength: KeyStrength,
}

impl Default for Encryption {
    fn default() -> Self {
        Self {
            enabled: false,
            scope: EncryptionScope::Everything,
            cipher: CipherSetting::default(),
            key_strength: KeyStrength::default(),
        }
    }
}

impl Encryption {
    pub fn vault_options(&self) -> crate::engine::vault::VaultOptions {
        use crate::engine::crypto::{Cipher, KdfParams};
        crate::engine::vault::VaultOptions {
            cipher: match self.cipher {
                CipherSetting::XChaCha20Poly1305 => Cipher::XChaCha20Poly1305,
                CipherSetting::Aes256Gcm => Cipher::Aes256Gcm,
            },
            kdf: match self.key_strength {
                KeyStrength::Standard => KdfParams::PASSPHRASE,
                KeyStrength::Strong => KdfParams::STRONG,
                KeyStrength::VeryStrong => KdfParams::VERY_STRONG,
            },
        }
    }

    pub fn everything(&self) -> bool {
        self.enabled && self.scope == EncryptionScope::Everything
    }

    pub fn selected(&self) -> bool {
        self.enabled && self.scope == EncryptionScope::Selected
    }
}

/// Optional font overrides. Empty means: use the built-in choice
/// (Georgia / Segoe UI from the Windows font folder, egui defaults otherwise).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Fonts {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heading: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Updates {
    /// Ask GitHub for a newer release at most once a day.
    pub check_automatically: bool,
}

impl Default for Updates {
    fn default() -> Self {
        Self {
            check_automatically: true,
        }
    }
}

/// Optional parts of the program. `None` (settings from before these
/// switches existed): on if the part is already in use, so nothing an
/// existing installation relies on disappears.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Features {
    /// Notifications after backups (tab and sending).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notifications: Option<bool>,
    /// Detecting application data folders (tab).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub applications: Option<bool>,
    /// The web interface (tab and server).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub web: Option<bool>,
    /// Automatic backups (Backup jobs tab and running them).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jobs: Option<bool>,
    /// Health of the destination drive (S.M.A.R.T.).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drive_health: Option<bool>,
}

/// How much is written to the technical log, and whether changes of the
/// settings go to the audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LoggingSettings {
    pub level: LogLevel,
    /// Every saved change of the settings, with the changed fields. Sign-ins
    /// and changes of users of the web interface are always written.
    pub audit_settings: bool,
}

impl Default for LoggingSettings {
    fn default() -> Self {
        Self {
            level: LogLevel::Normal,
            audit_settings: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum LogLevel {
    /// Problems only.
    Errors,
    /// What happens, and problems.
    #[default]
    Normal,
    /// Also details for finding faults.
    Detailed,
}

impl Config {
    pub fn notifications_on(&self) -> bool {
        self.features
            .notifications
            .unwrap_or(!self.notifications.channels.is_empty())
    }

    pub fn applications_on(&self) -> bool {
        self.features.applications.unwrap_or(true)
    }

    pub fn web_on(&self) -> bool {
        self.features.web.unwrap_or(self.web.enabled)
    }

    pub fn jobs_on(&self) -> bool {
        self.features.jobs.unwrap_or(true)
    }

    pub fn drive_health_on(&self) -> bool {
        self.features.drive_health.unwrap_or(false)
    }
}

/// The log level in the configuration file, read before the rest of the
/// program starts (the log is set up first).
pub fn log_level(paths: &AppPaths) -> LogLevel {
    std::fs::read_to_string(&paths.config_file)
        .ok()
        .and_then(|text| toml::from_str::<toml::Table>(text.trim_start_matches('\u{feff}')).ok())
        .and_then(|t| t.get("logging")?.get("level")?.as_str().map(String::from))
        .and_then(|l| serde_json::from_value(serde_json::Value::String(l)).ok())
        .unwrap_or_default()
}

/// How the web interface is reached. Users and their roles are kept apart
/// from these settings, in `web-users.json` (see [`crate::web::users`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WebSettings {
    /// Version of these settings; older files are moved to current defaults
    /// once (see [`Config::normalize`]).
    #[serde(default = "web_settings_v0")]
    pub version: u32,
    pub enabled: bool,
    /// Address to listen on: `127.0.0.1` (this computer only) or `0.0.0.0`
    /// (every network of the computer), or one address of the computer.
    pub bind: String,
    pub port: u16,
    pub tls: TlsMode,
    /// Own certificate and key (PEM), with `tls = "files"`.
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    /// Only these networks may connect, e.g. `192.168.1.0/24`. Empty: any.
    /// The computer itself may always connect.
    pub allowed_networks: Vec<String>,
    /// Switched off by an update because its HTTPS with a self-signed
    /// certificate is no longer offered; shown until it is switched on again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub off_after_update: bool,
    /// Reverse proxies in front (addresses or networks). Requests from them
    /// name the real client and the scheme in `X-Forwarded-For`,
    /// `X-Forwarded-Proto` and `X-Forwarded-Host`.
    pub trusted_proxies: Vec<String>,
    /// Signed out after this many minutes without a request.
    pub session_minutes: u32,
    /// Read from older files: everybody needs a second factor. Moved to
    /// `mfa = "everyone"` when the configuration is loaded.
    #[serde(skip_serializing)]
    pub require_two_factor: bool,
    /// Who needs a second factor (2FA) after the password.
    pub mfa: crate::web::access::MfaPolicy,
    /// Second factors users may use: an authenticator app (TOTP) …
    pub mfa_app: bool,
    /// … and codes by e-mail.
    pub mfa_email: bool,
    /// Where administrators may work from.
    pub admin_access: crate::web::access::AdminAccess,
    /// With `admin_access = "networks"`: those networks, e.g. `192.168.1.0/24`.
    pub admin_networks: Vec<String>,
    /// An address with this many wrong sign-ins within 24 hours is blocked
    /// (0: never). This computer is never blocked.
    pub auto_block_after: u32,
    /// Countries that may connect.
    pub geo: crate::web::access::GeoSettings,
    /// After this many wrong sign-ins in a row, a user or address waits …
    pub lockout_attempts: u32,
    /// … this many minutes.
    pub lockout_minutes: u32,
    /// Shorter passwords are accepted with a note (a recommendation, not a rule).
    #[serde(alias = "min_password_length")]
    pub recommended_password_length: u32,
    /// Sign-in with LDAP / Active Directory, besides the users kept here.
    pub ldap: crate::web::ldap::LdapSettings,
    /// E-mail notification channel (by name) that sends sign-in codes.
    /// Empty: the first switched-on e-mail channel.
    pub email_channel: String,
}

/// Files written before the version field existed.
fn web_settings_v0() -> u32 {
    0
}

/// The current version of the web settings.
pub const WEB_SETTINGS_VERSION: u32 = 2;

impl Default for WebSettings {
    fn default() -> Self {
        Self {
            version: WEB_SETTINGS_VERSION,
            enabled: false,
            bind: "0.0.0.0".into(),
            port: 8686,
            tls: TlsMode::Off,
            cert_file: PathBuf::new(),
            key_file: PathBuf::new(),
            allowed_networks: Vec::new(),
            trusted_proxies: Vec::new(),
            off_after_update: false,
            session_minutes: 30,
            require_two_factor: false,
            mfa: crate::web::access::MfaPolicy::Optional,
            mfa_app: true,
            mfa_email: true,
            admin_access: crate::web::access::AdminAccess::ThisComputer,
            admin_networks: Vec::new(),
            auto_block_after: 5,
            geo: crate::web::access::GeoSettings::default(),
            lockout_attempts: 5,
            lockout_minutes: 15,
            recommended_password_length: 12,
            ldap: crate::web::ldap::LdapSettings::default(),
            email_channel: String::new(),
        }
    }
}

impl WebSettings {
    /// Whether only this computer can connect.
    pub fn local_only(&self) -> bool {
        self.bind
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
            || self.bind.eq_ignore_ascii_case("localhost")
    }

    /// Whether AeternaVault itself speaks HTTPS (with own certificate
    /// files). Otherwise plain HTTP, with HTTPS from a reverse proxy.
    pub fn uses_tls(&self) -> bool {
        self.tls == TlsMode::Files
    }

    fn scheme(&self) -> &'static str {
        if self.uses_tls() { "https" } else { "http" }
    }

    /// The address on this computer itself.
    pub fn local_url(&self) -> String {
        format!("{}://localhost:{}/", self.scheme(), self.port)
    }

    /// The address other devices in the network use: the computer's
    /// network address (`None` while only this computer can connect).
    pub fn network_url(&self) -> Option<String> {
        if self.local_only() {
            return None;
        }
        let host = if self.bind == "0.0.0.0" || self.bind == "::" {
            crate::web::tls::primary_address()
                .map(|ip| match ip {
                    std::net::IpAddr::V6(v6) => format!("[{v6}]"),
                    v4 => v4.to_string(),
                })
                .unwrap_or_else(|| crate::platform::computer_name().to_lowercase())
        } else {
            self.bind.clone()
        };
        Some(format!("{}://{host}:{}/", self.scheme(), self.port))
    }

    /// The address to show: the network one when other devices can connect.
    pub fn url(&self) -> String {
        self.network_url().unwrap_or_else(|| self.local_url())
    }
}

/// HTTPS for the web interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum TlsMode {
    /// Plain HTTP; HTTPS comes from a reverse proxy in front, if wanted.
    #[default]
    Off,
    /// HTTPS with `cert_file` and `key_file` (own PKI, Let's Encrypt).
    Files,
    /// Read from older files (self-signed certificates); becomes `off`.
    #[value(skip)]
    Auto,
    /// Read from older files; becomes `off`.
    #[value(skip)]
    SelfSigned,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub language: LanguageSetting,
    pub appearance: Appearance,
    /// Size of the interface in percent, on top of the Windows display scaling.
    pub interface_scale: u16,
    pub destination: PathBuf,
    pub mode: BackupMode,
    /// Exclude patterns (glob syntax) applied to file and folder names and to
    /// paths relative to the source, case-insensitive.
    pub exclude: Vec<String>,
    pub encryption: Encryption,
    pub retention: Retention,
    pub background: Background,
    pub advanced: Advanced,
    pub updates: Updates,
    pub notifications: crate::notify::Notifications,
    /// The web interface (off unless switched on).
    pub web: WebSettings,
    /// Which optional parts of the program are shown and used.
    pub features: Features,
    /// What is written to the logs.
    pub logging: LoggingSettings,
    /// Name for the next backup (set from a job, not saved).
    #[serde(skip)]
    pub backup_label: Option<String>,
    /// Id of the job the next backup belongs to (set from a job, not saved).
    #[serde(skip)]
    pub backup_job: Option<String>,
    pub fonts: Fonts,
    #[serde(
        rename = "schedule",
        deserialize_with = "schedules_compat",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub schedules: Vec<Schedule>,
    #[serde(rename = "source")]
    pub sources: Vec<Source>,
    /// Read from older files only (see [`Config::take_legacy_apps`]).
    #[serde(rename = "application", skip_serializing)]
    pub legacy_apps: Vec<AppChoice>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            language: LanguageSetting::Auto,
            appearance: Appearance::System,
            interface_scale: 100,
            destination: PathBuf::new(),
            mode: BackupMode::Incremental,
            exclude: default_excludes(),
            encryption: Encryption::default(),
            retention: Retention::default(),
            background: Background::default(),
            advanced: Advanced::default(),
            updates: Updates::default(),
            notifications: crate::notify::Notifications::default(),
            web: WebSettings::default(),
            features: Features::default(),
            logging: LoggingSettings::default(),
            backup_label: None,
            backup_job: None,
            fonts: Fonts::default(),
            schedules: Vec::new(),
            sources: Vec::new(),
            legacy_apps: Vec::new(),
        }
    }
}

/// Whether the personal folders of a new configuration are switched on. Debug
/// and test builds only list them, so a trial run never copies real files by
/// itself; a fake profile (`AETERNAVAULT_PROFILE_ROOT`) or
/// `AETERNAVAULT_REAL_SOURCES=1` says it is meant.
fn back_up_by_default() -> bool {
    let set = |name: &str| std::env::var_os(name).is_some_and(|value| !value.is_empty());
    !cfg!(any(debug_assertions, test))
        || set("AETERNAVAULT_PROFILE_ROOT")
        || std::env::var_os("AETERNAVAULT_REAL_SOURCES").is_some_and(|value| value == "1")
}

pub fn default_excludes() -> Vec<String> {
    [
        "Thumbs.db",
        "desktop.ini",
        "~$*",
        "*.tmp",
        "*.aeterna-partial",
        "$RECYCLE.BIN",
        "System Volume Information",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

impl Config {
    /// Sensible defaults for a first start: the user's personal folders and a
    /// destination on the roomiest drive other than the system drive.
    pub fn first_run() -> Self {
        let mut config = Self {
            destination: platform::default_destination(),
            // A new installation starts lean: optional parts are switched on
            // in the settings when wanted.
            features: Features {
                notifications: Some(false),
                applications: Some(false),
                web: Some(false),
                jobs: Some(true),
                drive_health: Some(false),
            },
            ..Self::default()
        };

        // Source names are written once, in the language of the system.
        let lang = crate::i18n::Lang::resolve(LanguageSetting::Auto);
        let de = lang == crate::i18n::Lang::De;

        // Known folders are resolved by the system, so redirected folders (for
        // example Documents moved to OneDrive) are found correctly.
        let known = platform::known_paths::KnownPaths::current();
        let candidates: [(&str, &str, &str, bool); 6] = [
            ("DESKTOP", "Desktop", "Desktop", true),
            ("DOCUMENTS", "Documents", "Dokumente", true),
            ("PICTURES", "Pictures", "Bilder", true),
            ("MUSIC", "Music", "Musik", false),
            ("VIDEOS", "Videos", "Videos", false),
            ("DOWNLOADS", "Downloads", "Downloads", false),
        ];
        for (token, en, de_name, enabled) in candidates {
            if let Some(path) = known.get(token).filter(|p| p.is_dir()) {
                let name = if de { de_name } else { en };
                config
                    .sources
                    .push(Source::new(name, path, enabled && back_up_by_default()));
            }
        }
        config
    }

    /// Fills in what older or hand-edited files may lack (schedule ids), and
    /// moves settings that used to belong to single schedules.
    pub fn normalize(&mut self) {
        if std::mem::take(&mut self.web.require_two_factor) {
            self.web.mfa = crate::web::access::MfaPolicy::Everyone;
        }
        if self.web.version < 1 {
            // 0.15: administration only from this computer, addresses
            // blocked after 5 wrong sign-ins. Where it listens stays as it
            // was: an update never opens the interface to the network.
            let web = &mut self.web;
            if web.auto_block_after == 20 {
                web.auto_block_after = 5;
            }
            if web.admin_access == crate::web::access::AdminAccess::Anywhere {
                web.admin_access = crate::web::access::AdminAccess::ThisComputer;
            }
        }
        if self.web.version < 2 {
            // 0.16: plain HTTP in the local network like home-server
            // software; HTTPS from a reverse proxy or own certificate files,
            // no self-signed ones. An interface that used one for HTTPS is
            // switched off rather than silently moved to HTTP; switching it
            // on again is a decision of its own.
            let web = &mut self.web;
            if matches!(web.tls, TlsMode::Auto | TlsMode::SelfSigned) {
                let had_https = !web.local_only() || web.tls == TlsMode::SelfSigned;
                web.tls = TlsMode::Off;
                if had_https && web.enabled {
                    web.enabled = false;
                    web.off_after_update = true;
                }
            }
        }
        self.web.version = WEB_SETTINGS_VERSION;
        let mut seen = std::collections::HashSet::new();
        for schedule in &mut self.schedules {
            if std::mem::take(&mut schedule.only_on_ac_power) {
                self.background.only_on_ac_power = true;
            }
            if schedule.id.trim().is_empty() || !seen.insert(schedule.id.clone()) {
                schedule.id = Schedule::new_id();
                seen.insert(schedule.id.clone());
            }
        }
    }

    pub fn any_schedule_enabled(&self) -> bool {
        self.schedules.iter().any(|s| s.enabled)
    }

    /// The configuration as one schedule sees it: only its folders.
    pub fn for_schedule(&self, schedule: &Schedule) -> Config {
        let mut config = self.clone();
        config.destination = schedule.effective_destination(&self.destination).to_owned();
        let name = schedule.name.trim();
        config.backup_label = (!name.is_empty()).then(|| name.to_string());
        config.backup_job = Some(schedule.id.clone());
        if !schedule.all_folders {
            for source in &mut config.sources {
                source.enabled = source.enabled
                    && schedule
                        .folders
                        .iter()
                        .any(|f| crate::engine::paths_equal(f, &source.path));
            }
        }
        config
    }

    /// `interface_scale` as egui zoom factor, limited to sensible values.
    pub fn zoom_factor(&self) -> f32 {
        f32::from(self.interface_scale.clamp(75, 200)) / 100.0
    }

    /// Applications chosen in AeternaVault 0.4 and older become folders once:
    /// the application's folders that exist here are added (with the catalog's
    /// exclusions). Returns the names of the added folders.
    pub fn take_legacy_apps(
        &mut self,
        catalog: &platform::apps::Catalog,
        known: &platform::known_paths::KnownPaths,
        lang: crate::i18n::Lang,
    ) -> Vec<String> {
        let mut added = Vec::new();
        for choice in std::mem::take(&mut self.legacy_apps) {
            let Some(app) = catalog.get(&choice.id).filter(|_| choice.enabled) else {
                continue;
            };
            for folder in app.present_folders(known) {
                if self.has_source_path(&folder) {
                    continue;
                }
                let mut source = Source::new(app.display_name(lang), folder, true);
                source.exclude = app.exclude.clone();
                added.push(source.name.clone());
                self.sources.push(source);
            }
        }
        added
    }

    pub fn enabled_sources(&self) -> impl Iterator<Item = &Source> {
        self.sources.iter().filter(|s| s.enabled)
    }

    pub fn has_source_path(&self, path: &Path) -> bool {
        self.sources
            .iter()
            .any(|s| crate::engine::paths_equal(&s.path, path))
    }

    pub fn to_toml(&self) -> Result<String, toml::ser::Error> {
        let body = toml::to_string_pretty(self)?;
        Ok(format!("{CONFIG_HEADER}\n{body}"))
    }

    /// Saves the settings and notes the changed fields in the audit log, as
    /// changed by this process (window or command line).
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        self.save_as(path, crate::audit::Record::local("settings-changed"))
    }

    /// Saves the settings; `record` says who changed them (see [`crate::audit`]).
    pub fn save_as(&self, path: &Path, record: crate::audit::Record) -> std::io::Result<()> {
        let before = std::fs::read_to_string(path)
            .ok()
            .and_then(|text| toml::from_str::<Config>(text.trim_start_matches('\u{feff}')).ok())
            .map(|mut config| {
                config.normalize();
                config
            });
        self.write(path)?;
        // Switching the audit of settings off is itself always recorded.
        let audit = self.logging.audit_settings
            || before.as_ref().is_some_and(|b| b.logging.audit_settings);
        if let Some(before) = before.filter(|_| audit) {
            let changes = crate::audit::config_changes(&before, self);
            if !changes.is_empty() {
                crate::audit::record(path, record.details(changes));
            }
        }
        Ok(())
    }

    fn write(&self, path: &Path) -> std::io::Result<()> {
        let text = self.to_toml().map_err(std::io::Error::other)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // Write to a temporary file first so a crash never leaves a half-written
        // config. It holds passwords and tokens of notification channels, so on
        // Linux only the owner may read it (Windows: the profile is per user).
        let tmp = path.with_extension("toml.tmp");
        {
            use std::io::Write;
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            let mut file = options.open(&tmp)?;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        }
        std::fs::rename(&tmp, path)
    }
}

const CONFIG_HEADER: &str = "\
# AeternaVault configuration
#
# This file can be edited by hand. Changes are picked up when AeternaVault
# starts, or via Settings -> Reload configuration.
#
# language    = \"auto\" | \"en\" | \"de\"
# appearance  = \"system\" | \"dark\" | \"black\" | \"light\"
# mode        = \"incremental\" | \"full\"
# exclude     = glob patterns, matched case-insensitively against names and relative paths
#
# Each [[source]] block is one folder to back up:
#   [[source]]
#   name = \"Documents\"
#   path = 'C:\\Users\\you\\Documents'
#   enabled = true
#   exclude = [\"*.bak\"]          # optional patterns
#   exclude_paths = [\"Old stuff\"] # optional: sub-folders or files left out
#   include_paths = []             # optional: with exclude_paths = [\".\"], only these
#
# Each [[schedule]] block is one automatic backup:
#   [[schedule]]
#   frequency = \"daily\"            # daily | weekly | hourly | at-start
#   time = \"20:00\"
#   weekday = \"sunday\"             # for weekly
#   every_hours = 4                # for hourly
#   all_folders = false            # optional: only the folders listed below
#   folders = ['C:\\Users\\you\\Documents']
";

/// Outcome of loading the configuration, used to show a quiet notice in the UI.
#[derive(Debug, Clone)]
pub enum ConfigNotice {
    Created,
    Invalid { kept_copy: PathBuf, message: String },
    NotSaved { message: String },
}

#[derive(Clone)]
pub struct Loaded {
    pub config: Config,
    pub notice: Option<ConfigNotice>,
}

pub fn load_or_create(paths: &AppPaths) -> Loaded {
    let path = &paths.config_file;
    match std::fs::read_to_string(path) {
        // Older Notepad versions save UTF-8 with a byte order mark.
        Ok(text) => match toml::from_str::<Config>(text.trim_start_matches('\u{feff}')) {
            Ok(mut config) => {
                config.normalize();
                Loaded {
                    config,
                    notice: None,
                }
            }
            Err(err) => {
                // Never overwrite a file the user may have edited: keep a copy.
                let kept_copy = path.with_extension("invalid.toml");
                let _ = std::fs::copy(path, &kept_copy);
                tracing::warn!("configuration could not be parsed, using defaults: {err}");
                Loaded {
                    config: Config::first_run(),
                    notice: Some(ConfigNotice::Invalid {
                        kept_copy,
                        message: err.message().to_string(),
                    }),
                }
            }
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let config = Config::first_run();
            let notice = match config.save(path) {
                Ok(()) => ConfigNotice::Created,
                Err(err) => ConfigNotice::NotSaved {
                    message: err.to_string(),
                },
            };
            tracing::info!("created configuration at {}", path.display());
            Loaded {
                config,
                notice: Some(notice),
            }
        }
        Err(err) => {
            tracing::warn!("configuration could not be read: {err}");
            Loaded {
                config: Config::first_run(),
                notice: Some(ConfigNotice::NotSaved {
                    message: err.to_string(),
                }),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_toml() {
        let config = Config {
            destination: PathBuf::from(r"D:\AeternaVault\Backups"),
            sources: vec![Source::new("Documents", r"C:\Users\a\Documents", true)],
            ..Config::default()
        };
        let text = config.to_toml().unwrap();
        let parsed: Config = toml::from_str(&text).unwrap();
        assert_eq!(parsed, config);
    }

    #[test]
    fn older_web_settings_move_to_the_new_defaults_once() {
        use crate::web::access::AdminAccess;
        let old = "[web]\nbind = \"127.0.0.1\"\nauto_block_after = 20\nadmin_access = \"anywhere\"\nrequire_two_factor = true\n";
        let mut config: Config = toml::from_str(old).unwrap();
        assert_eq!(config.web.version, 0);
        config.normalize();
        assert_eq!(
            config.web.bind, "127.0.0.1",
            "an update never opens it to the network"
        );
        assert_eq!(config.web.auto_block_after, 5);
        assert_eq!(config.web.admin_access, AdminAccess::ThisComputer);
        assert_eq!(config.web.mfa, crate::web::access::MfaPolicy::Everyone);
        assert_eq!(config.web.version, WEB_SETTINGS_VERSION);

        // Chosen afterwards (e.g. `web set --bind`), it stays.
        config.web.bind = "127.0.0.1".into();
        config.web.admin_access = AdminAccess::Anywhere;
        let mut again: Config = toml::from_str(&config.to_toml().unwrap()).unwrap();
        again.normalize();
        assert_eq!(again.web.bind, "127.0.0.1");
        assert_eq!(again.web.admin_access, AdminAccess::Anywhere);

        let fresh = WebSettings::default();
        assert_eq!(fresh.bind, "0.0.0.0");
        assert!(
            !fresh.uses_tls(),
            "plain HTTP; HTTPS from a proxy or own files"
        );
        assert_eq!(fresh.local_url(), "http://localhost:8686/");
        assert!(fresh.network_url().unwrap().starts_with("http://"));

        // Self-signed certificates of 0.14 and 0.15 are not used any more:
        // an interface that used one is switched off, not moved to HTTP.
        let mut v1: Config =
            toml::from_str("[web]\nversion = 1\nenabled = true\ntls = \"self-signed\"\n").unwrap();
        v1.normalize();
        assert_eq!(v1.web.tls, TlsMode::Off);
        assert!(!v1.web.enabled && v1.web.off_after_update);
        let mut auto: Config = toml::from_str(
            "[web]\nversion = 1\nenabled = true\nbind = \"0.0.0.0\"\ntls = \"auto\"\n",
        )
        .unwrap();
        auto.normalize();
        assert!(!auto.web.enabled, "auto meant HTTPS in the network");
        let mut local: Config = toml::from_str(
            "[web]\nversion = 1\nenabled = true\nbind = \"127.0.0.1\"\ntls = \"auto\"\n",
        )
        .unwrap();
        local.normalize();
        assert!(
            local.web.enabled,
            "plain HTTP on this computer stays as it was"
        );
        let mut own: Config = toml::from_str("[web]\nversion = 1\ntls = \"files\"\n").unwrap();
        own.normalize();
        assert_eq!(own.web.tls, TlsMode::Files);
    }

    #[test]
    fn schedules_roundtrip_and_old_single_schedule_is_read() {
        let mut config = Config {
            sources: vec![Source::new("Documents", r"C:\Users\a\Documents", true)],
            schedules: vec![
                Schedule::default(),
                Schedule {
                    frequency: Frequency::Hourly,
                    all_folders: false,
                    folders: vec![PathBuf::from(r"C:\Users\a\Documents")],
                    ..Schedule::default()
                },
            ],
            ..Config::default()
        };
        config.normalize();
        assert_ne!(config.schedules[0].id, config.schedules[1].id);
        let text = config.to_toml().unwrap();
        let parsed: Config = toml::from_str(&text).unwrap();
        assert_eq!(parsed, config);

        // AeternaVault 0.2 wrote one [schedule] table.
        let old = "[schedule]\nenabled = true\nfrequency = \"at-logon\"\ntime = \"08:00\"\n";
        let mut parsed: Config = toml::from_str(old).unwrap();
        parsed.normalize();
        assert_eq!(parsed.schedules.len(), 1);
        assert_eq!(parsed.schedules[0].frequency, Frequency::AtStart);
        assert!(!parsed.schedules[0].id.is_empty());
        let off = "[schedule]\nenabled = false\n";
        assert!(toml::from_str::<Config>(off).unwrap().schedules.is_empty());

        // A schedule for one folder leaves the other folders out.
        let mut two = config.clone();
        two.sources
            .push(Source::new("Music", r"C:\Users\a\Music", true));
        let narrowed = two.for_schedule(&config.schedules[1]);
        assert!(narrowed.sources[0].enabled);
        assert!(!narrowed.sources[1].enabled);
    }

    #[test]
    fn applications_of_older_versions_become_folders() {
        let tmp = tempfile::tempdir().unwrap();
        let known = crate::platform::known_paths::KnownPaths {
            values: vec![
                ("APPDATA".into(), tmp.path().to_path_buf()),
                ("HOME".into(), tmp.path().to_path_buf()),
            ],
        };
        let firefox = if cfg!(windows) {
            tmp.path().join("Mozilla").join("Firefox")
        } else {
            tmp.path().join(".mozilla").join("firefox")
        };
        std::fs::create_dir_all(&firefox).unwrap();
        let mut config: Config =
            toml::from_str("[[application]]\nid = \"firefox\"\n[[application]]\nid = \"7zip\"\n")
                .unwrap();
        let added = config.take_legacy_apps(
            &crate::platform::apps::Catalog::builtin(),
            &known,
            crate::i18n::Lang::En,
        );
        assert_eq!(added, vec!["Firefox".to_string()]);
        assert!(config.has_source_path(&firefox));
        assert!(!config.sources[0].exclude.is_empty());
        assert!(!config.to_toml().unwrap().contains("application"));
    }

    #[test]
    fn partial_file_uses_defaults() {
        let parsed: Config = toml::from_str("language = \"de\"").unwrap();
        assert_eq!(parsed.language, LanguageSetting::De);
        assert_eq!(parsed.mode, BackupMode::Incremental);
        assert!(parsed.advanced.verify_on_restore);
    }
}
