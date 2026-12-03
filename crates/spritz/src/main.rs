use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use spritz::catalog::{
    detect_local_jails, find_curated_jail, render_starter_config, CURATED_JAILS,
};
use spritz::config::{
    parse_duration_nonzero, validate_comment_safe, Config, LogFormat, LogSourceKind,
    DEFAULT_NFT_BIN, DEFAULT_NFT_TABLE,
};
use spritz::daemon::run_daemon;
use spritz::ip::{IgnoreList, IpKey};
use spritz::matcher::{lint_fail_regexes, JailMatcher};
use spritz::nft::{format_prometheus_metrics, NftClient};
use spritz::source::{LineChunker, READ_BUF_BYTES};

const DEFAULT_CONFIG_PATH: &str = "/etc/spritz/spritz.toml";
const DEFAULT_JAILS_DIR: &str = "/etc/spritz/jails.d";

const VERSION: &str = match option_env!("SPRITZ_VERSION") {
    Some(v) => {
        if v.is_empty() {
            env!("CARGO_PKG_VERSION")
        } else {
            v
        }
    }
    None => env!("CARGO_PKG_VERSION"),
};

#[derive(Debug, Parser)]
#[command(
    name = "spritz",
    version = VERSION,
    about = "Lightweight Fail2Ban replacement offloading ban expiration to Linux nftables timeout sets",
    after_long_help = "Examples:\n  spritz check -c /etc/spritz/spritz.toml --strict\n  spritz test -c /etc/spritz/spritz.toml /var/log/auth.log\n  spritz run -c /etc/spritz/spritz.toml --dry-run\n  spritz status --json\n  spritz status --prometheus\n  spritz ban 203.0.113.42 -t 1h -r manual\n  spritz unban 203.0.113.42\n\nRun `spritz help <COMMAND>` for detailed options of any subcommand."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run the spritz daemon watching configured log files and systemd units
    Run {
        /// Path to TOML configuration file
        #[arg(short, long, default_value = DEFAULT_CONFIG_PATH)]
        config: PathBuf,
        /// Log intended nftables rules and bans without modifying the kernel firewall
        #[arg(long)]
        dry_run: bool,
        /// Override daemon log output format (text or json)
        #[arg(long, value_enum)]
        log_format: Option<LogFormat>,
    },
    /// Show active bans, remaining kernel TTLs, and dropped packet counters from nftables
    Status {
        /// Optional config file to inherit nft_table and nft_bin from
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Override nftables table name
        #[arg(long)]
        table: Option<String>,
        /// Override path to nft binary
        #[arg(long)]
        nft_bin: Option<PathBuf>,
        /// Emit machine-readable JSON output
        #[arg(long, conflicts_with = "prometheus")]
        json: bool,
        /// Emit Prometheus text exposition metrics (for node_exporter textfile collector)
        #[arg(long, conflicts_with = "json")]
        prometheus: bool,
    },
    /// Manually ban an IPv4 address/prefix (/32, /24) or IPv6 prefix (/64, /48) in nftables
    Ban {
        /// IPv4 address (/32, /24) or IPv6 address/prefix (/64, /48)
        ip: String,
        /// Ban duration (e.g. 10m, 1h, 24h)
        #[arg(short, long, default_value = "1h")]
        timeout: String,
        /// Reason stored in the nftables element comment
        #[arg(short, long, default_value = "manual")]
        reason: String,
        /// Optional config file to inherit nft_table, nft_bin, and ignore_ips from
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Override nftables table name
        #[arg(long)]
        table: Option<String>,
        /// Override path to nft binary
        #[arg(long)]
        nft_bin: Option<PathBuf>,
        /// Allow banning even if the IP matches ignore_ips (kernel ignore set still applies)
        #[arg(long)]
        force: bool,
    },
    /// Manually remove an IPv4 address/prefix (/32, /24) or IPv6 prefix (/64, /48) from nftables
    Unban {
        /// IPv4 address (/32, /24) or IPv6 address/prefix (/64, /48)
        ip: String,
        /// Optional config file to inherit nft_table and nft_bin from
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Override nftables table name
        #[arg(long)]
        table: Option<String>,
        /// Override path to nft binary
        #[arg(long)]
        nft_bin: Option<PathBuf>,
    },
    /// Flush all currently banned IPs while keeping the nftables table and rules intact
    Flush {
        /// Optional config file to inherit nft_table and nft_bin from
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Override nftables table name
        #[arg(long)]
        table: Option<String>,
        /// Override path to nft binary
        #[arg(long)]
        nft_bin: Option<PathBuf>,
    },
    /// Remove the entire spritz nftables table from the kernel
    Teardown {
        /// Optional config file to inherit nft_table and nft_bin from
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Override nftables table name
        #[arg(long)]
        table: Option<String>,
        /// Override path to nft binary
        #[arg(long)]
        nft_bin: Option<PathBuf>,
    },
    /// Validate configuration, regexes, CIDRs, and external binaries without starting the daemon
    Check {
        /// Path to TOML configuration file
        #[arg(short, long, default_value = DEFAULT_CONFIG_PATH)]
        config: PathBuf,
        /// Also validate disabled jails (enabled = false)
        #[arg(long)]
        include_disabled: bool,
        /// Fail with non-zero exit code if advisory regex safety or binary warnings are found
        #[arg(long)]
        strict: bool,
    },
    /// Offline regex and config tester against a log file or stdin ('-')
    Test {
        /// Path to TOML configuration file
        #[arg(short, long, default_value = DEFAULT_CONFIG_PATH)]
        config: PathBuf,
        /// Only test a specific jail name
        #[arg(short, long)]
        jail: Option<String>,
        /// Include disabled jails (enabled = false) when testing
        #[arg(long)]
        include_disabled: bool,
        /// Fail with non-zero exit code if advisory regex safety warnings are found
        #[arg(long)]
        strict: bool,
        /// Print input lines that did not match any selected jail
        #[arg(long)]
        unmatched: bool,
        /// Path to log file, or '-' to read from stdin
        log_file: String,
    },
    /// Detect installed services and generate a starter spritz.toml + curated jails.d/ drop-ins
    Init {
        /// Output path for spritz.toml
        #[arg(short, long, default_value = DEFAULT_CONFIG_PATH)]
        config: PathBuf,
        /// Directory for curated jail drop-in files
        #[arg(long, default_value = DEFAULT_JAILS_DIR)]
        jails_dir: PathBuf,
        /// Print detected jails and intended file writes without modifying disk
        #[arg(long)]
        dry_run: bool,
        /// Overwrite existing spritz.toml and jail drop-in files
        #[arg(long)]
        force: bool,
    },
    /// Inspect, enable, or disable curated security-audited jail drop-in profiles
    Jail {
        #[command(subcommand)]
        action: JailAction,
    },
}

#[derive(Debug, Subcommand)]
enum JailAction {
    /// List all built-in curated jail profiles and whether each is enabled in jails_dir
    List {
        /// Optional config file to resolve jails_dir from
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Override jails.d drop-in directory
        #[arg(long)]
        jails_dir: Option<PathBuf>,
    },
    /// Print the full TOML definition of a curated jail profile
    Show {
        /// Curated jail name (see `spritz jail list`)
        name: String,
    },
    /// Materialize a curated jail profile as an explicit editable TOML file inside jails_dir
    Enable {
        /// Curated jail name (see `spritz jail list`)
        name: String,
        /// Optional config file to resolve jails_dir from
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Override jails.d drop-in directory
        #[arg(long)]
        jails_dir: Option<PathBuf>,
        /// Overwrite if the drop-in file already exists
        #[arg(long)]
        force: bool,
    },
    /// Remove a jail drop-in TOML file from jails_dir
    Disable {
        /// Jail name to remove from jails_dir
        name: String,
        /// Optional config file to resolve jails_dir from
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Override jails.d drop-in directory
        #[arg(long)]
        jails_dir: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match execute(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn resolve_nft_client(
    config_path: Option<&Path>,
    table_override: Option<&str>,
    nft_bin_override: Option<&Path>,
) -> Result<(NftClient, Option<Config>), String> {
    let loaded_cfg = match config_path {
        Some(p) => Some(Config::from_file(p)?),
        None => None,
    };

    let nft_table = table_override
        .map(String::from)
        .or_else(|| loaded_cfg.as_ref().map(|c| c.nft_table.clone()))
        .unwrap_or_else(|| DEFAULT_NFT_TABLE.to_string());

    let nft_bin = nft_bin_override
        .map(PathBuf::from)
        .or_else(|| loaded_cfg.as_ref().map(|c| c.nft_bin.clone()))
        .unwrap_or_else(|| PathBuf::from(DEFAULT_NFT_BIN));

    let client = NftClient::new(nft_bin, nft_table, false)?;
    Ok((client, loaded_cfg))
}

fn execute(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Run {
            config,
            dry_run,
            log_format,
        } => {
            let cfg = Config::from_file(&config)?;
            run_daemon(&config, &cfg, dry_run, log_format)
        }
        Commands::Status {
            config,
            table,
            nft_bin,
            json,
            prometheus,
        } => {
            let (client, _) =
                resolve_nft_client(config.as_deref(), table.as_deref(), nft_bin.as_deref())?;
            let status = client.status()?;
            if json {
                let out = serde_json::to_string_pretty(&status)
                    .map_err(|e| format!("failed to serialize status JSON: {e}"))?;
                println!("{out}");
                return Ok(());
            }
            if prometheus {
                print!("{}", format_prometheus_metrics(&status));
                return Ok(());
            }

            if !status.exists {
                println!(
                    "Table 'inet {}' does not exist in nftables (no active bans).",
                    status.table
                );
                return Ok(());
            }

            println!("Table: inet {}", status.table);
            println!(
                "Ignored CIDRs: {} IPv4, {} IPv6",
                status.ignore_v4.len(),
                status.ignore_v6.len()
            );
            println!(
                "Total dropped: {} IPv4 pkts ({} B), {} IPv6 pkts ({} B)",
                status.total_dropped_packets_v4,
                status.total_dropped_bytes_v4,
                status.total_dropped_packets_v6,
                status.total_dropped_bytes_v6
            );
            if status.feed_v4_count > 0
                || status.feed_v6_count > 0
                || status.feed_dropped_packets_v4 > 0
                || status.feed_dropped_packets_v6 > 0
            {
                println!(
                    "Feed CIDRs: {} IPv4, {} IPv6 (dropped: {} IPv4 pkts / {} B, {} IPv6 pkts / {} B)",
                    status.feed_v4_count,
                    status.feed_v6_count,
                    status.feed_dropped_packets_v4,
                    status.feed_dropped_bytes_v4,
                    status.feed_dropped_packets_v6,
                    status.feed_dropped_bytes_v6
                );
            }
            println!("Active bans: {}", status.bans.len());
            if !status.bans.is_empty() {
                println!(
                    "{:<38} {:<16} {:<12} {:<12}",
                    "IP / PREFIX", "REASON", "EXPIRES", "TIMEOUT"
                );
                for b in &status.bans {
                    let expires = b
                        .expires_secs
                        .map(format_secs)
                        .unwrap_or_else(|| "-".into());
                    let timeout = b
                        .timeout_secs
                        .map(format_secs)
                        .unwrap_or_else(|| "-".into());
                    let reason = b.comment.as_deref().unwrap_or("-");
                    println!(
                        "{:<38} {:<16} {:<12} {:<12}",
                        b.ip, reason, expires, timeout
                    );
                }
            }
            Ok(())
        }
        Commands::Ban {
            ip,
            timeout,
            reason,
            config,
            table,
            nft_bin,
            force,
        } => {
            validate_comment_safe(&reason, "reason")?;
            let duration = parse_duration_nonzero(&timeout, "timeout")?;
            let key = IpKey::parse_user_input(&ip)?;
            if key.is_unbannable_special() {
                return Err(format!(
                    "refusing to ban special/non-routable address '{key}'"
                ));
            }
            let (client, cfg) =
                resolve_nft_client(config.as_deref(), table.as_deref(), nft_bin.as_deref())?;

            if !force {
                let default_ignores;
                let ignores = match &cfg {
                    Some(c) => &c.global_ignores,
                    None => {
                        default_ignores = IgnoreList::from_options(&[], true, true)?;
                        &default_ignores
                    }
                };
                if ignores.contains_key(key) {
                    return Err(format!(
                        "refusing to ban ignored address '{key}' (pass --force to override userspace check)"
                    ));
                }
            }

            client.ban(key, duration, &reason)?;
            println!(
                "Banned {} in table 'inet {}' for {}s (reason: {})",
                key,
                client.table_name(),
                duration.as_secs(),
                reason
            );
            Ok(())
        }
        Commands::Unban {
            ip,
            config,
            table,
            nft_bin,
        } => {
            let key = IpKey::parse_user_input(&ip)?;
            let (client, _) =
                resolve_nft_client(config.as_deref(), table.as_deref(), nft_bin.as_deref())?;
            client.unban(key)?;
            println!("Unbanned {} from table 'inet {}'", key, client.table_name());
            Ok(())
        }
        Commands::Flush {
            config,
            table,
            nft_bin,
        } => {
            let (client, _) =
                resolve_nft_client(config.as_deref(), table.as_deref(), nft_bin.as_deref())?;
            client.flush()?;
            println!(
                "Flushed active bans in table 'inet {}'",
                client.table_name()
            );
            Ok(())
        }
        Commands::Teardown {
            config,
            table,
            nft_bin,
        } => {
            let (client, _) =
                resolve_nft_client(config.as_deref(), table.as_deref(), nft_bin.as_deref())?;
            client.teardown()?;
            println!("Removed table 'inet {}' from nftables", client.table_name());
            Ok(())
        }
        Commands::Check {
            config,
            include_disabled,
            strict,
        } => run_check(&config, include_disabled, strict),
        Commands::Test {
            config,
            jail,
            include_disabled,
            strict,
            unmatched,
            log_file,
        } => run_test(
            &config,
            jail.as_deref(),
            include_disabled,
            strict,
            unmatched,
            &log_file,
        ),
        Commands::Init {
            config,
            jails_dir,
            dry_run,
            force,
        } => run_init(&config, &jails_dir, dry_run, force),
        Commands::Jail { action } => run_jail_action(action),
    }
}

fn resolve_jails_dir(
    config: Option<&Path>,
    jails_dir_override: Option<&Path>,
) -> Result<PathBuf, String> {
    if let Some(dir) = jails_dir_override {
        return Ok(dir.to_path_buf());
    }
    if let Some(cfg_path) = config {
        let cfg = Config::from_file_with_options(cfg_path, true)?;
        if let Some(dir) = cfg.jails_dir {
            return Ok(dir);
        }
        return Err(format!(
            "config '{}' does not set global.jails_dir (pass --jails-dir or add jails_dir = \"{DEFAULT_JAILS_DIR}\")",
            cfg_path.display()
        ));
    }
    Ok(PathBuf::from(DEFAULT_JAILS_DIR))
}

/// Create `path` atomically:
/// - When `force == false`, uses `O_CREAT | O_EXCL` (`create_new(true)`) so existing files and
///   dangling symlinks are never overwritten or followed, returning `Ok(false)` on `AlreadyExists`.
/// - When `force == true`, writes to a sibling `create_new` temp file and atomically renames over
///   `path` so concurrent `SIGHUP` readers never see a truncated file.
fn write_file_safe(path: &Path, content: &str, force: bool) -> Result<bool, String> {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    if !force {
        match OpenOptions::new().write(true).create_new(true).open(path) {
            Ok(mut f) => {
                if let Err(e) = f.write_all(content.as_bytes()).and_then(|_| f.sync_all()) {
                    let _ = std::fs::remove_file(path);
                    return Err(format!("failed to write '{}': {e}", path.display()));
                }
                return Ok(true);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
            Err(e) => return Err(format!("failed to write '{}': {e}", path.display())),
        }
    }

    let pid = std::process::id();
    let mut tmp_path = None;
    let mut file = None;
    for _ in 0..64 {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut tmp_os = path.as_os_str().to_os_string();
        tmp_os.push(format!(".tmp.{pid}.{seq}"));
        let candidate = PathBuf::from(tmp_os);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(f) => {
                tmp_path = Some(candidate);
                file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "failed to create temp file '{}': {e}",
                    candidate.display()
                ));
            }
        }
    }
    let (tmp_path, mut file) = match (tmp_path, file) {
        (Some(p), Some(f)) => (p, f),
        _ => {
            return Err(format!(
                "failed to allocate unique temp file for '{}'",
                path.display()
            ));
        }
    };
    if let Err(e) = file
        .write_all(content.as_bytes())
        .and_then(|_| file.sync_all())
    {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("failed to write '{}': {e}", path.display()));
    }
    drop(file);
    std::fs::rename(&tmp_path, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        format!("failed to write '{}': {e}", path.display())
    })?;
    Ok(true)
}

fn run_init(
    config_path: &Path,
    jails_dir: &Path,
    dry_run: bool,
    force: bool,
) -> Result<(), String> {
    let detected = detect_local_jails();
    let starter = render_starter_config(jails_dir);

    if dry_run {
        println!(
            "[dry-run] Would write {} and {} jail drop-in(s) under {}:",
            config_path.display(),
            detected.len(),
            jails_dir.display()
        );
        for j in &detected {
            println!("  - {}.toml ({})", j.name, j.description);
        }
        return Ok(());
    }

    if let Some(parent) = config_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create '{}': {e}", parent.display()))?;
    }
    if !write_file_safe(config_path, &starter, force)? {
        return Err(format!(
            "config file '{}' already exists (pass --force to overwrite)",
            config_path.display()
        ));
    }
    std::fs::create_dir_all(jails_dir)
        .map_err(|e| format!("failed to create '{}': {e}", jails_dir.display()))?;

    let mut enabled_names = Vec::with_capacity(detected.len());
    for jail in &detected {
        let dest = jails_dir.join(format!("{}.toml", jail.name));
        if !write_file_safe(&dest, jail.toml, force)? {
            continue;
        }
        enabled_names.push(jail.name);
    }

    println!(
        "Initialized '{}' with jails_dir '{}' (enabled: {})",
        config_path.display(),
        jails_dir.display(),
        enabled_names.join(", ")
    );
    println!(
        "Next: run `spritz check -c {} --strict` to verify before enabling the service.",
        config_path.display()
    );
    Ok(())
}

fn run_jail_action(action: JailAction) -> Result<(), String> {
    match action {
        JailAction::List { config, jails_dir } => {
            let dir = resolve_jails_dir(config.as_deref(), jails_dir.as_deref())?;
            println!("{:<20} {:<10} DESCRIPTION", "JAIL", "STATUS");
            for j in CURATED_JAILS {
                let installed = dir.join(format!("{}.toml", j.name)).exists();
                let status = if installed { "enabled" } else { "available" };
                println!("{:<20} {:<10} {}", j.name, status, j.description);
            }
            Ok(())
        }
        JailAction::Show { name } => {
            let jail = find_curated_jail(&name).ok_or_else(|| {
                format!("unknown curated jail '{name}' (run `spritz jail list` to see available profiles)")
            })?;
            print!("{}", jail.toml);
            Ok(())
        }
        JailAction::Enable {
            name,
            config,
            jails_dir,
            force,
        } => {
            let jail = find_curated_jail(&name).ok_or_else(|| {
                format!("unknown curated jail '{name}' (run `spritz jail list` to see available profiles)")
            })?;
            let dir = resolve_jails_dir(config.as_deref(), jails_dir.as_deref())?;
            std::fs::create_dir_all(&dir)
                .map_err(|e| format!("failed to create '{}': {e}", dir.display()))?;
            let dest = dir.join(format!("{}.toml", jail.name));
            if !write_file_safe(&dest, jail.toml, force)? {
                return Err(format!(
                    "jail drop-in '{}' already exists (pass --force to overwrite)",
                    dest.display()
                ));
            }
            println!(
                "Enabled curated jail '{}' at '{}' (reload spritz with `systemctl reload spritz`)",
                jail.name,
                dest.display()
            );
            Ok(())
        }
        JailAction::Disable {
            name,
            config,
            jails_dir,
        } => {
            validate_comment_safe(&name, "jail name")?;
            if name.contains('/') || name.contains("..") {
                return Err(format!("invalid jail name '{name}'"));
            }
            let dir = resolve_jails_dir(config.as_deref(), jails_dir.as_deref())?;
            let dest = dir.join(format!("{name}.toml"));
            match std::fs::remove_file(&dest) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(format!("jail drop-in '{}' does not exist", dest.display()));
                }
                Err(e) => {
                    return Err(format!("failed to remove '{}': {e}", dest.display()));
                }
            }
            println!(
                "Disabled jail '{}' (removed '{}'; reload spritz to apply)",
                name,
                dest.display()
            );
            Ok(())
        }
    }
}

fn run_check(config_path: &Path, include_disabled: bool, strict: bool) -> Result<(), String> {
    let cfg = Config::from_file_with_options(config_path, include_disabled)?;
    if cfg.jails.is_empty() && cfg.feeds.is_empty() {
        return Err("no enabled jails or feeds found in configuration".into());
    }

    let mut warnings: Vec<String> = Vec::new();
    let mut uses_journald = false;

    for jail in &cfg.jails {
        JailMatcher::compile(&jail.fail_regexes, &jail.ignore_regexes, cfg.max_line_bytes)?;
        if let LogSourceKind::Journald {
            units,
            syslog_identifier,
            matches,
        } = &jail.source
        {
            uses_journald = true;
            if units.is_empty() && matches.is_empty() {
                if let Some(ident) = syslog_identifier {
                    warnings.push(format!(
                        "jail '{}' uses syslog_identifier '{}' without systemd_units or journald_matches — SYSLOG_IDENTIFIER is forgeable by unprivileged local users (add systemd_units or journald_matches to bind to a trusted unit/container)",
                        jail.name, ident
                    ));
                }
            }
        }
        for w in lint_fail_regexes(&jail.fail_regexes) {
            warnings.push(format!(
                "jail '{}' pattern '{}': {}",
                jail.name, w.pattern, w.message
            ));
        }
    }

    let now = std::time::SystemTime::now();
    for feed in &cfg.feeds {
        if !feed.path.exists() {
            warnings.push(format!(
                "feed '{}' file '{}' does not exist yet",
                feed.name,
                feed.path.display()
            ));
        } else if let Err(err) = spritz_proto::feed::load_feed_file(&feed.path, &feed.policy, now) {
            warnings.push(format!("feed '{}' validation failed: {err}", feed.name));
        }
    }

    if !cfg.nft_bin.exists() {
        warnings.push(format!(
            "configured nft_bin '{}' does not exist on this host",
            cfg.nft_bin.display()
        ));
    }
    if uses_journald && !cfg.journalctl_bin.exists() {
        warnings.push(format!(
            "configured journalctl_bin '{}' does not exist on this host",
            cfg.journalctl_bin.display()
        ));
    }

    for w in &warnings {
        eprintln!("warning: {w}");
    }

    println!(
        "Config OK: table=inet {} jails={} feeds={} ignored_v4={} ignored_v6={} warnings={}",
        cfg.nft_table,
        cfg.jails.len(),
        cfg.feeds.len(),
        cfg.global_ignores.v4_cidrs().len(),
        cfg.global_ignores.v6_cidrs().len(),
        warnings.len()
    );

    if strict && !warnings.is_empty() {
        return Err(format!(
            "config check failed under --strict with {} warning(s)",
            warnings.len()
        ));
    }
    Ok(())
}

fn run_test(
    config_path: &Path,
    jail_filter: Option<&str>,
    include_disabled: bool,
    strict: bool,
    show_unmatched: bool,
    log_file: &str,
) -> Result<(), String> {
    let cfg = Config::from_file_with_options(config_path, include_disabled)?;
    let selected: Vec<_> = cfg
        .jails
        .iter()
        .filter(|j| jail_filter.map(|f| f == j.name).unwrap_or(true))
        .collect();

    if selected.is_empty() {
        return Err(match jail_filter {
            Some(name) => format!("jail '{name}' not found or not enabled in config"),
            None => "no enabled jails found in config".into(),
        });
    }

    let mut matchers = Vec::with_capacity(selected.len());
    let mut warnings: Vec<String> = Vec::new();
    for j in &selected {
        let matcher = JailMatcher::compile(&j.fail_regexes, &j.ignore_regexes, cfg.max_line_bytes)?;
        let scratch = matcher.new_scratch();
        matchers.push((matcher, scratch));
        if let LogSourceKind::Journald {
            units,
            syslog_identifier: Some(ident),
            matches,
        } = &j.source
        {
            if units.is_empty() && matches.is_empty() {
                warnings.push(format!(
                    "jail '{}' uses syslog_identifier '{}' without systemd_units or journald_matches — SYSLOG_IDENTIFIER is forgeable by unprivileged local users (add systemd_units or journald_matches to bind to a trusted unit/container)",
                    j.name, ident
                ));
            }
        }
        for w in lint_fail_regexes(&j.fail_regexes) {
            warnings.push(format!(
                "jail '{}' pattern '{}': {}",
                j.name, w.pattern, w.message
            ));
        }
    }

    for w in &warnings {
        eprintln!("warning: {w}");
    }
    if strict && !warnings.is_empty() {
        return Err(format!(
            "regex safety check failed under --strict with {} warning(s)",
            warnings.len()
        ));
    }

    let mut reader: Box<dyn Read> = if log_file == "-" {
        Box::new(io::stdin())
    } else {
        let f = File::open(log_file)
            .map_err(|e| format!("failed to open log file '{log_file}': {e}"))?;
        Box::new(f)
    };

    let mut total_lines = 0usize;
    let mut unmatched_lines = 0usize;
    let mut matched_counts = vec![0usize; selected.len()];
    let mut ignored_counts = vec![0usize; selected.len()];
    let mut unique_ips: Vec<BTreeMap<IpKey, usize>> = vec![BTreeMap::new(); selected.len()];

    let mut chunk = vec![0u8; READ_BUF_BYTES];
    let mut chunker = LineChunker::default();
    {
        let stdout = io::stdout();
        let mut unmatched_out = show_unmatched.then(|| BufWriter::new(stdout.lock()));
        let mut process_batch = |batch: &str| {
            for line in batch.split('\n').filter(|s| !s.is_empty()) {
                total_lines += 1;
                let mut matched_any = false;
                for (idx, (jail, (matcher, scratch))) in
                    selected.iter().zip(&mut matchers).enumerate()
                {
                    if let Some(raw_ip) = matcher.match_line_with_scratch(line, scratch) {
                        matched_any = true;
                        let key = IpKey::from_ip(raw_ip);
                        if key.is_unbannable_special() || jail.ignore_ips.contains_key(key) {
                            ignored_counts[idx] += 1;
                        } else {
                            matched_counts[idx] += 1;
                            *unique_ips[idx].entry(key).or_insert(0) += 1;
                        }
                    }
                }
                if !matched_any {
                    unmatched_lines += 1;
                    if let Some(ref mut out) = unmatched_out {
                        if unmatched_lines == 1 {
                            let _ = writeln!(out, "Unmatched lines:");
                        }
                        let _ = writeln!(out, "  {}", sanitize_terminal_line(line));
                    }
                }
            }
        };

        let mut batch_buf = String::with_capacity(READ_BUF_BYTES);
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => {
                    batch_buf.clear();
                    if chunker.flush_partial_into(&mut batch_buf) {
                        process_batch(&batch_buf);
                    }
                    break;
                }
                Ok(n) => {
                    batch_buf.clear();
                    if chunker.push_bytes_into(&chunk[..n], &mut batch_buf) {
                        process_batch(&batch_buf);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("error reading input: {e}")),
            }
        }

        if let Some(ref mut out) = unmatched_out {
            if unmatched_lines > 0 {
                let _ = writeln!(out);
            }
            let _ = out.flush();
        }
    }

    if show_unmatched {
        println!("Config OK ({total_lines} lines scanned, {unmatched_lines} unmatched)");
    } else {
        println!("Config OK ({total_lines} lines scanned)");
    }
    for (idx, jail) in selected.iter().enumerate() {
        println!(
            "  jail={:<16} matches={:<6} ignored={:<6} unique_targets={}",
            jail.name,
            matched_counts[idx],
            ignored_counts[idx],
            unique_ips[idx].len()
        );
        let mut targets: Vec<(IpKey, usize)> =
            unique_ips[idx].iter().map(|(&k, &v)| (k, v)).collect();
        targets.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        for (key, hits) in targets.iter().take(10) {
            let unit = if *hits == 1 { "hit" } else { "hits" };
            if *hits >= jail.max_retries {
                println!("    -> {key} ({hits} {unit}, >= max_retries)");
            } else {
                println!("    -> {key} ({hits} {unit})");
            }
        }
        if targets.len() > 10 {
            println!("    -> ... (+{} more)", targets.len() - 10);
        }
    }
    Ok(())
}

/// Escape ASCII/Unicode control characters (including ANSI ESC `0x1B` and C1 controls)
/// before echoing untrusted log lines to an operator terminal.
fn sanitize_terminal_line(line: &str) -> Cow<'_, str> {
    if !line.chars().any(char::is_control) {
        return Cow::Borrowed(line);
    }
    let mut out = String::with_capacity(line.len());
    for c in line.chars() {
        if c.is_control() {
            for esc in c.escape_default() {
                out.push(esc);
            }
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

fn format_secs(secs: u64) -> String {
    if secs >= 86_400 {
        let days = secs / 86_400;
        let rem = secs % 86_400;
        if rem == 0 {
            format!("{days}d")
        } else {
            let hours = rem / 3600;
            let mins = (rem % 3600) / 60;
            let s = rem % 60;
            format!("{days}d{hours}h{mins}m{s}s")
        }
    } else if secs >= 3600 {
        format!("{}h{}m{}s", secs / 3600, (secs % 3600) / 60, secs % 60)
    } else if secs >= 60 {
        format!("{}m{}s", secs / 60, secs % 60)
    } else {
        format!("{secs}s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_terminal_control_sequences_in_unmatched_lines() {
        assert_eq!(
            sanitize_terminal_line("clean log line 123"),
            "clean log line 123"
        );
        assert!(matches!(
            sanitize_terminal_line("clean log line 123"),
            Cow::Borrowed(_)
        ));
        let sanitized = sanitize_terminal_line("bad \x1b[31mred\x1b]52;c;YQ==\x07\r\u{009b}2J");
        assert!(!sanitized.contains('\x1b'));
        assert!(!sanitized.contains('\x07'));
        assert!(!sanitized.contains('\r'));
        assert!(!sanitized.contains('\u{009b}'));
        assert!(sanitized.contains("\\u{1b}[31mred"));
    }

    #[test]
    fn formats_seconds_minutes_hours_and_days() {
        assert_eq!(format_secs(0), "0s");
        assert_eq!(format_secs(45), "45s");
        assert_eq!(format_secs(60), "1m0s");
        assert_eq!(format_secs(3661), "1h1m1s");
        assert_eq!(format_secs(86_400), "1d");
        assert_eq!(format_secs(2_592_000), "30d");
        assert_eq!(format_secs(2_591_119), "29d23h45m19s");
        assert_eq!(format_secs(90_061), "1d1h1m1s");
    }
}
