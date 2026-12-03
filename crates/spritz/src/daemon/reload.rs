use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::time::Instant;

use crate::config::{Config, LogFormat};
use crate::ip::IgnoreList;
use crate::nft::NftClient;
use crate::tracker::FailureTracker;

use super::writer::NftWriterHandle;
use super::{compile_jails_and_sources, CompiledJail, CompiledRuntime};

pub(super) struct ReloadPlan {
    pub(super) config: Config,
    pub(super) nft: NftClient,
    pub(super) log_format: LogFormat,
    pub(super) full_init: bool,
    pub(super) runtime: CompiledRuntime,
}

pub(super) fn prepare_reload(
    config_path: &Path,
    current_cfg: &Config,
    dry_run: bool,
    log_format_override: Option<LogFormat>,
) -> Result<ReloadPlan, String> {
    let new_cfg = Config::from_file(config_path)?;
    if new_cfg.nft_table != current_cfg.nft_table {
        return Err(format!(
            "cannot change global.nft_table on SIGHUP ('{}' -> '{}'); restart spritz instead",
            current_cfg.nft_table, new_cfg.nft_table
        ));
    }
    let runtime = compile_jails_and_sources(&new_cfg)?;
    let log_format = log_format_override.unwrap_or(new_cfg.log_format);
    let new_nft =
        NftClient::new(&new_cfg.nft_bin, &new_cfg.nft_table, dry_run)?.with_log_format(log_format);
    let full_init = new_cfg.ignore_interfaces != current_cfg.ignore_interfaces
        || new_cfg.has_block_feeds() != current_cfg.has_block_feeds();
    Ok(ReloadPlan {
        config: new_cfg,
        nft: new_nft,
        log_format,
        full_init,
        runtime,
    })
}

pub(super) fn carry_over_failure_trackers(
    old_jails: Vec<CompiledJail>,
    new_jails: &mut [CompiledJail],
    now: Instant,
) {
    let mut old_by_name: HashMap<String, FailureTracker> = old_jails
        .into_iter()
        .map(|j| (j.config.name, j.tracker))
        .collect();
    for jail in new_jails.iter_mut() {
        if let Some(mut prev) = old_by_name.remove(&jail.config.name) {
            prev.reconfigure(
                jail.config.find_time,
                jail.config.max_retries,
                jail.config.max_tracked_ips,
                now,
            );
            jail.tracker = prev;
        }
    }
}

pub(super) fn refresh_self_ignores(
    active_cfg: &mut Config,
    compiled_jails: &mut [CompiledJail],
    nft_writer: &NftWriterHandle,
    local_ips: &[IpAddr],
) -> Result<(), String> {
    let new_global = IgnoreList::from_options_with_local_ips(
        &active_cfg.raw_global_ignore_ips,
        active_cfg.ignore_defaults,
        local_ips,
    )?;
    nft_writer.refresh_ignores(new_global.clone())?;
    for jail in compiled_jails.iter_mut() {
        let mut updated = new_global.clone();
        if !jail.config.raw_ignore_ips.is_empty() {
            let extra = IgnoreList::from_strings(&jail.config.raw_ignore_ips, false)?;
            updated.extend_from(&extra);
        }
        jail.config.ignore_ips = updated;
    }
    active_cfg.global_ignores = new_global;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use crate::daemon::writer::build_writer_jails;
    use crate::ip::IpKey;

    #[test]
    fn reload_preserves_failure_and_escalation_trackers_for_surviving_jails() {
        let cfg_toml = r#"
[global]
ban_time = "60s"
ban_time_multiplier = 2.0
ban_time_max = "600s"
ban_time_decay = "3600s"
max_retries = 3

[jails.sshd]
log_path = "/tmp/sshd.log"
fail_regexes = ['from <HOST>$']
"#;
        let cfg = Config::from_toml_str(cfg_toml).unwrap();
        let mut rt1 = compile_jails_and_sources(&cfg).unwrap();
        let t0 = Instant::now();
        let ip = IpKey::V4("203.0.113.55".parse().unwrap());

        // Record 2 of 3 failures in rt1
        assert!(!rt1.jails[0].tracker.record_failure(ip, t0));
        assert!(!rt1.jails[0]
            .tracker
            .record_failure(ip, t0 + Duration::from_secs(1)));

        // Carry over FailureTracker into newly compiled runtime (simulating SIGHUP)
        let mut rt2 = compile_jails_and_sources(&cfg).unwrap();
        carry_over_failure_trackers(rt1.jails, &mut rt2.jails, t0 + Duration::from_secs(2));
        // 3rd failure immediately triggers ban because prior 2 hits survived reload
        assert!(rt2.jails[0]
            .tracker
            .record_failure(ip, t0 + Duration::from_secs(3)));

        // Carry over EscalationTracker into newly built writer jails (simulating SIGHUP)
        let mut empty = Vec::new();
        let mut w1 = build_writer_jails(rt1.writer_jails, &mut empty, t0);
        let (d1, s1) = w1[0].escalation.as_mut().unwrap().record_ban(ip, t0);
        assert_eq!((d1, s1), (Duration::from_secs(60), 1));

        let mut w2 = build_writer_jails(rt2.writer_jails, &mut w1, t0 + Duration::from_secs(5));
        let (d2, s2) = w2[0]
            .escalation
            .as_mut()
            .unwrap()
            .record_ban(ip, t0 + Duration::from_secs(10));
        assert_eq!((d2, s2), (Duration::from_secs(120), 2));
    }
}
