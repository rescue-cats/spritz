//! Curated, security-audited OSS jail catalog embedded in the `spritz` binary and
//! installed under `/usr/share/spritz/jails/`. Every entry is validated in CI for
//! strict anti-spoofing regex safety and zero ReDoS risk.

use std::path::Path;

#[derive(Debug, Clone, Copy)]
pub struct CuratedJail {
    pub name: &'static str,
    pub description: &'static str,
    pub detect_units: &'static [&'static str],
    pub detect_paths: &'static [&'static str],
    pub toml: &'static str,
}

pub const CURATED_JAILS: &[CuratedJail] = &[
    CuratedJail {
        name: "sshd",
        description: "OpenSSH brute-force & preauth scanner protection (journald)",
        detect_units: &["ssh.service", "sshd.service"],
        detect_paths: &[],
        toml: include_str!("../../../jails/sshd.toml"),
    },
    CuratedJail {
        name: "nginx-auth",
        description: "Nginx HTTP Basic Auth failures (anti-Referer spoof safe)",
        detect_units: &[],
        detect_paths: &["/var/log/nginx/error.log"],
        toml: include_str!("../../../jails/nginx-auth.toml"),
    },
    CuratedJail {
        name: "nginx-botsearch",
        description: "Nginx vulnerability & CMS scanner probes",
        detect_units: &[],
        detect_paths: &["/var/log/nginx/access.log"],
        toml: include_str!("../../../jails/nginx-botsearch.toml"),
    },
    CuratedJail {
        name: "nginx-limit-req",
        description: "Nginx limit_req rate-limit abuse",
        detect_units: &[],
        detect_paths: &["/var/log/nginx/error.log"],
        toml: include_str!("../../../jails/nginx-limit-req.toml"),
    },
    CuratedJail {
        name: "caddy-botsearch",
        description: "Caddy JSON access log scanner probes",
        detect_units: &[],
        detect_paths: &["/var/log/caddy/access.log"],
        toml: include_str!("../../../jails/caddy-botsearch.toml"),
    },
    CuratedJail {
        name: "apache-auth",
        description: "Apache HTTP Basic/Digest auth failures",
        detect_units: &[],
        detect_paths: &["/var/log/apache2/error.log"],
        toml: include_str!("../../../jails/apache-auth.toml"),
    },
    CuratedJail {
        name: "apache-botsearch",
        description: "Apache vulnerability & CMS scanner probes",
        detect_units: &[],
        detect_paths: &["/var/log/apache2/access.log"],
        toml: include_str!("../../../jails/apache-botsearch.toml"),
    },
    CuratedJail {
        name: "traefik-botsearch",
        description: "Traefik Common Log Format scanner probes",
        detect_units: &[],
        detect_paths: &["/var/log/traefik/access.log"],
        toml: include_str!("../../../jails/traefik-botsearch.toml"),
    },
    CuratedJail {
        name: "haproxy-botsearch",
        description: "HAProxy HTTP 403/404 scanner probes (journald)",
        detect_units: &["haproxy.service"],
        detect_paths: &[],
        toml: include_str!("../../../jails/haproxy-botsearch.toml"),
    },
    CuratedJail {
        name: "postfix-sasl",
        description: "Postfix SASL authentication failures (journald)",
        detect_units: &["postfix.service", "postfix@-.service"],
        detect_paths: &[],
        toml: include_str!("../../../jails/postfix-sasl.toml"),
    },
    CuratedJail {
        name: "dovecot",
        description: "Dovecot IMAP/POP3/Submission auth failures (journald)",
        detect_units: &["dovecot.service"],
        detect_paths: &[],
        toml: include_str!("../../../jails/dovecot.toml"),
    },
    CuratedJail {
        name: "exim",
        description: "Exim SMTP authenticator failures",
        detect_units: &[],
        detect_paths: &["/var/log/exim4/mainlog"],
        toml: include_str!("../../../jails/exim.toml"),
    },
    CuratedJail {
        name: "vsftpd",
        description: "vsftpd FTP login failures",
        detect_units: &[],
        detect_paths: &["/var/log/vsftpd.log"],
        toml: include_str!("../../../jails/vsftpd.toml"),
    },
    CuratedJail {
        name: "proftpd",
        description: "ProFTPD login failures",
        detect_units: &[],
        detect_paths: &["/var/log/proftpd/proftpd.log"],
        toml: include_str!("../../../jails/proftpd.toml"),
    },
    CuratedJail {
        name: "postgresql",
        description: "PostgreSQL remote password authentication failures (journald)",
        detect_units: &["postgresql.service"],
        detect_paths: &[],
        toml: include_str!("../../../jails/postgresql.toml"),
    },
    CuratedJail {
        name: "authelia",
        description: "Authelia unsuccessful 1FA/2FA authentication attempts (journald)",
        detect_units: &["authelia.service"],
        detect_paths: &[],
        toml: include_str!("../../../jails/authelia.toml"),
    },
];

pub fn find_curated_jail(name: &str) -> Option<&'static CuratedJail> {
    CURATED_JAILS.iter().find(|j| j.name == name)
}

/// Detect which curated jails match services/logs installed on the local host without spawning
/// external commands. Falls back to `["sshd"]` when nothing is detected.
pub fn detect_local_jails() -> Vec<&'static CuratedJail> {
    detect_jails_under(
        &[
            Path::new("/etc/systemd/system"),
            Path::new("/lib/systemd/system"),
            Path::new("/usr/lib/systemd/system"),
        ],
        Path::new(""),
    )
}

fn detect_jails_under(unit_dirs: &[&Path], log_root: &Path) -> Vec<&'static CuratedJail> {
    let mut matched = Vec::new();
    for jail in CURATED_JAILS {
        let unit_hit = jail
            .detect_units
            .iter()
            .any(|u| unit_dirs.iter().any(|dir| dir.join(u).exists()));
        let path_hit = jail.detect_paths.iter().any(|p| {
            let candidate = if log_root.as_os_str().is_empty() {
                Path::new(p).to_path_buf()
            } else {
                log_root.join(p.trim_start_matches('/'))
            };
            candidate.exists()
        });
        if unit_hit || path_hit {
            matched.push(jail);
        }
    }
    if matched.is_empty() {
        if let Some(sshd) = find_curated_jail("sshd") {
            matched.push(sshd);
        }
    }
    matched
}

/// Render a clean starter `/etc/spritz/spritz.toml` pointing at `jails_dir`.
pub fn render_starter_config(jails_dir: &Path) -> String {
    let dir_str = jails_dir.to_string_lossy();
    let comment_dir: String = dir_str
        .chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .collect();
    let toml_dir = toml::Value::String(dir_str.into_owned()).to_string();
    format!(
        r#"# Generated by `spritz init`
# Edit jails in `{comment_dir}/` or manage them via `spritz jail list|enable|disable`.
# Validate anytime with: spritz check -c /etc/spritz/spritz.toml --strict

[global]
jails_dir = {toml_dir}
find_time = "10m"
ban_time = "1h"
ban_time_multiplier = 2.0
ban_time_max = "24h"
ban_time_decay = "24h"
max_retries = 5
ignore_defaults = true
ignore_self = true
ignore_ips = [
    # "10.0.0.0/8",
    # "192.168.0.0/16",
]

# Optional local or spritz-cloud-managed threat feeds:
# [feeds.spamhaus-drop]
# path = "/var/lib/spritz/feeds/spamhaus-drop.list"
# max_age = "48h"
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    use crate::config::Config;
    use crate::matcher::{lint_fail_regexes, JailMatcher};

    #[test]
    fn all_curated_jails_parse_compile_and_pass_strict_regex_linting() {
        assert_eq!(CURATED_JAILS.len(), 16);
        for item in CURATED_JAILS {
            let cfg = Config::from_toml_str(item.toml)
                .unwrap_or_else(|e| panic!("curated jail '{}' failed to parse: {e}", item.name));
            assert_eq!(
                cfg.jails.len(),
                1,
                "curated jail '{}' must define exactly 1 jail",
                item.name
            );
            let jail = &cfg.jails[0];
            assert_eq!(jail.name, item.name);
            JailMatcher::compile(&jail.fail_regexes, &jail.ignore_regexes, cfg.max_line_bytes)
                .unwrap_or_else(|e| panic!("curated jail '{}' failed to compile: {e}", item.name));
            let warnings = lint_fail_regexes(&jail.fail_regexes);
            assert!(
                warnings.is_empty(),
                "curated jail '{}' failed --strict lint: {warnings:?}",
                item.name
            );
        }
    }

    #[test]
    fn curated_jails_match_real_attacks_and_reject_spoofing() {
        let attacker: IpAddr = "198.51.100.77".parse().unwrap();

        let cases: &[(&str, &str, Option<IpAddr>)] = &[
            (
                "sshd",
                "Failed password for invalid user root from 203.0.113.1 port 22 ssh2 from 198.51.100.77 port 54321 ssh2",
                Some(attacker),
            ),
            (
                "nginx-limit-req",
                r#"2026/12/01 10:00:00 [error] 123#0: *456 limiting requests, excess: 5.100 by zone "api", client: 198.51.100.77, server: example.com, request: "GET /login HTTP/1.1", host: "example.com""#,
                Some(attacker),
            ),
            (
                "apache-auth",
                "[Mon Dec 01 10:00:00 2026] [auth_basic:error] [pid 123:tid 456] [client 198.51.100.77:54321] AH01617: user admin: authentication failure for \"/secret\": Password Mismatch",
                Some(attacker),
            ),
            (
                "apache-auth",
                "[Mon Dec 01 10:00:00 2026] [auth_basic:error] [pid 123:tid 456] [client 198.51.100.77:54321] AH01618: user ghost not found: /secret",
                Some(attacker),
            ),
            (
                "apache-auth",
                "[Mon Dec 01 10:00:00 2026] [auth_digest:error] [pid 123:tid 456] [client 198.51.100.77:54321] AH01790: user 'ghost' in realm 'Private' not found: /secret",
                Some(attacker),
            ),
            (
                "apache-auth",
                "[Mon Dec 01 10:00:00 2026] [auth_basic:error] [pid 123:tid 456] [client 2001:db8::1:2:3:4:8080] AH01617: user admin: authentication failure for \"/secret\": Password Mismatch",
                Some("2001:db8::1:2:3:4".parse().unwrap()),
            ),
            (
                "apache-botsearch",
                r#"198.51.100.77 - - [01/Dec/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 404 196"#,
                Some(attacker),
            ),
            (
                "traefik-botsearch",
                r#"198.51.100.77 - - [01/Dec/2026:10:00:00 +0000] "POST /wp-login.php HTTP/2.0" 403 12 "-" "-" 1 "web" "-" 1ms"#,
                Some(attacker),
            ),
            (
                "haproxy-botsearch",
                r#"198.51.100.77:54321 [01/Dec/2026:10:00:00.123] https~ web/srv1 0/0/1/2/3 404 123 - - ---- 1/1/0/0/0 0/0 "GET /wp-login.php HTTP/1.1""#,
                Some(attacker),
            ),
            (
                "haproxy-botsearch",
                r#"198.51.100.77:54321 [01/Dec/2026:10:00:00.123] https~ web/srv1 0/-1/-1/-1/0 403 123 - - PR-- 1/1/0/0/0 0/0 "GET /.env HTTP/1.1""#,
                Some(attacker),
            ),
            (
                "dovecot",
                "imap-login: Disconnected (auth failed, 2 attempts in 4 secs): user=<root>, method=PLAIN, rip=198.51.100.77, lip=10.0.0.5, TLS",
                Some(attacker),
            ),
            (
                "dovecot",
                "imap-login: Disconnected (auth failed, 2 attempts in 4 secs): user=<rip=203.0.113.1, lip=1.1.1.1>, method=PLAIN, rip=198.51.100.77, lip=10.0.0.5, TLS",
                Some(attacker),
            ),
            (
                "exim",
                "2026-12-01 10:00:00 plain authenticator failed for ([203.0.113.1]) [198.51.100.77]:44122: 535 Incorrect authentication data (set_id=admin)",
                Some(attacker),
            ),
            (
                "exim",
                "2026-12-01 10:00:00 plain authenticator failed for (evil) [198.51.100.77]:44122: 535 Incorrect authentication data (set_id= [203.0.113.1]: 535 Incorrect authentication data x)",
                Some(attacker),
            ),
            (
                "vsftpd",
                r#"Mon Dec  1 10:00:00 2026 [pid 1234] [admin] FAIL LOGIN: Client "198.51.100.77""#,
                Some(attacker),
            ),
            (
                "proftpd",
                "2026-12-01 10:00:00,123 host proftpd[1234] 10.0.0.5 (198.51.100.77[198.51.100.77]): USER admin (Login failed): Incorrect password.",
                Some(attacker),
            ),
            (
                "postgresql",
                r#"2026-12-01 10:00:00.123 UTC [1234] postgres@postgres 198.51.100.77(54321) FATAL: password authentication failed for user "postgres""#,
                Some(attacker),
            ),
            (
                "postgresql",
                r#"2026-12-01 10:00:00.123 UTC [1234] a@b host=203.0.113.1 198.51.100.77(54321) FATAL:  password authentication failed for user "a""#,
                Some(attacker),
            ),
            (
                "postgresql",
                r#"2026-12-01 10:00:00.123 UTC [1234] host=198.51.100.77 port=54321 user=host=203.0.113.1 FATAL:  password authentication failed for user "host=203.0.113.1""#,
                Some(attacker),
            ),
            (
                "postgresql",
                r#"2026-12-01 10:00:00.123 UTC [1234] host=203.0.113.1@postgres FATAL:  password authentication failed for user "host=203.0.113.1""#,
                None,
            ),
            (
                "authelia",
                r#"time="2026-12-01T10:00:00Z" level=error msg="Unsuccessful 1FA authentication attempt by user 'admin'" method=POST path=/api/firstfactor remote_ip=198.51.100.77"#,
                Some(attacker),
            ),
            (
                "authelia",
                r#"time="2026-12-01T10:00:00Z" level=error msg="Unsuccessful TOTP authentication attempt by user 'admin'" method=POST path=/api/secondfactor/totp remote_ip=198.51.100.77"#,
                Some(attacker),
            ),
            (
                "authelia",
                r#"{"level":"error","msg":"Unsuccessful 1FA authentication attempt by user 'admin{}'","remote_ip":"198.51.100.77"}"#,
                Some(attacker),
            ),
        ];

        for &(name, line, expected) in cases {
            let item = find_curated_jail(name).unwrap();
            let cfg = Config::from_toml_str(item.toml).unwrap();
            let j = &cfg.jails[0];
            let m = JailMatcher::compile(&j.fail_regexes, &j.ignore_regexes, cfg.max_line_bytes)
                .unwrap();
            assert_eq!(
                m.match_line(line),
                expected,
                "curated jail '{name}' mismatch on: {line}"
            );
        }
    }

    #[test]
    fn detects_local_units_and_logs_and_renders_valid_starter_config() {
        let dir = tempfile::tempdir().unwrap();
        let units = dir.path().join("units");
        let logs = dir.path().join("root");
        std::fs::create_dir_all(&units).unwrap();
        std::fs::create_dir_all(logs.join("var/log/nginx")).unwrap();
        std::fs::write(units.join("ssh.service"), "").unwrap();
        std::fs::write(units.join("dovecot.service"), "").unwrap();
        std::fs::write(logs.join("var/log/nginx/access.log"), "").unwrap();

        let detected = detect_jails_under(&[&units], &logs);
        let names: Vec<&str> = detected.iter().map(|j| j.name).collect();
        assert!(names.contains(&"sshd"));
        assert!(names.contains(&"dovecot"));
        assert!(names.contains(&"nginx-botsearch"));
        assert!(!names.contains(&"apache-auth"));

        let jails_dir = dir.path().join("jails.d");
        std::fs::create_dir_all(&jails_dir).unwrap();
        for j in &detected {
            std::fs::write(jails_dir.join(format!("{}.toml", j.name)), j.toml).unwrap();
        }
        let starter = render_starter_config(&jails_dir);
        let cfg_path = dir.path().join("spritz.toml");
        std::fs::write(&cfg_path, starter).unwrap();
        let parsed = Config::from_file(&cfg_path).unwrap();
        assert_eq!(parsed.jails.len(), detected.len());
    }
}
