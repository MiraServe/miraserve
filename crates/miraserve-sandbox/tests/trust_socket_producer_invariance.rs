//! Verifies that `server.sandbox.trust-socket-producer` introduces zero Landlock
//! grants or sandbox policy warnings.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use miraserve_config::parse_kdl;
use miraserve_sandbox::SandboxPolicy;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Result<Self, std::io::Error> {
        static SEQ: AtomicUsize = AtomicUsize::new(1);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        #[cfg(unix)]
        let base = fs::canonicalize("/tmp").unwrap_or_else(|_| std::env::temp_dir());
        #[cfg(not(unix))]
        let base = std::env::temp_dir();
        let path = base.join(format!(
            "ms-sbx-{tag}-{}-{}-{nanos}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn kdl_escape(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    out
}

#[test]
#[allow(clippy::too_many_lines)]
fn trust_socket_producer_adds_zero_sandbox_grants_or_warnings() -> TestResult {
    let tmp = TempDir::new("tsp-inv")?;
    let etc_dir = tmp.path.join("etc");
    let www_dir = tmp.path.join("www");
    let php_dir = tmp.path.join("php");
    let unused_dir = tmp.path.join("unused-producer");
    let keyd_dir = tmp.path.join("keyd");
    for d in [&etc_dir, &www_dir, &php_dir, &unused_dir, &keyd_dir] {
        fs::create_dir_all(d)?;
        assert!(d.is_dir(), "fixture dir must exist: {}", d.display());
    }
    let cert_path = etc_dir.join("cert.pem");
    let key_path = etc_dir.join("key.pem");
    let cfg_path = etc_dir.join("miraserve.kdl");
    fs::write(&cert_path, b"placeholder cert\n")?;
    fs::write(&key_path, b"placeholder key\n")?;
    fs::write(&cfg_path, b"// placeholder config\n")?;
    fs::write(www_dir.join("index.html"), b"ok\n")?;

    #[cfg(unix)]
    let fpm_sock = php_dir.join("fpm.sock");
    #[cfg(unix)]
    let _fpm_listener = std::os::unix::net::UnixListener::bind(&fpm_sock)?;

    // On Unix, every producer directory (including the otherwise-unused declaration) is a real
    // existing fixture directory on disk so any producer-derived pinned/opened grant would be
    // installed and caught by full `SandboxPolicy` equality.
    #[cfg(unix)]
    let (php_decl, unused_decl, keyd_dir_decl, socket_tree_decl, fpm_sock_decl) = (
        kdl_escape(&php_dir),
        kdl_escape(&unused_dir),
        kdl_escape(&keyd_dir),
        kdl_escape(&php_dir),
        kdl_escape(&fpm_sock),
    );
    #[cfg(not(unix))]
    let (php_decl, unused_decl, keyd_dir_decl, socket_tree_decl, fpm_sock_decl) = (
        "/run/php".to_owned(),
        "/run/unused-extra-producer".to_owned(),
        "/run/miraserve-keyd".to_owned(),
        "/run/php".to_owned(),
        "/run/php/fpm.sock".to_owned(),
    );

    let tls_cert_decl = kdl_escape(&cert_path);
    let tls_key_decl = kdl_escape(&key_path);
    let www_decl = kdl_escape(&www_dir);

    let base_kdl = format!(
        r#"
server {{
    listen ":443"
    tls {{
        cert "{tls_cert_decl}"
        key "{tls_key_decl}"
    }}
    sandbox {{
        user "miraserve"
        landlock #true
        seccomp "strict"
        socket-tree "{socket_tree_decl}"
    }}
}}
site "app.example" {{
    root "{www_decl}"
    route "*.php" {{
        fastcgi-pass "unix:{fpm_sock_decl}"
    }}
}}
"#
    );
    let with_producers_kdl = format!(
        r#"
server {{
    listen ":443"
    tls {{
        cert "{tls_cert_decl}"
        key "{tls_key_decl}"
    }}
    sandbox {{
        user "miraserve"
        landlock #true
        seccomp "strict"
        socket-tree "{socket_tree_decl}"
        trust-socket-producer dir="{php_decl}" user="www-data"
        trust-socket-producer dir="{unused_decl}" user="www-data"
        trust-socket-producer dir="{keyd_dir_decl}" user="miraserve-keyd"
    }}
}}
site "app.example" {{
    root "{www_decl}"
    route "*.php" {{
        fastcgi-pass "unix:{fpm_sock_decl}"
    }}
}}
"#
    );

    let (base_cfg, base_report) = parse_kdl("base.kdl", &base_kdl)?;
    let (prod_cfg, prod_report) = parse_kdl("prod.kdl", &with_producers_kdl)?;
    assert_eq!(base_report.warnings.len(), 0);
    assert_eq!(prod_report.warnings.len(), 0);

    let mut base_policy = SandboxPolicy::from_config_with_file(&base_cfg, Some(&cfg_path), None);
    let mut prod_policy = SandboxPolicy::from_config_with_file(&prod_cfg, Some(&cfg_path), None);

    assert_eq!(base_policy.warnings.len(), 0);
    assert_ne!(base_policy.socket_paths.len(), 0);
    assert_eq!(base_policy, prod_policy);

    let base_fin = base_policy.finalize_grants();
    let prod_fin = prod_policy.finalize_grants();
    #[cfg(unix)]
    {
        assert!(base_fin.is_ok(), "base finalize failed: {base_fin:?}");
        assert!(prod_fin.is_ok(), "prod finalize failed: {prod_fin:?}");
    }
    assert_eq!(base_fin.is_ok(), prod_fin.is_ok());
    assert_eq!(base_policy, prod_policy);
    Ok(())
}
