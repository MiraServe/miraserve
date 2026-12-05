//! Integration tests for `miraserve-tls`: live PQC TLS 1.3 (`X25519MLKEM768`) handshake,
//! TLS 1.2 rejection vs per-site `compat-tls-1-2`, SNI wildcard resolution, dev cert
//! inspection, and RFC 8737 TLS-ALPN-01 challenge routing.

// `assert_is_empty` is new in clippy 1.100 and unknown to 1.95 (the minimum toolchain).
// `assert!(x.is_empty())` says what these tests mean.
#![allow(unknown_lints, clippy::assert_is_empty)]

use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use miraserve_config::{Protocol, parse_kdl};
use miraserve_tls::{
    ACME_TLS_ALPN_PROTOCOL, AcmeChallengeStore, DynamicCertResolver, TlsConfigSet,
    build_crypto_provider, build_tls_alpn_01_cert, compute_ari_renewal_delay,
    generate_dev_certificate, inspect_cert_pem, populate_resolver_from_config,
};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, NamedGroup, ProtocolVersion, RootCertStore};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio_rustls::{TlsAcceptor, TlsConnector};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn live_tls13_negotiates_x25519mlkem768_pqc_hybrid_and_rejects_tls12() -> TestResult {
    let provider = build_crypto_provider(true);
    let acme = Arc::new(AcmeChallengeStore::new());
    let resolver = Arc::new(DynamicCertResolver::new(acme));
    let (cert_key, dev_pem) =
        generate_dev_certificate(&["pqc.example.test".to_owned()], &provider)?;
    resolver.set_default(cert_key);

    let tls_set = TlsConfigSet::build(Arc::clone(&resolver), &[Protocol::H2, Protocol::H1])?;

    // Build root store trusting our self-signed dev cert.
    let mut roots = RootCertStore::empty();
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(dev_pem.cert_pem.as_bytes()).collect::<Result<_, _>>()?;
    let (added, _) = roots.add_parsable_certificates(certs);
    assert_eq!(added, 1);

    // 1. PQC-capable TLS 1.3 client MUST negotiate TLS 1.3 + X25519MLKEM768 + h2.
    let mut pqc_client = ClientConfig::builder_with_provider(build_crypto_provider(true))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    pqc_client.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let acceptor = TlsAcceptor::from(Arc::clone(&tls_set.tls13_pqc));
    let connector = TlsConnector::from(Arc::new(pqc_client));
    let sni = ServerName::try_from("pqc.example.test")?;

    let server_task = tokio::spawn(async move {
        let mut tls = acceptor.accept(server_io).await?;
        let mut buf = [0_u8; 4];
        tls.read_exact(&mut buf).await?;
        tls.write_all(b"pong").await?;
        tls.shutdown().await?;
        Ok::<_, std::io::Error>(buf)
    });

    let mut client_tls = connector.connect(sni.clone(), client_io).await?;
    let (_, conn) = client_tls.get_ref();
    assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(conn.alpn_protocol(), Some(b"h2".as_slice()));
    let kx = conn
        .negotiated_key_exchange_group()
        .ok_or("missing negotiated key exchange group")?;
    assert_eq!(
        kx.name(),
        NamedGroup::X25519MLKEM768,
        "expected X25519MLKEM768 PQC hybrid key exchange, got {:?}",
        kx.name()
    );

    client_tls.write_all(b"ping").await?;
    let mut reply = [0_u8; 4];
    client_tls.read_exact(&mut reply).await?;
    assert_eq!(&reply, b"pong");
    assert_eq!(&server_task.await??, b"ping");

    // 2. TLS 1.2-only client MUST be rejected by tls13_pqc.
    let tls12_only_client = ClientConfig::builder_with_provider(build_crypto_provider(false))
        .with_protocol_versions(&[&rustls::version::TLS12])?
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    let (client_io_2, server_io_2) = tokio::io::duplex(16 * 1024);
    let acceptor_strict = TlsAcceptor::from(Arc::clone(&tls_set.tls13_pqc));
    let connector_12 = TlsConnector::from(Arc::new(tls12_only_client.clone()));
    let srv_reject = tokio::spawn(async move { acceptor_strict.accept(server_io_2).await });
    let cli_reject = connector_12.connect(sni.clone(), client_io_2).await;
    assert!(
        cli_reject.is_err(),
        "TLS 1.2 client must fail against tls13_pqc"
    );
    assert!(srv_reject.await?.is_err());

    // 3. TLS 1.2-only client MUST succeed against tls12_pqc (per-site compat-tls-1-2).
    let (client_io_3, server_io_3) = tokio::io::duplex(16 * 1024);
    let acceptor_compat = TlsAcceptor::from(Arc::clone(&tls_set.tls12_pqc));
    let connector_12_ok = TlsConnector::from(Arc::new(tls12_only_client));
    let srv_ok = tokio::spawn(async move { acceptor_compat.accept(server_io_3).await });
    let cli_ok = connector_12_ok.connect(sni, client_io_3).await?;
    assert_eq!(
        cli_ok.get_ref().1.protocol_version(),
        Some(ProtocolVersion::TLSv1_2)
    );
    assert!(srv_ok.await?.is_ok());

    Ok(())
}

#[test]
fn per_site_tls_selection_and_wildcard_sni_resolution() -> TestResult {
    let kdl = r#"
server {
    listen ":443" protocols="h3,h2,h1"
    tls {
        min-version "1.3"
        pqc-hybrid true
    }
}
site "strict.example.com" {
    root "/var/www/strict"
}
site "legacy.example.com" {
    tls {
        compat-tls-1-2 true
        pqc-hybrid false
    }
    root "/var/www/legacy"
}
"#;
    let (cfg, _) = parse_kdl("sni.kdl", kdl)?;
    let acme = Arc::new(AcmeChallengeStore::new());
    let resolver = Arc::new(DynamicCertResolver::new(Arc::clone(&acme)));
    let dev_pem = populate_resolver_from_config(&resolver, &cfg, true)?
        .ok_or("expected dev cert generation")?;

    // Verify cert inspection extracts SANs cleanly.
    let info = inspect_cert_pem(dev_pem.cert_pem.as_bytes())?;
    assert_eq!(info.chain_len, 1);
    assert!(info.sans.iter().any(|s| s == "strict.example.com"));
    assert!(info.sans.iter().any(|s| s == "legacy.example.com"));
    assert!(info.sans.iter().any(|s| s == "localhost"));

    // Verify per-site handshake selection.
    let tls_set = TlsConfigSet::build(Arc::clone(&resolver), &[Protocol::H2, Protocol::H1])?;
    let strict_cfg = tls_set.select_for_handshake(&cfg, Some("strict.example.com"), &[b"h2"]);
    assert!(Arc::ptr_eq(&strict_cfg, &tls_set.tls13_pqc));

    let legacy_cfg = tls_set.select_for_handshake(&cfg, Some("legacy.example.com"), &[b"http/1.1"]);
    assert!(Arc::ptr_eq(&legacy_cfg, &tls_set.tls12_classical));

    // Verify ACME TLS-ALPN-01 challenge cert generation and routing priority.
    let provider = build_crypto_provider(true);
    let challenge_cert = build_tls_alpn_01_cert("strict.example.com", &[0xAB_u8; 32], &provider)?;
    acme.set_alpn_cert("strict.example.com", challenge_cert);
    let alpn_cfg =
        tls_set.select_for_handshake(&cfg, Some("strict.example.com"), &[ACME_TLS_ALPN_PROTOCOL]);
    assert!(Arc::ptr_eq(&alpn_cfg, &tls_set.acme_alpn));

    // Wildcard lookup
    let (wild_cert, _) = generate_dev_certificate(&["*.wild.test".to_owned()], &provider)?;
    resolver.upsert_host("*.wild.test", Arc::clone(&wild_cert));
    let matched_cert = resolver
        .lookup_host("api.wild.test")
        .ok_or("expected wildcard cert match")?;
    assert!(Arc::ptr_eq(&matched_cert, &wild_cert));

    Ok(())
}

#[test]
fn ari_renewal_delay_targets_window_midpoint() -> TestResult {
    let json = r#"{
        "suggestedWindow": {
            "start": "2030-01-01T00:00:00Z",
            "end": "2030-01-03T00:00:00Z"
        }
    }"#;
    let info: instant_acme::RenewalInfo = serde_json::from_str(json)?;
    // Reference timestamp: 2029-12-31T00:00:00Z (525,936 hours since epoch)
    // Window midpoint: 2030-01-02T00:00:00Z -> delta = 48h
    let now = UNIX_EPOCH + Duration::from_hours(525_936);
    let delay = compute_ari_renewal_delay(&info, now);
    assert_eq!(delay, Duration::from_hours(48));

    // Past window midpoint -> immediate renewal (Duration::ZERO)
    let after = UNIX_EPOCH + Duration::from_hours(526_008);
    assert_eq!(compute_ari_renewal_delay(&info, after), Duration::ZERO);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn split_privilege_keyd_signs_live_pqc_tls13_handshake_and_blocks_oracle_abuse() -> TestResult
{
    use miraserve_tls::{KeydClient, KeydEndpoint, KeydKeyStore, KeydServer};
    use rustls::SignatureScheme;
    use rustls::pki_types::pem::PemObject as _;
    use rustls::pki_types::{CertificateDer, ServerName};
    use rustls::{ClientConfig, RootCertStore};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    let provider = build_crypto_provider(true);
    let (real_ck, pem) = generate_dev_certificate(&["split.example.test".to_owned()], &provider)?;

    // 1. Place the real private key ONLY inside the isolated keyd vault.
    let mut keyd_store = KeydKeyStore::new();
    keyd_store.insert_certified_key(
        "split-default",
        vec!["split.example.test".to_owned()],
        true,
        real_ck,
    )?;

    let keyd = KeydServer::start(
        KeydEndpoint::LoopbackTcp("127.0.0.1:0".parse()?),
        keyd_store,
        false,
    )
    .await?;

    // 2. Unauthenticated TCP client MUST be rejected by LoopbackTcp HMAC-SHA256 guard!
    let unauth_client = KeydClient::new(keyd.endpoint().clone());
    assert!(unauth_client.load_remote_certified_keys().is_err());

    let wrong_secret_client = KeydClient::with_auth_secret(keyd.endpoint().clone(), [0xEE_u8; 32]);
    assert!(wrong_secret_client.load_remote_certified_keys().is_err());

    // 2b. Authenticated worker connects via IPC and loads ONLY public certs + RemoteSigningKey handles.
    let secret = keyd
        .auth_secret()
        .ok_or("expected LoopbackTcp keyd to have an auth secret")?;
    let worker_client = KeydClient::with_auth_secret(keyd.endpoint().clone(), secret);
    let worker_resolver = Arc::new(DynamicCertResolver::new(Arc::new(
        miraserve_tls::AcmeChallengeStore::new(),
    )));
    let loaded = worker_client.populate_resolver(&worker_resolver)?;
    assert!(loaded >= 1);

    let tls_set = TlsConfigSet::build(worker_resolver, &[Protocol::H2, Protocol::H1])?;
    let acceptor = TlsAcceptor::from(Arc::clone(&tls_set.tls13_pqc));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let srv_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await?;
        let mut tls = acceptor.accept(tcp).await?;
        tls.write_all(b"split-keyd-ok").await?;
        tls.shutdown().await?;
        Ok::<(), std::io::Error>(())
    });

    // 3. Client completes a real TLS 1.3 + X25519MLKEM768 handshake signed remotely by keyd!
    let mut roots = RootCertStore::empty();
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(pem.cert_pem.as_bytes()).collect::<Result<_, _>>()?;
    let (added, _) = roots.add_parsable_certificates(certs);
    assert_eq!(added, 1);

    let client_cfg = ClientConfig::builder_with_provider(build_crypto_provider(true))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_cfg));

    let tcp = TcpStream::connect(addr).await?;
    let client_res = connector
        .connect(ServerName::try_from("split.example.test")?, tcp)
        .await;
    let srv_res = srv_task.await?;
    srv_res.map_err(|e| format!("server accept failed: {e}"))?;
    let mut client_tls = client_res?;

    let (_, conn) = client_tls.get_ref();
    let kex = conn
        .negotiated_key_exchange_group()
        .ok_or("missing negotiated KEX group")?;
    assert_eq!(kex.name(), rustls::NamedGroup::X25519MLKEM768);

    let mut reply = Vec::new();
    client_tls.read_to_end(&mut reply).await?;
    assert_eq!(reply, b"split-keyd-ok");
    assert_eq!(keyd.signatures_served(), 1);

    // 4. Anti-oracle check (Threat Model T2): arbitrary non-TLS-1.3 payload MUST be refused!
    let oracle_attempt = worker_client.request_signature(
        "split-default",
        SignatureScheme::ECDSA_NISTP256_SHA256,
        b"rogue-worker-chosen-message",
    );
    assert!(oracle_attempt.is_err());
    assert_eq!(keyd.signatures_served(), 1);

    keyd.shutdown().await;
    Ok(())
}

#[test]
fn ech_rfc9849_config_is_accepted_by_rustls_and_supports_hpke_and_rotation() -> TestResult {
    use miraserve_tls::EchRotationManager;
    use rustls::client::EchConfig;
    use rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES;

    let mgr = EchRotationManager::new("edge.example.com", Duration::from_hours(1))?;
    let snap1 = mgr.public_snapshot()?;
    assert_eq!(snap1.active_config_id, 1);
    assert_eq!(snap1.retained_key_count, 1);
    assert!(snap1.dns_https_record.contains("edge.example.com."));
    assert!(snap1.dns_https_record.contains("alpn=\"h3,h2\""));
    assert!(snap1.dns_https_record.contains("ech=\""));

    // Parse the generated ECHConfigList with rustls.
    let wire_list = mgr.active_ech_config_list()?;
    let _parsed_by_rustls = EchConfig::new(wire_list, ALL_SUPPORTED_SUITES)?;

    // Verify RFC 9180 HPKE seal/open round-trip on the active key.
    let active_v1 = mgr.active_entry();
    let (enc, ct) =
        active_v1.hpke_seal(b"tls ech\0", b"outer-ch", b"inner-sni:secret.example.com")?;
    let pt = active_v1.hpke_open(&enc, b"tls ech\0", b"outer-ch", &ct)?;
    assert_eq!(pt, b"inner-sni:secret.example.com");

    // Rotate to config ID 2 and open the existing ciphertext with the retained config ID 1 key.
    let snap2 = mgr.rotate()?;
    assert_eq!(snap2.active_config_id, 2);
    assert_eq!(snap2.retained_key_count, 2);
    assert_ne!(snap1.ech_config_list_b64, snap2.ech_config_list_b64);

    let grace_v1 = mgr.lookup_key(1).ok_or("expected grace ECH key id 1")?;
    let pt_grace = grace_v1.hpke_open(&enc, b"tls ech\0", b"outer-ch", &ct)?;
    assert_eq!(pt_grace, b"inner-sni:secret.example.com");

    let wire_list_v2 = mgr.active_ech_config_list()?;
    let _parsed_v2 = EchConfig::new(wire_list_v2, ALL_SUPPORTED_SUITES)?;
    Ok(())
}

#[test]
fn tls_alpn_isolation_domain_http01_and_tls12_ecdhe_guard() -> TestResult {
    // 1. Multi-ALPN ["h3", "acme-tls/1"] MUST NOT select acme_alpn (RFC 8737 §3 isolation)
    let kdl = r#"
server {
    listen ":443" protocols="h3,h2,h1"
}
site "acme.example.com" {
    root "/var/www/acme"
}
"#;
    let (cfg, _) = parse_kdl("alpn.kdl", kdl)?;
    let acme = Arc::new(AcmeChallengeStore::new());
    let resolver = Arc::new(DynamicCertResolver::new(Arc::clone(&acme)));
    let provider = build_crypto_provider(true);
    let challenge_cert = build_tls_alpn_01_cert("acme.example.com", &[0x55_u8; 32], &provider)?;
    acme.set_alpn_cert("acme.example.com", challenge_cert);

    let tls_set = TlsConfigSet::build(Arc::clone(&resolver), &[Protocol::H2, Protocol::H1])?;
    let multi_alpn = tls_set.select_for_handshake(
        &cfg,
        Some("acme.example.com"),
        &[b"h3", ACME_TLS_ALPN_PROTOCOL],
    );
    assert!(
        Arc::ptr_eq(&multi_alpn, &tls_set.tls13_pqc),
        "mixed ALPN must NOT select acme_alpn"
    );
    let sole_alpn =
        tls_set.select_for_handshake(&cfg, Some("acme.example.com"), &[ACME_TLS_ALPN_PROTOCOL]);
    assert!(Arc::ptr_eq(&sole_alpn, &tls_set.acme_alpn));

    // 2. HTTP-01 tokens are strictly domain-scoped (borrowed `has_http01_token` + `get_http01_token`)
    assert!(!acme.has_http01_token("acme.example.com", "tok123"));
    assert_eq!(acme.get_http01_token("acme.example.com", "tok123"), None);
    acme.set_http01_token("acme.example.com", "tok123", "tok123.thumb".to_owned());
    assert!(acme.has_http01_token("acme.example.com", "tok123"));
    assert!(acme.has_http01_token("ACME.EXAMPLE.COM", "tok123"));
    assert!(!acme.has_http01_token("acme.example.com", "other_tok"));
    assert!(!acme.has_http01_token("peer.example.com", "tok123"));
    assert_eq!(
        acme.get_http01_token("acme.example.com", "tok123")
            .as_deref(),
        Some("tok123.thumb")
    );
    assert_eq!(
        acme.get_http01_token("ACME.EXAMPLE.COM", "tok123")
            .as_deref(),
        Some("tok123.thumb")
    );
    assert_eq!(acme.get_http01_token("peer.example.com", "tok123"), None);
    acme.clear_http01_token("ACME.EXAMPLE.COM", "tok123");
    assert!(!acme.has_http01_token("acme.example.com", "tok123"));
    assert_eq!(acme.get_http01_token("acme.example.com", "tok123"), None);

    // 3. TLS 1.2 anti-oracle helper accepts valid RFC 8422 ECDHE X25519 SKE and rejects arbitrary text
    let mut valid_ske = vec![0xAA_u8; 64]; // client_random + server_random
    valid_ske.extend_from_slice(&[0x03, 0x00, 0x1d, 32]); // named_curve X25519 len=32
    valid_ske.extend_from_slice(&[0xBB_u8; 32]);
    assert!(miraserve_tls::is_tls12_ecdhe_server_key_exchange(
        &valid_ske
    ));
    assert!(!miraserve_tls::is_tls12_ecdhe_server_key_exchange(
        b"arbitrary-oracle-payload"
    ));

    // 4. ECH rejects invalid DNS names with disallowed syntax characters
    assert!(miraserve_tls::EchRotationManager::new("bad\"name", Duration::from_hours(1)).is_err());

    Ok(())
}

/// `keyd` accepts an authenticated connection with idle peers.
#[tokio::test]
async fn keyd_accepts_an_authenticated_connection_with_idle_peers() -> TestResult {
    let provider = build_crypto_provider(true);
    let (ck, _pem) = generate_dev_certificate(&["keyd-idle.example.test".to_owned()], &provider)?;
    let mut store = miraserve_tls::KeydKeyStore::new();
    store.insert_certified_key(
        "idle-pool-key",
        vec!["keyd-idle.example.test".to_owned()],
        true,
        ck,
    )?;

    let secret = miraserve_tls::generate_keyd_auth_secret()?;
    let addr: std::net::SocketAddr = "127.0.0.1:0".parse()?;
    let running = miraserve_tls::KeydServer::start_with_auth(
        miraserve_tls::KeydEndpoint::LoopbackTcp(addr),
        store,
        false,
        Some(secret.clone()),
    )
    .await?;

    let bound_addr = match running.endpoint() {
        miraserve_tls::KeydEndpoint::LoopbackTcp(sa) => *sa,
        #[cfg(unix)]
        miraserve_tls::KeydEndpoint::Unix(_) => return Err("expected LoopbackTcp".into()),
    };

    // Connect 15 idle TCP peers before loading the remote keys.
    let mut stalled = Vec::new();
    for _ in 0..15 {
        stalled.push(tokio::net::TcpStream::connect(bound_addr).await?);
    }

    // Authenticated worker connects cleanly and loads remote keys!
    let client = miraserve_tls::KeydClient::with_auth_secret(
        miraserve_tls::KeydEndpoint::LoopbackTcp(bound_addr),
        *secret,
    );
    let bundle = tokio::task::spawn_blocking(move || client.load_remote_certified_keys()).await??;
    assert!(bundle.default_cert.is_some());

    // Connect another idle peer, wait 1,250 ms, then check that the authenticated client loads the
    // default certificate.
    stalled.push(tokio::net::TcpStream::connect(bound_addr).await?);
    tokio::time::sleep(Duration::from_millis(1250)).await;
    let client2 = miraserve_tls::KeydClient::with_auth_secret(
        miraserve_tls::KeydEndpoint::LoopbackTcp(bound_addr),
        *secret,
    );
    let bundle2 =
        tokio::task::spawn_blocking(move || client2.load_remote_certified_keys()).await??;
    assert!(bundle2.default_cert.is_some());

    drop(stalled);
    running.shutdown().await;
    Ok(())
}

/// Reloading certificates via `commit_reload_preserving_acme` drops removed manual
/// certificates immediately while preserving live ACME-managed certificates still in config.
#[test]
fn resolver_commit_reload_drops_removed_manual_certs_and_preserves_acme_certs() -> TestResult {
    let provider = build_crypto_provider(true);
    let acme = Arc::new(AcmeChallengeStore::new());
    let live = DynamicCertResolver::new(Arc::clone(&acme));

    let (manual_cert, _) =
        generate_dev_certificate(&["manual.example.test".to_owned()], &provider)?;
    let (acme_cert, _) = generate_dev_certificate(&["acme.example.test".to_owned()], &provider)?;
    let (kept_cert, _) = generate_dev_certificate(&["kept.example.test".to_owned()], &provider)?;

    live.upsert_host("manual.example.test", manual_cert);
    live.upsert_acme_host("acme.example.test", acme_cert);
    live.upsert_host("kept.example.test", Arc::clone(&kept_cert));

    // Staged reload removes `manual.example.test`, keeps `kept.example.test`, and leaves
    // `acme.example.test` as an ACME-managed host.
    let staged = DynamicCertResolver::new(acme);
    staged.upsert_host("kept.example.test", kept_cert);

    let keep_acme = std::collections::HashSet::from(["acme.example.test".to_owned()]);
    live.commit_reload_preserving_acme(&staged, &keep_acme, false);

    assert!(
        live.lookup_host("manual.example.test").is_none(),
        "removed manual certificate must be dropped immediately on reload"
    );
    assert!(
        live.lookup_host("acme.example.test").is_some(),
        "live ACME-managed certificate still in config must be preserved across reload"
    );
    assert!(live.lookup_host("kept.example.test").is_some());

    Ok(())
}

/// `KeydUnixPeerPolicy::SameUidOrGroup` creates a `0750` socket directory and `0660`
/// Unix socket enforcing `SO_PEERCRED` UID/GID verification for separate-UID systemd deployments.
#[cfg(unix)]
#[tokio::test]
async fn keyd_unix_group_peer_policy_sets_0660_socket_and_serves_signing() -> TestResult {
    use std::os::unix::fs::PermissionsExt as _;

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let sock_dir = std::env::temp_dir().join(format!("ms-keyd-grp-{}-{nanos}", std::process::id()));
    let sock_path = sock_dir.join("keyd.sock");

    let provider = build_crypto_provider(true);
    let (dev_ck, _) = generate_dev_certificate(&["split.example.test".to_owned()], &provider)?;
    let mut store = miraserve_tls::KeydKeyStore::new();
    store.insert_certified_key(
        "split-default",
        vec!["split.example.test".to_owned()],
        true,
        dev_ck,
    )?;

    let running = miraserve_tls::KeydServer::start_with_options(
        miraserve_tls::KeydEndpoint::Unix(sock_path.clone()),
        store,
        false,
        None,
        miraserve_tls::KeydUnixPeerPolicy::SameUidOrGroup,
    )
    .await?;

    let sock_mode = std::fs::metadata(&sock_path)?.permissions().mode() & 0o777;
    assert_eq!(
        sock_mode, 0o660,
        "SameUidOrGroup keyd socket must be 0660, got {sock_mode:04o}"
    );
    let dir_mode = std::fs::metadata(&sock_dir)?.permissions().mode() & 0o777;
    assert_eq!(
        dir_mode & 0o007,
        0,
        "SameUidOrGroup keyd socket directory must have zero world permissions, got {dir_mode:04o}"
    );

    let client = miraserve_tls::KeydClient::new(miraserve_tls::KeydEndpoint::Unix(sock_path));
    let bundle = tokio::task::spawn_blocking(move || client.load_remote_certified_keys()).await??;
    assert!(bundle.default_cert.is_some());

    running.shutdown().await;
    let _ = std::fs::remove_dir_all(&sock_dir);
    Ok(())
}

/// Checks ARI scheduling, the renewal decision after removing the disk cache, wakeup on reload notification and TCP keyd signing.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn acme_ari_in_memory_reload_wake_and_keyd_burst_pool() -> TestResult {
    // 1. Zero ARI delay marks domain immediately due while honoring Retry-After as floor.
    let urgent = miraserve_tls::plan_ari_schedule(Duration::ZERO, Duration::from_secs(3600));
    assert!(
        urgent.renew_now,
        "zero ARI delay must mark domain due immediately"
    );
    assert_eq!(urgent.next_ari_poll_after, Duration::from_secs(3600));
    assert_eq!(urgent.wake_delay, Duration::ZERO);

    let deferred =
        miraserve_tls::plan_ari_schedule(Duration::from_secs(7200), Duration::from_secs(3600));
    assert!(!deferred.renew_now);
    assert_eq!(deferred.next_ari_poll_after, Duration::from_secs(3600));
    assert_eq!(deferred.wake_delay, Duration::from_secs(3600));

    let short_floor =
        miraserve_tls::plan_ari_schedule(Duration::from_secs(600), Duration::from_secs(10));
    assert_eq!(
        short_floor.next_ari_poll_after,
        Duration::from_secs(60),
        "Retry-After floor must be at least 60s"
    );

    // 2. Check the renewal decision after removing the disk cache.
    //    `run_renewal_loop_with_domains_and_notify` wakes on reload notification.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let acme_dir = std::env::temp_dir().join(format!("ms-acme-ari-{}-{nanos}", std::process::id()));
    let provider = build_crypto_provider(true);
    let acme_store = Arc::new(AcmeChallengeStore::new());
    let resolver = Arc::new(DynamicCertResolver::new(Arc::clone(&acme_store)));
    let manager = Arc::new(miraserve_tls::AcmeManager::new(
        miraserve_config::AcmeConfig {
            email: "ops@example.com".to_owned(),
            challenge: miraserve_config::AcmeChallenge::Http01,
            short_lived: false,
            ari: false,
            directory: None,
        },
        &acme_dir,
        acme_store,
        resolver,
        Arc::clone(&provider),
    ));

    // Seed a valid cert via `install_and_persist_certificate_pem` (exercising paired temp-file
    // persistence + live in-memory validity cache), verify `needs_renewal`
    // is false, then remove the disk `certs/` directory and
    // assert `needs_renewal` STILL returns false while the live in-memory cert is valid!
    let dev_pem = miraserve_tls::generate_dev_cert_pem(&["cached.example.com".to_owned()])?;
    let _ck = manager.install_and_persist_certificate_pem(
        "cached.example.com",
        &dev_pem.cert_pem,
        &dev_pem.key_pem,
    )?;
    assert!(
        !manager.needs_renewal("cached.example.com"),
        "freshly persisted ACME cert must not need immediate renewal"
    );
    std::fs::remove_dir_all(manager.certs_dir())?;
    assert!(
        !manager.needs_renewal("cached.example.com"),
        "expected the in-memory certificate to remain current after removing the disk cache"
    );
    let poll_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let poll_count_ref = Arc::clone(&poll_count);
    let reload_notify = Arc::new(tokio::sync::Notify::new());
    let (sd_tx, sd_rx) = tokio::sync::watch::channel(false);
    let loop_mgr = Arc::clone(&manager);
    let loop_notify = Arc::clone(&reload_notify);
    let loop_handle = tokio::spawn(async move {
        loop_mgr
            .run_renewal_loop_with_domains_and_notify(
                move || {
                    poll_count_ref.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                    Vec::new()
                },
                loop_notify,
                sd_rx,
            )
            .await;
    });
    // Wait briefly for initial iteration, then trigger reload_notify and check that the loop wakes
    // on reload notification.
    for _ in 0..40 {
        if poll_count.load(std::sync::atomic::Ordering::Acquire) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(poll_count.load(std::sync::atomic::Ordering::Acquire) >= 1);
    reload_notify.notify_one();
    for _ in 0..40 {
        if poll_count.load(std::sync::atomic::Ordering::Acquire) >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        poll_count.load(std::sync::atomic::Ordering::Acquire) >= 2,
        "expected a second ACME poll after reload notification"
    );
    let _ = sd_tx.send(true);
    let _ = loop_handle.await;
    let _ = std::fs::remove_dir_all(&acme_dir);

    // 3. Start 32 signing requests with fresh clients.
    let (ck, _) = generate_dev_certificate(&["burst.example.test".to_owned()], &provider)?;
    let mut store = miraserve_tls::KeydKeyStore::new();
    store.insert_certified_key("burst", vec!["burst.example.test".to_owned()], true, ck)?;
    let secret = miraserve_tls::generate_keyd_auth_secret()?;
    let running = miraserve_tls::KeydServer::start_with_auth(
        miraserve_tls::KeydEndpoint::LoopbackTcp("127.0.0.1:0".parse()?),
        store,
        false,
        Some(secret.clone()),
    )
    .await?;
    let endpoint = running.endpoint().clone();
    let mira_addr = match &endpoint {
        miraserve_tls::KeydEndpoint::LoopbackTcp(a) => *a,
        #[cfg(unix)]
        miraserve_tls::KeydEndpoint::Unix(_) => return Err("expected loopback TCP endpoint".into()),
    };

    // Build a valid RFC 8446 TLS 1.3 CertificateVerify message (98-byte context + 32-byte hash).
    let mut cv_msg = Vec::with_capacity(130);
    cv_msg.extend_from_slice(&[b' '; 64]);
    cv_msg.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
    cv_msg.extend_from_slice(&[0xAB_u8; 32]);

    // All 32 concurrent fresh TCP clients complete signing.
    let mut burst_handles = Vec::with_capacity(32);
    for _ in 0..32 {
        let ep = endpoint.clone();
        let sec = *secret;
        let msg = cv_msg.clone();
        burst_handles.push(tokio::task::spawn_blocking(move || {
            let c = miraserve_tls::KeydClient::with_auth_secret(ep, sec);
            c.request_signature(
                "burst",
                rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                &msg,
            )
        }));
    }
    for h in burst_handles {
        let sig = h.await??;
        assert!(!sig.is_empty());
    }

    // 3b. Sign with a clone of the warmed client after attempting 20 idle TCP connections.
    let warm_client = miraserve_tls::KeydClient::with_auth_secret(endpoint, *secret);
    let warm_c1 = warm_client.clone();
    let msg1 = cv_msg.clone();
    let first_sig = tokio::task::spawn_blocking(move || {
        warm_c1.request_signature(
            "burst",
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            &msg1,
        )
    })
    .await??;
    assert!(!first_sig.is_empty());

    let mut silent_peers = Vec::with_capacity(20);
    for _ in 0..20 {
        if let Ok(s) = tokio::net::TcpStream::connect(mira_addr).await {
            silent_peers.push(s);
        }
    }
    let warm_c2 = warm_client.clone();
    let msg2 = cv_msg.clone();
    let pooled_sig = tokio::task::spawn_blocking(move || {
        warm_c2.request_signature(
            "burst",
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            &msg2,
        )
    })
    .await??;
    assert!(!pooled_sig.is_empty());

    drop(silent_peers);
    running.shutdown().await;
    Ok(())
}

/// TLS, ACME, and keyd checks:
/// - `cached_cert_ari_id` reads the installed in-memory cert ID even
///   when disk files are absent or stale
/// - `persist_certificate` rolls back `.key` if renaming `.crt` fails
/// - `create_private_dir_all` tightens an existing `0755` directory to `0700`
/// - `resolve_unix_user_uid` rejects `0`/`root`, `SameUidOrPeerUid`
///   authorizes exact peer UID on Unix sockets, and `KeydClient` fails cleanly on missing socket.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn tls_acme_ari_rollback_dir_mode_and_keyd_peer_uid() -> TestResult {
    let provider = build_crypto_provider(true);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let base =
        std::env::temp_dir().join(format!("miraserve-tls-acme-{}-{nanos}", std::process::id()));
    create_test_dir_with_mode(&base, 0o755)?;

    // 1. Existing 0755 directory is tightened to 0700 by `create_private_dir_all`
    let acme_dir = base.join("acme");
    std::fs::create_dir_all(&acme_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&acme_dir, std::fs::Permissions::from_mode(0o755))?;
    }
    miraserve_tls::create_private_dir_all(&acme_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&acme_dir)?.permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o700,
            "create_private_dir_all must tighten pre-existing 0755 dir to 0700"
        );
    }

    // 2. `cached_cert_ari_id` reads in-memory cert ID even after disk files vanish
    let challenges = Arc::new(miraserve_tls::AcmeChallengeStore::new());
    let resolver = Arc::new(DynamicCertResolver::new(Arc::clone(&challenges)));
    let mgr = miraserve_tls::AcmeManager::new(
        miraserve_config::AcmeConfig {
            email: "ops@example.com".to_owned(),
            challenge: miraserve_config::AcmeChallenge::Http01,
            ari: true,
            short_lived: false,
            directory: None,
        },
        acme_dir.clone(),
        Arc::clone(&challenges),
        Arc::clone(&resolver),
        Arc::clone(&provider),
    );
    let mut ca_params = rcgen::CertificateParams::new(Vec::new())?;
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate()?;
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let mut leaf_params = rcgen::CertificateParams::new(vec!["ari-mem.example.test".to_owned()])?;
    leaf_params.use_authority_key_identifier_extension = true;
    let leaf_key = rcgen::KeyPair::generate()?;
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer)?;
    let leaf_chain_pem = format!("{}{}", leaf_cert.pem(), ca_cert.pem());
    mgr.install_and_persist_certificate_pem(
        "ari-mem.example.test",
        &leaf_chain_pem,
        &leaf_key.serialize_pem(),
    )?;
    let ari_before_delete = mgr.cached_cert_ari_id("ari-mem.example.test");
    assert!(
        ari_before_delete.is_some(),
        "expected ARI ID from installed CA-signed leaf cert"
    );
    // Delete on-disk cert/key: in-memory ARI ID must STILL be returned (no stale disk fallback!)
    let certs_dir = mgr.certs_dir();
    std::fs::remove_dir_all(&certs_dir)?;
    let ari_after_delete = mgr.cached_cert_ari_id("ari-mem.example.test");
    assert!(
        ari_after_delete.is_some(),
        "cached_cert_ari_id must read in-memory cert state even when disk persistence is missing"
    );

    // 3. If `.crt` rename fails (e.g. a directory obstructs `.crt`), `.key` is rolled
    //    back to the previous valid key instead of leaving a mismatched key/cert pair on disk!
    std::fs::create_dir_all(&certs_dir)?;
    let (_, pem_old) = generate_dev_certificate(&["rollback.example.test".to_owned()], &provider)?;
    mgr.install_and_persist_certificate_pem(
        "rollback.example.test",
        &pem_old.cert_pem,
        &pem_old.key_pem,
    )?;
    let mut key_file = None;
    let mut crt_file = None;
    for entry in std::fs::read_dir(&certs_dir)? {
        let p = entry?.path();
        match p.extension().and_then(std::ffi::OsStr::to_str) {
            Some("key") => key_file = Some(p),
            Some("crt") => crt_file = Some(p),
            _ => {}
        }
    }
    let key_file = key_file.ok_or("expected persisted .key file")?;
    let crt_file = crt_file.ok_or("expected persisted .crt file")?;
    let old_key_bytes = std::fs::read(&key_file)?;
    // Obstruct `.crt` with a directory so renaming the new temp `.crt` over it fails
    std::fs::remove_file(&crt_file)?;
    std::fs::create_dir_all(&crt_file)?;
    let (_, pem_new) = generate_dev_certificate(&["rollback.example.test".to_owned()], &provider)?;
    let persist_res = mgr.install_and_persist_certificate_pem(
        "rollback.example.test",
        &pem_new.cert_pem,
        &pem_new.key_pem,
    );
    assert!(
        persist_res.is_ok(),
        "Expected bundle persistence and a warning for the legacy certificate path: {persist_res:?}"
    );
    assert_eq!(
        std::fs::read(&key_file)?,
        old_key_bytes,
        "prior .key must still be rolled back intact when legacy .crt rename fails"
    );

    // 4. Unix peer-UID resolution & SameUidOrPeerUid policy
    #[cfg(unix)]
    {
        assert!(miraserve_tls::resolve_unix_user_uid("0").is_err());
        assert!(miraserve_tls::resolve_unix_user_uid("root").is_err());
        assert!(miraserve_tls::resolve_unix_user_uid("nonexistent-user-xyz-999999").is_err());
        assert_eq!(miraserve_tls::resolve_unix_user_uid("65534")?, 65534);

        let sock_path =
            std::path::PathBuf::from(format!("/tmp/ms-tls-uid-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock_path);
        let (ck, _) = generate_dev_certificate(&["peer.example.test".to_owned()], &provider)?;
        let mut store = miraserve_tls::KeydKeyStore::new();
        store.insert_certified_key("peer", vec!["peer.example.test".to_owned()], true, ck)?;
        let running = miraserve_tls::KeydServer::start_with_options(
            miraserve_tls::KeydEndpoint::Unix(sock_path.clone()),
            store,
            false,
            None,
            miraserve_tls::KeydUnixPeerPolicy::SameUidOrPeerUid(65534),
        )
        .await?;
        let client =
            miraserve_tls::KeydClient::new(miraserve_tls::KeydEndpoint::Unix(sock_path.clone()));
        let keys =
            tokio::task::spawn_blocking(move || client.load_remote_certified_keys()).await??;
        assert_eq!(keys.host_certs.len(), 1);
        running.shutdown().await;
        let _ = std::fs::remove_file(&sock_path);

        // Missing socket fails cleanly via bounded connect_unix_with_timeout
        let missing_client = miraserve_tls::KeydClient::new(miraserve_tls::KeydEndpoint::Unix(
            std::path::PathBuf::from(format!("/tmp/ms-tls-miss-{}.sock", std::process::id())),
        ));
        let miss_res =
            tokio::task::spawn_blocking(move || missing_client.load_remote_certified_keys())
                .await?;
        assert!(miss_res.is_err());
    }

    let _ = std::fs::remove_dir_all(&base);
    Ok(())
}

/// TLS, ACME, and keyd checks:
/// - `write_secret_file` preserves an existing `0750` parent directory mode.
/// - Crash-atomic `.bundle.pem` survives corrupted `.crt`/`.key` pairs on reload.
/// - Checks renewal decisions, counts supervisor passes after a 200 ms sleep, and checks that a
///   configuration-change notification ends the supervisor.
/// - Live Unix `KeydServer` with `ExactPeerUid` rejects an unauthorized UID via kernel
///   `SO_PEERCRED`/`LOCAL_PEERCRED` while admitting the exact authorized UID.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn tls_acme_loop_bundle_atomicity_and_keyd_peer_rejection() -> TestResult {
    let provider = build_crypto_provider(true);
    let base = std::env::temp_dir().join(format!(
        "miraserve-tls-keyd-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_nanos()
    ));
    create_test_dir_with_mode(&base, 0o755)?;

    // 1. `write_secret_file` must NEVER chmod a pre-existing `0750` parent directory!
    let shared_certs = base.join("shared-certs");
    std::fs::create_dir_all(&shared_certs)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&shared_certs, std::fs::Permissions::from_mode(0o750))?;
        let key_out = shared_certs.join("starter.key");
        miraserve_tls::write_secret_file(&key_out, b"dummy-secret-key\n")?;
        let dir_mode = std::fs::metadata(&shared_certs)?.permissions().mode() & 0o777;
        let file_mode = std::fs::metadata(&key_out)?.permissions().mode() & 0o777;
        assert_eq!(
            dir_mode, 0o750,
            "write_secret_file must not tighten pre-existing 0750 parent dir"
        );
        assert_eq!(file_mode, 0o600, "secret file itself must be 0600");
    }

    // 2. Crash-atomic `.bundle.pem` recovers cleanly even if `.crt`/`.key` are corrupted.
    let acme_dir = base.join("acme-state");
    let challenges = Arc::new(AcmeChallengeStore::new());
    let resolver = Arc::new(DynamicCertResolver::new(Arc::clone(&challenges)));
    let acme_cfg = miraserve_config::AcmeConfig {
        email: "ops@example.test".to_owned(),
        challenge: miraserve_config::AcmeChallenge::Http01,
        directory: Some("https://127.0.0.1:1/acme/directory".to_owned()),
        short_lived: false,
        ari: false,
    };
    let mgr = Arc::new(miraserve_tls::AcmeManager::new(
        acme_cfg.clone(),
        acme_dir.clone(),
        Arc::clone(&challenges),
        Arc::clone(&resolver),
        Arc::clone(&provider),
    ));

    let make_cert = |domain: &str,
                     not_after_offset_secs: u64|
     -> Result<(String, String), Box<dyn std::error::Error>> {
        let mut params = rcgen::CertificateParams::new(vec![domain.to_owned()])?;
        let now = std::time::SystemTime::now();
        params.not_before = (now - Duration::from_hours(24)).into();
        params.not_after = (now + Duration::from_secs(not_after_offset_secs)).into();
        let key = rcgen::KeyPair::generate()?;
        let cert = params.self_signed(&key)?;
        Ok((cert.pem(), key.serialize_pem()))
    };

    let (fresh_cert_pem, fresh_key_pem) = make_cert("bundle.example.test", 80 * 86_400)?;
    mgr.install_and_persist_certificate_pem(
        "bundle.example.test",
        &fresh_cert_pem,
        &fresh_key_pem,
    )?;

    // Corrupt `.crt` and `.key` to simulate a mid-rename crash while `.bundle.pem` is intact.
    let certs_dir = mgr.certs_dir();
    let mut saw_bundle = false;
    for entry in std::fs::read_dir(&certs_dir)? {
        let p = entry?.path();
        let name = p
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .unwrap_or("");
        if name.ends_with(".bundle.pem") {
            saw_bundle = true;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                assert_eq!(std::fs::metadata(&p)?.permissions().mode() & 0o777, 0o600);
            }
        } else if p
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("crt") || e.eq_ignore_ascii_case("key"))
        {
            std::fs::write(&p, b"CORRUPTED-HALF-WRITE")?;
        }
    }
    assert!(saw_bundle, "expected crash-atomic .bundle.pem file");

    // Fresh resolver + manager must recover the certificate solely from `.bundle.pem`!
    let challenges2 = Arc::new(AcmeChallengeStore::new());
    let resolver2 = Arc::new(DynamicCertResolver::new(Arc::clone(&challenges2)));
    let mgr2 = Arc::new(miraserve_tls::AcmeManager::new(
        acme_cfg.clone(),
        acme_dir.clone(),
        Arc::clone(&challenges2),
        Arc::clone(&resolver2),
        Arc::clone(&provider),
    ));
    mgr2.load_cached_certificates(&["bundle.example.test".to_owned()]);
    assert!(
        !mgr2.needs_renewal("bundle.example.test"),
        "fresh .bundle.pem must load cleanly despite corrupted .crt/.key"
    );

    // 3. Stale expiring cert on disk + fresh in-memory cert (failed disk write) ->
    //    `needs_renewal` uses the fresher in-memory validity and returns `false`!
    let (stale_cert_pem, stale_key_pem) = make_cert("memfresh.example.test", 3600)?;
    mgr.install_and_persist_certificate_pem(
        "memfresh.example.test",
        &stale_cert_pem,
        &stale_key_pem,
    )?;
    assert!(
        mgr.needs_renewal("memfresh.example.test"),
        "expiring 1h cert should need renewal"
    );
    // Simulate a fresh cert installed in memory whose disk write failed by obstructing the
    // `.bundle.pem` target with a directory so `fs::rename` fails with EISDIR/EEXIST (works
    // portably and regardless of UID; `install_and_persist_certificate_pem` installs in-memory
    // BEFORE persisting to disk).
    let stale_bundle_path = std::fs::read_dir(&certs_dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| {
            p.file_name()
                .and_then(std::ffi::OsStr::to_str)
                .is_some_and(|n| {
                    n.starts_with("memfresh.example.test") && n.ends_with(".bundle.pem")
                })
        })
        .ok_or("expected memfresh .bundle.pem")?;
    let saved_stale_bundle = std::fs::read(&stale_bundle_path)?;
    std::fs::remove_file(&stale_bundle_path)?;
    std::fs::create_dir_all(&stale_bundle_path)?;
    let (mem_fresh_cert, mem_fresh_key) = make_cert("memfresh.example.test", 80 * 86_400)?;
    let res = mgr.install_and_persist_certificate_pem(
        "memfresh.example.test",
        &mem_fresh_cert,
        &mem_fresh_key,
    );
    std::fs::remove_dir_all(&stale_bundle_path)?;
    // Restore the stale bundle on disk so disk is strictly older than memory!
    std::fs::write(&stale_bundle_path, &saved_stale_bundle)?;
    assert!(
        res.is_err(),
        "disk write should fail when .bundle.pem is obstructed by a directory"
    );
    assert!(
        !mgr.needs_renewal("memfresh.example.test"),
        "needs_renewal must honor fresher in-memory cert after failed disk write"
    );

    // 4. Run the REAL `run_renewal_loop_with_reload_check` supervisor with
    //    both domains (one where memory is fresher than disk, one where disk is fresher than
    //    memory). Verify it does NOT busy-loop (`domains_fn` called at most twice over
    //    200ms) and exits cleanly when `reload_notify` fires with `config_changed_fn == true`!
    // Create a second domain where disk is fresher than memory:
    let (disk_fresh_cert, disk_fresh_key) = make_cert("diskfresh.example.test", 80 * 86_400)?;
    mgr.install_and_persist_certificate_pem(
        "diskfresh.example.test",
        &disk_fresh_cert,
        &disk_fresh_key,
    )?;
    let fresh_bundle_path = std::fs::read_dir(&certs_dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| {
            p.file_name()
                .and_then(std::ffi::OsStr::to_str)
                .is_some_and(|n| {
                    n.starts_with("diskfresh.example.test") && n.ends_with(".bundle.pem")
                })
        })
        .ok_or("expected diskfresh .bundle.pem")?;
    let saved_fresh_bundle = std::fs::read(&fresh_bundle_path)?;
    std::fs::remove_file(&fresh_bundle_path)?;
    std::fs::create_dir_all(&fresh_bundle_path)?;
    let (old_mem_cert, old_mem_key) = make_cert("diskfresh.example.test", 3600)?;
    let _ = mgr.install_and_persist_certificate_pem(
        "diskfresh.example.test",
        &old_mem_cert,
        &old_mem_key,
    );
    std::fs::remove_dir_all(&fresh_bundle_path)?;
    std::fs::write(&fresh_bundle_path, &saved_fresh_bundle)?;
    assert!(
        !mgr.needs_renewal("diskfresh.example.test"),
        "fresher disk cert must satisfy needs_renewal"
    );

    let loop_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let loop_calls_c = Arc::clone(&loop_calls);
    let reload_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reload_flag_c = Arc::clone(&reload_flag);
    let reload_notify = Arc::new(tokio::sync::Notify::new());
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let loop_handle = tokio::spawn(Arc::clone(&mgr).run_renewal_loop_with_reload_check(
        move || {
            loop_calls_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            vec![
                "memfresh.example.test".to_owned(),
                "diskfresh.example.test".to_owned(),
            ]
        },
        move || reload_flag_c.load(std::sync::atomic::Ordering::SeqCst),
        Arc::clone(&reload_notify),
        shutdown_rx,
    ));

    tokio::time::sleep(Duration::from_millis(200)).await;
    let calls_during_idle = loop_calls.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        calls_during_idle <= 2,
        "ACME supervisor loop spun excessively ({calls_during_idle} passes in 200ms)"
    );

    // Trigger config-changed reload: supervisor must wake and exit cleanly!
    reload_flag.store(true, std::sync::atomic::Ordering::SeqCst);
    reload_notify.notify_one();
    tokio::time::timeout(Duration::from_secs(2), loop_handle)
        .await
        .map_err(
            |_| "ACME supervisor did not exit within the test timeout after ACME config reload",
        )??;
    drop(shutdown_tx);

    // 5. Live Unix socket peer-UID rejection via real kernel peer_cred!
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let my_uid = std::fs::metadata(&base)?.uid();
        let other_uid = if my_uid == 65534 { 65533 } else { 65534 };

        let sock_reject =
            std::path::PathBuf::from(format!("/tmp/ms-tls-rej-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock_reject);
        let (ck, _) = generate_dev_certificate(&["uid.example.test".to_owned()], &provider)?;
        let mut store = miraserve_tls::KeydKeyStore::new();
        store.insert_certified_key("uid", vec!["uid.example.test".to_owned()], true, ck.clone())?;
        let running_rej = miraserve_tls::KeydServer::start_with_options(
            miraserve_tls::KeydEndpoint::Unix(sock_reject.clone()),
            store,
            false,
            None,
            miraserve_tls::KeydUnixPeerPolicy::ExactPeerUid(other_uid),
        )
        .await?;
        let client_rej =
            miraserve_tls::KeydClient::new(miraserve_tls::KeydEndpoint::Unix(sock_reject.clone()));
        let rej_res =
            tokio::task::spawn_blocking(move || client_rej.load_remote_certified_keys()).await?;
        assert!(
            rej_res.is_err(),
            "keyd ExactPeerUid({other_uid}) must reject connecting process UID {my_uid} via kernel peer_cred!"
        );
        running_rej.shutdown().await;
        let _ = std::fs::remove_file(&sock_reject);

        // Now authorize exact current UID -> must succeed!
        let sock_ok =
            std::path::PathBuf::from(format!("/tmp/ms-tls-ok-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock_ok);
        let mut store_ok = miraserve_tls::KeydKeyStore::new();
        store_ok.insert_certified_key("uid", vec!["uid.example.test".to_owned()], true, ck)?;
        let running_ok = miraserve_tls::KeydServer::start_with_options(
            miraserve_tls::KeydEndpoint::Unix(sock_ok.clone()),
            store_ok,
            false,
            None,
            miraserve_tls::KeydUnixPeerPolicy::ExactPeerUid(my_uid),
        )
        .await?;
        let client_ok =
            miraserve_tls::KeydClient::new(miraserve_tls::KeydEndpoint::Unix(sock_ok.clone()));
        let ok_bundle =
            tokio::task::spawn_blocking(move || client_ok.load_remote_certified_keys()).await??;
        assert_eq!(ok_bundle.host_certs.len(), 1);
        running_ok.shutdown().await;
        let _ = std::fs::remove_file(&sock_ok);
    }

    let _ = std::fs::remove_dir_all(&base);
    Ok(())
}

/// Switching ACME directory URL (staging -> production) or account email isolates
/// `account.json` and `certs/` under deterministic SHA-256 scoped subdirectories so staging certs
/// and credentials are NEVER reused after switching to production.
#[test]
fn acme_directory_and_account_switches_isolate_state_and_certs() -> TestResult {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let state_dir = std::env::temp_dir().join(format!(
        "miraserve-acme-switch-{}-{nanos}",
        std::process::id()
    ));
    let provider = build_crypto_provider(true);
    let challenges = Arc::new(AcmeChallengeStore::new());

    let staging_cfg = miraserve_config::AcmeConfig {
        email: "ops@example.com".to_owned(),
        challenge: miraserve_config::AcmeChallenge::TlsAlpn01,
        ari: false,
        short_lived: false,
        directory: Some("https://acme-staging-v02.api.letsencrypt.org/directory".to_owned()),
    };
    let prod_cfg = miraserve_config::AcmeConfig {
        email: "ops@example.com".to_owned(),
        challenge: miraserve_config::AcmeChallenge::TlsAlpn01,
        ari: false,
        short_lived: false,
        directory: None,
    };
    let other_email_cfg = miraserve_config::AcmeConfig {
        email: "secops@example.com".to_owned(),
        ..prod_cfg.clone()
    };

    let staging_mgr = miraserve_tls::AcmeManager::new(
        staging_cfg,
        state_dir.clone(),
        Arc::clone(&challenges),
        Arc::new(DynamicCertResolver::new(Arc::clone(&challenges))),
        Arc::clone(&provider),
    );
    let prod_mgr = miraserve_tls::AcmeManager::new(
        prod_cfg,
        state_dir.clone(),
        Arc::clone(&challenges),
        Arc::new(DynamicCertResolver::new(Arc::clone(&challenges))),
        Arc::clone(&provider),
    );
    let other_email_mgr = miraserve_tls::AcmeManager::new(
        other_email_cfg,
        state_dir.clone(),
        Arc::clone(&challenges),
        Arc::new(DynamicCertResolver::new(Arc::clone(&challenges))),
        Arc::clone(&provider),
    );

    assert_ne!(
        staging_mgr.scoped_state_dir(),
        prod_mgr.scoped_state_dir(),
        "staging and production ACME directories must use separate state directories"
    );
    assert_eq!(
        prod_mgr.scoped_state_dir(),
        other_email_mgr.scoped_state_dir(),
        "changing contact email within the same ACME directory must keep the same cert cache directory"
    );
    assert_ne!(
        prod_mgr.account_path(),
        other_email_mgr.account_path(),
        "distinct ACME account emails must use separate account credential files"
    );

    let (_, staging_pem) =
        generate_dev_certificate(&["switch.example.test".to_owned()], &provider)?;
    staging_mgr.install_and_persist_certificate_pem(
        "switch.example.test",
        &staging_pem.cert_pem,
        &staging_pem.key_pem,
    )?;
    assert!(!staging_mgr.needs_renewal("switch.example.test"));

    // Production manager MUST NOT load or trust the staging cert on disk!
    prod_mgr.load_cached_certificates(&["switch.example.test".to_owned()]);
    assert!(
        prod_mgr.needs_renewal("switch.example.test"),
        "switching from staging to production MUST require a fresh production certificate"
    );

    let _ = std::fs::remove_dir_all(&state_dir);
    Ok(())
}

/// Upgrading from the legacy flat ACME layout (`<state>/account.json` +
/// `<state>/certs/`) seamlessly adopts matching-directory state on first access, refuses to adopt
/// mismatched-directory state (e.g. production certs into staging), and preserves valid cached
/// certificates across a contact-email change without re-issuing.
#[test]
#[allow(clippy::too_many_lines)]
fn acme_migrates_legacy_4bd1f41_layout_and_preserves_certs_across_email_change() -> TestResult {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let base = std::env::temp_dir().join(format!(
        "miraserve-acme-migrate-{}-{nanos}",
        std::process::id()
    ));
    let seed_state = base.join("seed");
    let legacy_state = base.join("legacy-upgrade");
    let provider = build_crypto_provider(true);
    let challenges = Arc::new(AcmeChallengeStore::new());

    let prod_cfg = miraserve_config::AcmeConfig {
        email: "ops@example.com".to_owned(),
        challenge: miraserve_config::AcmeChallenge::TlsAlpn01,
        ari: false,
        short_lived: false,
        directory: None,
    };
    let staging_cfg = miraserve_config::AcmeConfig {
        directory: Some("https://acme-staging-v02.api.letsencrypt.org/directory".to_owned()),
        ..prod_cfg.clone()
    };
    let new_email_prod_cfg = miraserve_config::AcmeConfig {
        email: "secops@example.com".to_owned(),
        ..prod_cfg.clone()
    };

    // 1. Seed a real `.bundle.pem` / `.crt` / `.key` file set, then place it into the exact
    //    `4bd1f41` flat layout (`<state>/account.json` + `<state>/certs/`).
    let seed_mgr = miraserve_tls::AcmeManager::new(
        prod_cfg.clone(),
        seed_state.clone(),
        Arc::clone(&challenges),
        Arc::new(DynamicCertResolver::new(Arc::clone(&challenges))),
        Arc::clone(&provider),
    );
    let (_, cert_pem) = generate_dev_certificate(&["upgrade.example.test".to_owned()], &provider)?;
    seed_mgr.install_and_persist_certificate_pem(
        "upgrade.example.test",
        &cert_pem.cert_pem,
        &cert_pem.key_pem,
    )?;

    let legacy_certs = legacy_state.join("certs");
    std::fs::create_dir_all(&legacy_certs)?;
    for entry in std::fs::read_dir(seed_mgr.certs_dir())? {
        let entry = entry?;
        std::fs::copy(entry.path(), legacy_certs.join(entry.file_name()))?;
    }
    std::fs::write(
        legacy_state.join("account.json"),
        r#"{"id":"https://acme-v02.api.letsencrypt.org/acme/acct/42","key_pkcs8":"AA==","directory":"https://acme-v02.api.letsencrypt.org/directory"}"#,
    )?;

    // 2. A staging manager MUST NOT adopt legacy production certs or account.json!
    let staging_resolver = Arc::new(DynamicCertResolver::new(Arc::clone(&challenges)));
    let staging_mgr = miraserve_tls::AcmeManager::new(
        staging_cfg,
        legacy_state.clone(),
        Arc::clone(&challenges),
        Arc::clone(&staging_resolver),
        Arc::clone(&provider),
    );
    staging_mgr.load_cached_certificates(&["upgrade.example.test".to_owned()]);
    assert!(
        staging_mgr.needs_renewal("upgrade.example.test"),
        "staging manager must NOT adopt legacy production ACME certificates"
    );
    assert!(
        legacy_state.join("account.json").is_file(),
        "legacy production account.json must stay untouched when staging loads"
    );

    // 3. A production manager seamlessly migrates the `4bd1f41` layout on first load!
    let prod_resolver = Arc::new(DynamicCertResolver::new(Arc::clone(&challenges)));
    let prod_mgr = miraserve_tls::AcmeManager::new(
        prod_cfg,
        legacy_state.clone(),
        Arc::clone(&challenges),
        Arc::clone(&prod_resolver),
        Arc::clone(&provider),
    );
    prod_mgr.load_cached_certificates(&["upgrade.example.test".to_owned()]);
    assert!(
        !prod_mgr.needs_renewal("upgrade.example.test"),
        "production manager must adopt legacy 4bd1f41 certs without re-issuing"
    );
    assert!(
        prod_mgr.account_path().is_file(),
        "legacy account.json must be migrated to account_path()"
    );
    assert!(
        !legacy_state.join("account.json").exists(),
        "legacy flat account.json must be moved (no stale secret copy left behind)"
    );

    // 4. Changing only the contact email MUST keep the cached certificate without re-issuing,
    //    while storing the new email's account credentials at a distinct account_path().
    let new_email_resolver = Arc::new(DynamicCertResolver::new(Arc::clone(&challenges)));
    let new_email_mgr = miraserve_tls::AcmeManager::new(
        new_email_prod_cfg,
        legacy_state.clone(),
        Arc::clone(&challenges),
        Arc::clone(&new_email_resolver),
        Arc::clone(&provider),
    );
    new_email_mgr.load_cached_certificates(&["upgrade.example.test".to_owned()]);
    assert!(
        !new_email_mgr.needs_renewal("upgrade.example.test"),
        "changing contact email alone must preserve cached certs with zero re-issuance"
    );
    assert_ne!(
        prod_mgr.account_path(),
        new_email_mgr.account_path(),
        "email change must isolate account credentials"
    );

    let _ = std::fs::remove_dir_all(&base);
    Ok(())
}

/// ARI queries run concurrently up to `MAX_CONCURRENT_ARI_QUERIES` (8), enforce per-query
/// timeouts without head-of-line blocking, and back off exponentially from 15 min to 4 h cap.
#[tokio::test]
async fn acme_ari_bounded_concurrency_timeout_and_exponential_backoff() -> TestResult {
    use std::sync::atomic::{AtomicUsize, Ordering};

    // Count live query futures with a drop guard so a query cancelled by the per-query
    // timeout is decremented too. Query 3 times out while 12 more are still queued.
    struct LiveGuard(Arc<AtomicUsize>);
    impl Drop for LiveGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    assert_eq!(miraserve_tls::MAX_CONCURRENT_ARI_QUERIES, 8);
    assert_eq!(miraserve_tls::ARI_QUERY_TIMEOUT, Duration::from_secs(10));

    let in_flight = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let targets: Vec<usize> = (0..20).collect();

    let in_flight_c = Arc::clone(&in_flight);
    let peak_c = Arc::clone(&peak);
    let started = std::time::Instant::now();
    let results = miraserve_tls::run_bounded_ari_queries(
        targets,
        miraserve_tls::MAX_CONCURRENT_ARI_QUERIES,
        Duration::from_millis(80),
        move |idx| {
            let cur = Arc::clone(&in_flight_c);
            let max_seen = Arc::clone(&peak_c);
            async move {
                let active = cur.fetch_add(1, Ordering::SeqCst) + 1;
                let _live = LiveGuard(Arc::clone(&cur));
                max_seen.fetch_max(active, Ordering::SeqCst);
                if idx == 3 {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                } else {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                idx
            }
        },
    )
    .await;

    assert!(
        started.elapsed() < Duration::from_secs(2),
        "ARI batch reached or exceeded two seconds"
    );
    let observed_peak = peak.load(Ordering::SeqCst);
    assert!(
        (2..=miraserve_tls::MAX_CONCURRENT_ARI_QUERIES).contains(&observed_peak),
        "expected concurrent ARI queries bounded by 8 (got peak={observed_peak})"
    );
    assert_eq!(
        in_flight.load(Ordering::SeqCst),
        0,
        "every query future, including the timed-out one, must be dropped after the batch"
    );
    assert_eq!(results.len(), 20);
    assert_eq!(results.iter().filter(|(_, r)| r.is_err()).count(), 1);

    let mut streaks = std::collections::HashMap::new();
    for mins in [15_u64, 30, 60, 120, 240, 240, 240] {
        let d = miraserve_tls::next_ari_error_backoff(&mut streaks, "api.example.test");
        assert_eq!(d, Duration::from_mins(mins));
    }
    Ok(())
}

/// Checks a stalled Unix keyd probe with a 120 ms I/O timeout and a two-second elapsed-time
/// threshold.
#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn keyd_current_thread_runtime_checks_stalled_and_live_unix_probes() -> TestResult {
    let provider = build_crypto_provider(true);
    let (ck, _) = generate_dev_certificate(&["ct-keyd.example.test".to_owned()], &provider)?;
    // The fixture owns its socket directory. It is made sticky + world-writable
    // like `/tmp` to prove keyd leaves a shared socket parent's mode untouched.
    let sock_dir = std::path::PathBuf::from(format!("/tmp/ms-keyd-timeout-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&sock_dir);
    std::fs::create_dir_all(&sock_dir)?;
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o1777))?;
    }
    let sock_ok = sock_dir.join("ok.sock");

    let mut store = miraserve_tls::KeydKeyStore::new();
    store.insert_certified_key("ct", vec!["ct-keyd.example.test".to_owned()], true, ck)?;
    let running = miraserve_tls::KeydServer::start(
        miraserve_tls::KeydEndpoint::Unix(sock_ok.clone()),
        store,
        false,
    )
    .await?;

    let sock_stall = sock_dir.join("stall.sock");
    let _ = std::fs::remove_file(&sock_stall);
    let stall_listener = std::os::unix::net::UnixListener::bind(&sock_stall)?;
    let client_stall =
        miraserve_tls::KeydClient::new(miraserve_tls::KeydEndpoint::Unix(sock_stall.clone()))
            .with_io_timeout(Duration::from_millis(120));

    // Exercises the exact `RuntimeFlavor::CurrentThread` branch directly without panicking!
    let started = std::time::Instant::now();
    let stall_res = client_stall.probe_access();
    assert!(
        stall_res.is_err(),
        "expected the stalled keyd probe to fail"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "stalled keyd probe reached or exceeded two seconds: {:?}",
        started.elapsed()
    );

    let client_ok =
        miraserve_tls::KeydClient::new(miraserve_tls::KeydEndpoint::Unix(sock_ok.clone()))
            .with_io_timeout(Duration::from_secs(2));
    let ok_count = tokio::task::spawn_blocking(move || client_ok.probe_access()).await??;
    assert_eq!(ok_count, 1);
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&sock_dir)?.permissions().mode() & 0o7777;
        assert_eq!(
            mode, 0o1777,
            "keyd must not chmod a pre-existing sticky shared socket parent, got {mode:04o}"
        );
    }

    drop(stall_listener);
    running.shutdown().await;
    let _ = std::fs::remove_dir_all(&sock_dir);
    Ok(())
}

/// Private ACME state must never stay in a directory other users can create
/// entries in. A pre-existing sticky world-writable (`1777`) ACME directory is tightened to
/// `0700` (and a legacy `0755` one too).
#[cfg(unix)]
#[test]
fn acme_private_dir_tightens_sticky_and_legacy_modes_to_0700() -> TestResult {
    use std::os::unix::fs::PermissionsExt as _;

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let base = std::env::temp_dir().join(format!(
        "miraserve-acme-mode-{}-{nanos}",
        std::process::id()
    ));
    create_test_dir_with_mode(&base, 0o755)?;
    for (name, initial) in [("sticky", 0o1777_u32), ("legacy", 0o755)] {
        let dir = base.join(name);
        std::fs::create_dir_all(&dir)?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(initial))?;
        miraserve_tls::create_private_dir_all(&dir)?;
        let mode = std::fs::metadata(&dir)?.permissions().mode() & 0o7777;
        assert_eq!(
            mode, 0o700,
            "ACME state dir with initial mode {initial:04o} must become 0700, got {mode:04o}"
        );
    }
    let _ = std::fs::remove_dir_all(&base);
    Ok(())
}

/// `create_private_dir_all` and `AcmeManager` must:
/// 1. tighten and migrate a dedicated legacy directory (mode `0755`),
/// 2. refuse a symlinked leaf (and symlinked intermediate component) BEFORE migration or
///    credential/certificate reads, leaving the target untouched, and
/// 3. return an explicit `Err` on metadata/open failure (`ENOTDIR`, `EACCES`).
#[cfg(unix)]
#[tokio::test]
async fn acme_private_dir_rejects_symlink_leaf_metadata_failure_and_migrates_legacy() -> TestResult
{
    use std::os::unix::fs::PermissionsExt as _;

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let base = std::env::temp_dir().join(format!(
        "miraserve-acme-priv-{}-{nanos}",
        std::process::id()
    ));
    create_test_dir_with_mode(&base, 0o755)?;
    let provider = build_crypto_provider(true);
    let challenges = Arc::new(AcmeChallengeStore::new());
    let make_mgr = |state_dir: &std::path::Path| {
        let resolver = Arc::new(DynamicCertResolver::new(Arc::clone(&challenges)));
        let acme_cfg = miraserve_config::AcmeConfig {
            email: "ops@example.test".to_owned(),
            challenge: miraserve_config::AcmeChallenge::TlsAlpn01,
            directory: Some("https://acme-staging-v02.api.letsencrypt.org/directory".to_owned()),
            ari: false,
            short_lived: false,
        };
        miraserve_tls::AcmeManager::new(
            acme_cfg,
            state_dir.to_path_buf(),
            Arc::clone(&challenges),
            resolver,
            Arc::clone(&provider),
        )
    };
    let legacy_json = r#"{"id":"https://acme-staging-v02.api.letsencrypt.org/acme/acct/1","key_pkcs8":"AA==","directory":"https://acme-staging-v02.api.letsencrypt.org/directory"}"#;

    // 1. Dedicated legacy directory (mode 0755) is tightened to 0700 and migrates cleanly.
    let legacy_dir = base.join("legacy-0755");
    std::fs::create_dir_all(&legacy_dir)?;
    std::fs::set_permissions(&legacy_dir, std::fs::Permissions::from_mode(0o755))?;
    std::fs::write(legacy_dir.join("account.json"), legacy_json)?;
    let legacy_mgr = make_mgr(&legacy_dir);
    legacy_mgr.load_cached_certificates(&[]);
    assert_eq!(
        std::fs::symlink_metadata(&legacy_dir)?.permissions().mode() & 0o7777,
        0o700,
        "dedicated legacy ACME state dir must be tightened to 0700"
    );
    assert!(!legacy_dir.join("account.json").exists());
    assert!(legacy_mgr.account_path().is_file());

    // 2. Symlinked leaf pointing to a world-writable 0777 target MUST be refused BEFORE any
    //    chmod, migration, or credential read.
    let linked_target = base.join("world-writable-target");
    std::fs::create_dir_all(&linked_target)?;
    std::fs::set_permissions(&linked_target, std::fs::Permissions::from_mode(0o777))?;
    std::fs::write(linked_target.join("account.json"), legacy_json)?;
    let leaf_link = base.join("acme-leaf-link");
    std::os::unix::fs::symlink(&linked_target, &leaf_link)?;
    assert!(miraserve_tls::create_private_dir_all(&leaf_link).is_err());
    let link_mgr = make_mgr(&leaf_link);
    assert!(link_mgr.load_or_create_account().await.is_err());
    link_mgr.load_cached_certificates(&["example.test".to_owned()]);
    assert!(linked_target.join("account.json").is_file());
    assert_eq!(
        std::fs::symlink_metadata(&linked_target)?
            .permissions()
            .mode()
            & 0o7777,
        0o777,
        "symlinked target directory permissions must not be modified through the link"
    );
    assert!(miraserve_tls::create_private_dir_all(&leaf_link.join("nested-sub")).is_err());
    assert!(!linked_target.join("nested-sub").exists());

    // 3. Metadata/open failure (`ENOTDIR` under a regular file, and `EACCES` under a 0000 parent).
    let file_as_parent = base.join("not-a-dir");
    std::fs::write(&file_as_parent, b"regular file")?;
    assert!(miraserve_tls::create_private_dir_all(&file_as_parent.join("acme")).is_err());

    let locked_parent = base.join("locked-0000");
    std::fs::create_dir_all(&locked_parent)?;
    std::fs::set_permissions(&locked_parent, std::fs::Permissions::from_mode(0o000))?;
    let eacces_res = miraserve_tls::create_private_dir_all(&locked_parent.join("acme"));
    std::fs::set_permissions(&locked_parent, std::fs::Permissions::from_mode(0o700))?;
    let running_as_root = std::fs::read_to_string("/proc/self/status")
        .is_ok_and(|s| s.lines().any(|l| l.starts_with("Uid:\t0\t")));
    if !running_as_root {
        assert!(
            eacces_res.is_err(),
            "EACCES on an unreadable parent must return Err"
        );
    }

    let _ = std::fs::remove_dir_all(&base);
    Ok(())
}

/// A same-UID Unix keyd server in a trusted private runtime directory
/// tightens its parent directory to `0700` and serves clients after authenticating the daemon's
/// UID via `peer_cred`.
#[cfg(unix)]
#[tokio::test]
async fn keyd_trusted_private_parent_tightens_to_0700_and_serves() -> TestResult {
    use std::os::unix::fs::PermissionsExt as _;

    let sock_dir = std::path::PathBuf::from(format!("/tmp/ms-keyd-priv-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&sock_dir);
    std::fs::create_dir_all(&sock_dir)?;
    std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o755))?;
    let sock_path = sock_dir.join("keyd.sock");

    let provider = build_crypto_provider(true);
    let (ck, _) = generate_dev_certificate(&["keyd-priv.example.test".to_owned()], &provider)?;
    let mut store = miraserve_tls::KeydKeyStore::new();
    store.insert_certified_key("priv", vec!["keyd-priv.example.test".to_owned()], true, ck)?;

    let endpoint = miraserve_tls::KeydEndpoint::Unix(sock_path.clone());
    let running = miraserve_tls::KeydServer::start(endpoint.clone(), store, false).await?;

    let mode = std::fs::symlink_metadata(&sock_dir)?.permissions().mode() & 0o7777;
    assert_eq!(
        mode, 0o700,
        "trusted private keyd runtime directory must be tightened to 0700, got {mode:04o}"
    );

    let client = miraserve_tls::KeydClient::new(endpoint);
    let resolver = Arc::new(DynamicCertResolver::new(
        Arc::new(AcmeChallengeStore::new()),
    ));
    let loaded = tokio::task::spawn_blocking(move || client.populate_resolver(&resolver)).await??;
    assert_eq!(
        loaded, 2,
        "same-UID client must authenticate daemon peer_cred and load host + default certs"
    );

    running.shutdown().await;
    let _ = std::fs::remove_dir_all(&sock_dir);
    Ok(())
}

/// ACME startup cache loading, `needs_renewal`, and `cached_cert_ari_id`
/// MUST refuse to read certificates when:
/// 1. the ACME state root fails verification (e.g. symlinked root), OR
/// 2. a nested cache entry (`.bundle.pem`, `.crt`, `.key`) is a symlink to external material.
///
/// Manual-TLS `load_certified_key_from_files` MUST continue to follow symlinks (e.g. certbot).
#[cfg(unix)]
#[test]
fn acme_cache_reads_reject_unverified_root_and_nested_symlinks_while_manual_tls_works() -> TestResult
{
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let base = std::env::temp_dir().join(format!(
        "miraserve-acme-cache-{}-{nanos}",
        std::process::id()
    ));
    let provider = build_crypto_provider(true);
    let challenges = Arc::new(AcmeChallengeStore::new());
    let domain = "acme-cache.example.test";
    let (_, cert_pem) = generate_dev_certificate(&[domain.to_owned()], &provider)?;

    let make_mgr = |state_dir: &std::path::Path| {
        let resolver = Arc::new(DynamicCertResolver::new(Arc::clone(&challenges)));
        let cfg = miraserve_config::AcmeConfig {
            email: "ops@example.test".to_owned(),
            challenge: miraserve_config::AcmeChallenge::TlsAlpn01,
            directory: Some("https://acme-staging-v02.api.letsencrypt.org/directory".to_owned()),
            ari: false,
            short_lived: false,
        };
        (
            miraserve_tls::AcmeManager::new(
                cfg,
                state_dir.to_path_buf(),
                Arc::clone(&challenges),
                Arc::clone(&resolver),
                Arc::clone(&provider),
            ),
            resolver,
        )
    };

    // 1. Valid cached cert in real state dir; symlinked state root pointing to it MUST be refused.
    let real_state = base.join("real-state");
    let (seed_mgr, _) = make_mgr(&real_state);
    seed_mgr.install_and_persist_certificate_pem(domain, &cert_pem.cert_pem, &cert_pem.key_pem)?;
    let link_root = base.join("link-state");
    std::os::unix::fs::symlink(&real_state, &link_root)?;

    let (rejected_mgr, rejected_resolver) = make_mgr(&link_root);
    rejected_mgr.load_cached_certificates(&[domain.to_owned()]);
    assert!(rejected_resolver.lookup_host(domain).is_none());
    assert!(rejected_mgr.needs_renewal(domain));
    assert!(rejected_mgr.cached_cert_ari_id(domain).is_none());

    // 2. Real state root, but nested `.bundle.pem`/`.crt`/`.key` are symlinks to external files.
    let external = base.join("external");
    std::fs::create_dir_all(&external)?;
    let ext_bundle = external.join("ext.bundle.pem");
    let ext_crt = external.join("ext.crt");
    let ext_key = external.join("ext.key");
    std::fs::write(
        &ext_bundle,
        format!("{}\n{}", cert_pem.key_pem.as_str(), cert_pem.cert_pem),
    )?;
    std::fs::write(&ext_crt, &cert_pem.cert_pem)?;
    std::fs::write(&ext_key, &cert_pem.key_pem)?;

    let nested_state = base.join("nested-symlink-state");
    let (nested_mgr, nested_resolver) = make_mgr(&nested_state);
    let certs_dir = nested_mgr.certs_dir();
    miraserve_tls::create_private_dir_all(&certs_dir)?;
    std::os::unix::fs::symlink(&ext_bundle, certs_dir.join(format!("{domain}.bundle.pem")))?;
    std::os::unix::fs::symlink(&ext_crt, certs_dir.join(format!("{domain}.crt")))?;
    std::os::unix::fs::symlink(&ext_key, certs_dir.join(format!("{domain}.key")))?;

    nested_mgr.load_cached_certificates(&[domain.to_owned()]);
    assert!(nested_resolver.lookup_host(domain).is_none());
    assert!(nested_mgr.needs_renewal(domain));
    assert!(nested_mgr.cached_cert_ari_id(domain).is_none());

    // 3. Manual TLS (`load_certified_key_from_files`) preserves symlink semantics (certbot).
    let certbot_crt = base.join("live-fullchain.pem");
    let certbot_key = base.join("live-privkey.pem");
    std::os::unix::fs::symlink(&ext_crt, &certbot_crt)?;
    std::os::unix::fs::symlink(&ext_key, &certbot_key)?;
    miraserve_tls::load_certified_key_from_files(&certbot_crt, &certbot_key, &provider)?;

    let _ = std::fs::remove_dir_all(&base);
    Ok(())
}

const OID_ID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_SECP256R1: &str = "1.2.840.10045.3.1.7";
const OID_SECP384R1: &str = "1.3.132.0.34";
const OID_ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";
const OID_ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";
const OID_PKCS9_EXTENSION_REQUEST: &str = "1.2.840.113549.1.9.14";
const OID_EXT_SUBJECT_ALT_NAME: &str = "2.5.29.17";

struct RawCsrPublicKey {
    alg: &'static rcgen::SignatureAlgorithm,
    der_bytes: Vec<u8>,
}

impl rcgen::PublicKeyData for RawCsrPublicKey {
    fn der_bytes(&self) -> &[u8] {
        &self.der_bytes
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        self.alg
    }
}

#[derive(Clone)]
enum MockFinalizeBehavior {
    Accept,
    Reject {
        problem_type: String,
        detail: String,
    },
}

struct MockOrderRecord {
    domain: String,
    token: String,
    status: &'static str,
    authz_status: &'static str,
    cert_pem: Option<String>,
}

#[derive(Clone)]
struct MockSubmittedCsr {
    order_id: usize,
    domain: String,
    csr_der: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum MockFinalizeOutcome {
    Accepted,
    Rejected { problem_type: String },
    Malformed { detail: String },
}

#[derive(Clone, Debug)]
struct MockFinalizeEvent {
    order_id: Option<usize>,
    domain: Option<String>,
    outcome: MockFinalizeOutcome,
    csr_der: Option<Vec<u8>>,
}

struct ObservedHttp01Challenge {
    domain: String,
    token: String,
    key_auth: Option<String>,
}

struct ObservedAlpnChallenge {
    domain: String,
    leaf_der: Vec<u8>,
    certified_key: Arc<rustls::sign::CertifiedKey>,
    observed_scheme: Option<rustls::SignatureScheme>,
}

struct MockAcmeCaHandle {
    directory_url: String,
    ca_cert_pem: String,
    inter_cert_der: Vec<u8>,
    ca_issuer: Arc<rcgen::Issuer<'static, rcgen::KeyPair>>,
    directory_hits: Arc<std::sync::atomic::AtomicUsize>,
    new_account_hits: Arc<std::sync::atomic::AtomicUsize>,
    ordered_domains: Arc<std::sync::Mutex<Vec<String>>>,
    submitted_csrs: Arc<std::sync::Mutex<Vec<MockSubmittedCsr>>>,
    issued_chains: Arc<std::sync::Mutex<std::collections::HashMap<usize, Vec<Vec<u8>>>>>,
    finalize_scripts: Arc<std::sync::Mutex<std::collections::HashMap<usize, MockFinalizeBehavior>>>,
    finalize_counts_by_order: Arc<std::sync::Mutex<std::collections::BTreeMap<usize, usize>>>,
    finalize_unparsed_order_hits: Arc<std::sync::atomic::AtomicUsize>,
    finalize_events_rx: tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<MockFinalizeEvent>>,
    observed_http01_challenges: Arc<std::sync::Mutex<Vec<ObservedHttp01Challenge>>>,
    observed_alpn_challenge_certs: Arc<std::sync::Mutex<Vec<ObservedAlpnChallenge>>>,
    accepted_workers: Arc<std::sync::atomic::AtomicUsize>,
    worker_shutdown_delay: Arc<std::sync::Mutex<Option<Duration>>>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<Result<(), String>>,
}

impl MockAcmeCaHandle {
    fn set_worker_shutdown_delay(&self, delay: Duration) -> Result<(), String> {
        let mut guard = self
            .worker_shutdown_delay
            .lock()
            .map_err(|_| "mock ACME CA worker_shutdown_delay lock poisoned".to_owned())?;
        *guard = Some(delay);
        Ok(())
    }

    fn script_order_finalize(
        &self,
        order_id: usize,
        behavior: MockFinalizeBehavior,
    ) -> Result<(), String> {
        let mut guard = self
            .finalize_scripts
            .lock()
            .map_err(|_| "mock ACME CA finalize_scripts lock poisoned".to_owned())?;
        guard.insert(order_id, behavior);
        Ok(())
    }

    async fn recv_finalize_event(
        &self,
        deadline: Duration,
    ) -> Result<MockFinalizeEvent, Box<dyn std::error::Error>> {
        tokio::time::timeout(deadline, async {
            let mut rx = self.finalize_events_rx.lock().await;
            rx.recv().await
        })
        .await
        .map_err(|_| format!("timed out waiting for mock ACME finalize event within {deadline:?}"))?
        .ok_or_else(|| "mock ACME finalize event channel closed".into())
    }

    async fn try_recv_finalize_event(
        &self,
    ) -> Result<Option<MockFinalizeEvent>, Box<dyn std::error::Error>> {
        let mut rx = tokio::time::timeout(IO_WAIT_DEADLINE, self.finalize_events_rx.lock())
            .await
            .map_err(|_| {
                format!(
                    "timed out acquiring mock ACME finalize event lock within {IO_WAIT_DEADLINE:?}"
                )
            })?;
        match rx.try_recv() {
            Ok(ev) => Ok(Some(ev)),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty) => Ok(None),
            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                Err("mock ACME finalize event channel closed".into())
            }
        }
    }

    async fn shutdown(mut self) -> TestResult {
        let signaled = self.shutdown_tx.send(true).is_ok();
        let shutdown_deadline = tokio::time::Instant::now() + IO_WAIT_DEADLINE;
        match tokio::time::timeout_at(shutdown_deadline, &mut self.task).await {
            Ok(Ok(Ok(()))) => {
                if tokio::time::Instant::now() >= shutdown_deadline {
                    Err(format!(
                        "mock ACME CA shutdown completed after deadline {IO_WAIT_DEADLINE:?}"
                    )
                    .into())
                } else if signaled {
                    Ok(())
                } else {
                    Err("mock ACME CA task exited before shutdown was requested".into())
                }
            }
            Ok(Ok(Err(err))) => Err(format!("mock ACME CA task failed: {err}").into()),
            Ok(Err(err)) => Err(format!("mock ACME CA accept task join failed: {err}").into()),
            Err(_) => {
                self.task.abort();
                Err(format!(
                    "timed out waiting for mock ACME CA task to stop within {IO_WAIT_DEADLINE:?}"
                )
                .into())
            }
        }
    }

    fn finalize_count_for_order(&self, order_id: usize) -> Result<usize, String> {
        let guard = self
            .finalize_counts_by_order
            .lock()
            .map_err(|_| "mock ACME CA finalize_counts_by_order lock poisoned".to_owned())?;
        Ok(guard.get(&order_id).copied().unwrap_or(0))
    }

    fn total_finalize_count(&self) -> Result<usize, String> {
        let guard = self
            .finalize_counts_by_order
            .lock()
            .map_err(|_| "mock ACME CA finalize_counts_by_order lock poisoned".to_owned())?;
        Ok(guard.values().sum::<usize>()
            + self
                .finalize_unparsed_order_hits
                .load(std::sync::atomic::Ordering::SeqCst))
    }

    fn issued_chain_der(&self, order_id: usize) -> Result<Vec<Vec<u8>>, String> {
        let guard = self
            .issued_chains
            .lock()
            .map_err(|_| "mock ACME CA issued_chains lock poisoned".to_owned())?;
        guard.get(&order_id).cloned().ok_or_else(|| {
            format!("mock ACME CA did not record an issued chain for order {order_id}")
        })
    }

    fn issued_chain_certs(&self, order_id: usize) -> Result<Vec<CertificateDer<'static>>, String> {
        Ok(self
            .issued_chain_der(order_id)?
            .into_iter()
            .map(CertificateDer::from)
            .collect())
    }

    fn issue_p256_leaf(
        &self,
        domain: &str,
        not_before: std::time::SystemTime,
        not_after: std::time::SystemTime,
    ) -> Result<(String, String), Box<dyn std::error::Error>> {
        let mut params = rcgen::CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.subject_alt_names = vec![rcgen::SanType::DnsName(domain.to_owned().try_into()?)];
        params.not_before = not_before.into();
        params.not_after = not_after.into();
        params.use_authority_key_identifier_extension = true;
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let cert = params.signed_by(&key, &self.ca_issuer)?;
        Ok((cert.pem(), key.serialize_pem()))
    }
}

impl Drop for MockAcmeCaHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.task.abort();
    }
}

fn extract_ec_curve_oid(
    spki: &x509_parser::x509::SubjectPublicKeyInfo<'_>,
) -> Result<String, Box<dyn std::error::Error>> {
    if spki.algorithm.algorithm.to_id_string() != OID_ID_EC_PUBLIC_KEY {
        return Err(format!(
            "expected EC public key OID {OID_ID_EC_PUBLIC_KEY}, got {}",
            spki.algorithm.algorithm.to_id_string()
        )
        .into());
    }
    let params = spki
        .algorithm
        .parameters
        .as_ref()
        .ok_or("missing EC named curve parameter in SPKI")?;
    let curve_oid = params
        .clone()
        .oid()
        .map_err(|err| format!("EC SPKI parameter is not an OID: {err}"))?;
    Ok(curve_oid.to_id_string())
}

fn verify_csr_self_signature(
    csr: &x509_parser::certification_request::X509CertificationRequest<'_>,
    provider: &miraserve_tls::CryptoProvider,
) -> Result<(), Box<dyn std::error::Error>> {
    if csr.signature_value.unused_bits != 0 {
        return Err(format!(
            "CSR signature BIT STRING has {} unused bits, expected 0",
            csr.signature_value.unused_bits
        )
        .into());
    }
    let curve_oid = extract_ec_curve_oid(&csr.certification_request_info.subject_pki)?;
    let sig_oid = csr.signature_algorithm.algorithm.to_id_string();
    let (expected_pk_alg, expected_sig_alg) = match (curve_oid.as_str(), sig_oid.as_str()) {
        (OID_SECP384R1, OID_ECDSA_WITH_SHA384) => (
            rustls::pki_types::alg_id::ECDSA_P384,
            rustls::pki_types::alg_id::ECDSA_SHA384,
        ),
        (OID_SECP256R1, OID_ECDSA_WITH_SHA256) => (
            rustls::pki_types::alg_id::ECDSA_P256,
            rustls::pki_types::alg_id::ECDSA_SHA256,
        ),
        _ => {
            return Err(
                format!("unexpected CSR key/signature OID pair ({curve_oid}, {sig_oid})").into(),
            );
        }
    };
    let verifier = provider
        .signature_verification_algorithms
        .all
        .iter()
        .copied()
        .find(|alg| {
            alg.public_key_alg_id() == expected_pk_alg && alg.signature_alg_id() == expected_sig_alg
        })
        .ok_or("missing matching signature verification algorithm in provider")?;
    verifier
        .verify_signature(
            csr.certification_request_info
                .subject_pki
                .subject_public_key
                .as_ref(),
            csr.certification_request_info.raw,
            csr.signature_value.as_ref(),
        )
        .map_err(|_| "CSR self-signature verification failed".into())
}

fn parse_strict_san_extn_value(
    extn_value: &[u8],
) -> Result<(Vec<String>, usize), Box<dyn std::error::Error>> {
    use x509_parser::asn1_rs::{Any, Class, FromDer as _, Sequence, Tag};
    use x509_parser::extensions::{GeneralName, SubjectAlternativeName};

    let (seq_rem, seq) = Sequence::from_der(extn_value).map_err(|err| {
        format!(
            "CSR SAN extension value (OID {OID_EXT_SUBJECT_ALT_NAME}) is not a valid DER GeneralNames SEQUENCE: {err}"
        )
    })?;
    if !seq_rem.is_empty() {
        return Err(format!(
            "CSR SAN extension value has {} trailing byte(s) after DER GeneralNames SEQUENCE",
            seq_rem.len()
        )
        .into());
    }
    let (san_rem, san) = SubjectAlternativeName::from_der(extn_value).map_err(|err| {
        format!(
            "CSR SAN extension value (OID {OID_EXT_SUBJECT_ALT_NAME}) failed DER GeneralNames parse: {err}"
        )
    })?;
    if !san_rem.is_empty() {
        return Err(format!(
            "CSR SAN extension value has {} unconsumed trailing byte(s) after GeneralNames",
            san_rem.len()
        )
        .into());
    }
    let (entry_rem, entry) = Any::from_der(seq.content.as_ref())
        .map_err(|err| format!("CSR SAN GeneralNames entry is not valid DER: {err}"))?;
    if !entry_rem.is_empty() {
        return Err(format!(
            "CSR SAN GeneralNames SEQUENCE contains {} extra byte(s) after the first entry",
            entry_rem.len()
        )
        .into());
    }
    if entry.class() != Class::ContextSpecific
        || entry.header.is_constructed()
        || entry.tag() != Tag(2)
    {
        return Err(format!(
            "CSR SAN GeneralNames entry must be primitive [2] dNSName, got class={:?} constructed={} tag={}",
            entry.class(),
            entry.header.is_constructed(),
            entry.tag()
        )
        .into());
    }
    if !entry.data.is_ascii() {
        return Err("CSR SAN dNSName entry contains non-IA5String bytes".into());
    }

    let mut dns_sans = Vec::new();
    let mut non_dns_sans = 0_usize;
    for name in &san.general_names {
        match name {
            GeneralName::DNSName(dns) => dns_sans.push((*dns).to_owned()),
            _ => non_dns_sans += 1,
        }
    }
    Ok((dns_sans, non_dns_sans))
}

fn assert_csr_single_dns_san(
    csr: &x509_parser::certification_request::X509CertificationRequest<'_>,
    expected_domain: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    use x509_parser::extensions::ParsedExtension;

    let mut ext_req_count = 0_usize;
    let mut san_ext_count = 0_usize;
    let mut dns_sans = Vec::new();
    let mut non_dns_sans = 0_usize;
    for attr in csr.certification_request_info.iter_attributes() {
        let is_ext_req_oid = attr.oid.to_id_string() == OID_PKCS9_EXTENSION_REQUEST;
        match attr.parsed_attribute() {
            x509_parser::cri_attributes::ParsedCriAttribute::ExtensionRequest(requested) => {
                if !is_ext_req_oid {
                    return Err(format!(
                        "ExtensionRequest attribute must carry PKCS#9 extensionRequest OID, got {}",
                        attr.oid.to_id_string()
                    )
                    .into());
                }
                ext_req_count += 1;
                for ext in &requested.extensions {
                    if ext.oid.to_id_string() == OID_EXT_SUBJECT_ALT_NAME {
                        san_ext_count += 1;
                        let (mut parsed_dns, parsed_non_dns) =
                            parse_strict_san_extn_value(ext.value)?;
                        dns_sans.append(&mut parsed_dns);
                        non_dns_sans += parsed_non_dns;
                    } else if matches!(
                        ext.parsed_extension(),
                        ParsedExtension::SubjectAlternativeName(_)
                    ) {
                        return Err(format!(
                            "unexpected SAN parsed from non-SAN OID {}",
                            ext.oid.to_id_string()
                        )
                        .into());
                    }
                }
            }
            other if is_ext_req_oid => {
                return Err(
                    format!("CSR extensionRequest attribute failed to parse: {other:?}").into(),
                );
            }
            _ => {}
        }
    }
    if ext_req_count != 1 {
        return Err(format!(
            "CSR must contain exactly one PKCS#9 extensionRequest attribute, got {ext_req_count}"
        )
        .into());
    }
    if san_ext_count != 1 {
        return Err(
            format!("CSR must contain exactly one SAN extension, got {san_ext_count}").into(),
        );
    }
    if non_dns_sans != 0 {
        return Err(format!("CSR SAN must not contain non-DNS entries, got {non_dns_sans}").into());
    }
    if dns_sans != vec![expected_domain.to_owned()] {
        return Err(format!(
            "CSR SAN must contain only DNSName '{expected_domain}', got {dns_sans:?}"
        )
        .into());
    }
    Ok(())
}

fn der_tlv(tag: u8, body: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut out = Vec::with_capacity(body.len() + 4);
    out.push(tag);
    if let Ok(short_len) = u8::try_from(body.len())
        && short_len < 0x80
    {
        out.push(short_len);
    } else if let Ok(len_u8) = u8::try_from(body.len()) {
        out.push(0x81);
        out.push(len_u8);
    } else if let Ok(len_u16) = u16::try_from(body.len()) {
        out.push(0x82);
        out.extend_from_slice(&len_u16.to_be_bytes());
    } else {
        return Err(format!("DER body too large for test helper: {} bytes", body.len()).into());
    }
    out.extend_from_slice(body);
    Ok(out)
}

fn build_resigned_p384_csr_with_san_suffix(
    domain: &str,
    san_suffix: &[u8],
    provider: &miraserve_tls::CryptoProvider,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    use x509_parser::certification_request::X509CertificationRequest;
    use x509_parser::prelude::FromDer as _;

    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?;
    let mut params = rcgen::CertificateParams::new(vec![domain.to_owned()])?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    let base_csr = params.serialize_request(&key)?;
    let (base_rem, parsed_base) = X509CertificationRequest::from_der(base_csr.der())
        .map_err(|err| format!("failed to parse baseline P-384 CSR: {err}"))?;
    if !base_rem.is_empty() {
        return Err("trailing DER bytes in baseline P-384 CSR".into());
    }
    let spki_raw = parsed_base.certification_request_info.subject_pki.raw;

    let version = der_tlv(0x02, &[0x00])?;
    let subject = der_tlv(0x30, &[])?;
    let dns_name = der_tlv(0x82, domain.as_bytes())?;
    let mut san_value = der_tlv(0x30, &dns_name)?;
    san_value.extend_from_slice(san_suffix);
    let san_oid = der_tlv(0x06, &[0x55, 0x1D, 0x11])?;
    let san_octet = der_tlv(0x04, &san_value)?;
    let mut san_ext_body = Vec::with_capacity(san_oid.len() + san_octet.len());
    san_ext_body.extend_from_slice(&san_oid);
    san_ext_body.extend_from_slice(&san_octet);
    let san_ext = der_tlv(0x30, &san_ext_body)?;
    let extensions = der_tlv(0x30, &san_ext)?;
    let ext_req_values = der_tlv(0x31, &extensions)?;
    let ext_req_oid = der_tlv(
        0x06,
        &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x0E],
    )?;
    let mut ext_req_attr_body = Vec::with_capacity(ext_req_oid.len() + ext_req_values.len());
    ext_req_attr_body.extend_from_slice(&ext_req_oid);
    ext_req_attr_body.extend_from_slice(&ext_req_values);
    let ext_req_attr = der_tlv(0x30, &ext_req_attr_body)?;
    let attributes = der_tlv(0xA0, &ext_req_attr)?;

    let mut cri_body =
        Vec::with_capacity(version.len() + subject.len() + spki_raw.len() + attributes.len());
    cri_body.extend_from_slice(&version);
    cri_body.extend_from_slice(&subject);
    cri_body.extend_from_slice(spki_raw);
    cri_body.extend_from_slice(&attributes);
    let cri_der = der_tlv(0x30, &cri_body)?;

    let signing_key =
        provider
            .key_provider
            .load_private_key(rustls::pki_types::PrivateKeyDer::Pkcs8(
                key.serialize_der().into(),
            ))?;
    let signer = signing_key
        .choose_scheme(&[rustls::SignatureScheme::ECDSA_NISTP384_SHA384])
        .ok_or("P-384 CSR test key did not support ECDSA_NISTP384_SHA384")?;
    let sig_bytes = signer.sign(&cri_der)?;

    let sig_alg_oid = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03])?;
    let sig_alg = der_tlv(0x30, &sig_alg_oid)?;
    let mut sig_bit_body = Vec::with_capacity(sig_bytes.len() + 1);
    sig_bit_body.push(0x00);
    sig_bit_body.extend_from_slice(&sig_bytes);
    let sig_bits = der_tlv(0x03, &sig_bit_body)?;

    let mut csr_body = Vec::with_capacity(cri_der.len() + sig_alg.len() + sig_bits.len());
    csr_body.extend_from_slice(&cri_der);
    csr_body.extend_from_slice(&sig_alg);
    csr_body.extend_from_slice(&sig_bits);
    der_tlv(0x30, &csr_body)
}

fn verify_p384_csr_strict(
    csr_der: &[u8],
    expected_domain: &str,
    provider: &miraserve_tls::CryptoProvider,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    use x509_parser::certification_request::X509CertificationRequest;
    use x509_parser::prelude::FromDer as _;

    let (rem, csr) = X509CertificationRequest::from_der(csr_der)
        .map_err(|err| format!("failed to parse CSR DER: {err}"))?;
    assert!(rem.is_empty(), "trailing DER bytes after CSR");
    assert_eq!(
        csr.certification_request_info.version.0, 0,
        "CSR version must be v1 (0)"
    );

    // Empty subject DN (no RDN entries; empty ASN.1 SEQUENCE).
    assert!(
        csr.certification_request_info
            .subject
            .iter()
            .next()
            .is_none(),
        "CSR subject DN must be empty, got '{}'",
        csr.certification_request_info.subject
    );
    assert_eq!(
        csr.certification_request_info.subject.as_raw(),
        &[0x30_u8, 0x00_u8],
        "CSR subject DN must encode an empty SEQUENCE"
    );

    // P-384 SPKI + uncompressed point + ECDSA-SHA384 signature OID.
    let curve_oid = extract_ec_curve_oid(&csr.certification_request_info.subject_pki)?;
    assert_eq!(curve_oid, OID_SECP384R1, "CSR SPKI must use secp384r1");
    assert_eq!(
        csr.certification_request_info
            .subject_pki
            .subject_public_key
            .unused_bits,
        0,
        "CSR SPKI BIT STRING must have zero unused bits"
    );
    let pub_bytes = csr
        .certification_request_info
        .subject_pki
        .subject_public_key
        .as_ref();
    assert_eq!(
        pub_bytes.len(),
        97,
        "uncompressed P-384 public key must be 97 bytes"
    );
    assert_eq!(pub_bytes.first(), Some(&0x04_u8));
    assert_eq!(
        csr.signature_algorithm.algorithm.to_id_string(),
        OID_ECDSA_WITH_SHA384,
        "CSR signature algorithm OID must be ecdsa-with-SHA384"
    );
    assert_eq!(
        csr.signature_value.unused_bits, 0,
        "CSR signature BIT STRING must have zero unused bits"
    );

    assert_csr_single_dns_san(&csr, expected_domain)?;
    verify_csr_self_signature(&csr, provider)?;
    Ok(csr.certification_request_info.subject_pki.raw.to_vec())
}

fn assert_cert_der_ec_curve(
    cert_der: &[u8],
    expected_curve_oid: &str,
    expected_sig_oid: Option<&str>,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    use x509_parser::prelude::{FromDer as _, X509Certificate};

    let (rem, cert) = X509Certificate::from_der(cert_der)
        .map_err(|err| format!("failed to parse X.509 cert DER: {err}"))?;
    assert!(rem.is_empty(), "trailing DER bytes after certificate");
    let curve_oid = extract_ec_curve_oid(cert.public_key())?;
    assert_eq!(curve_oid, expected_curve_oid);
    assert_eq!(
        cert.public_key().subject_public_key.unused_bits,
        0,
        "certificate SPKI BIT STRING must have zero unused bits"
    );
    let pub_bytes = cert.public_key().subject_public_key.as_ref();
    let expected_len = if expected_curve_oid == OID_SECP384R1 {
        97
    } else {
        65
    };
    assert_eq!(pub_bytes.len(), expected_len);
    assert_eq!(pub_bytes.first(), Some(&0x04_u8));
    if let Some(sig_oid) = expected_sig_oid {
        assert_eq!(cert.signature_algorithm.algorithm.to_id_string(), sig_oid);
    }
    Ok(cert.public_key().raw.to_vec())
}

fn decode_jws_payload_json(body: &[u8]) -> Option<serde_json::Value> {
    use base64::Engine as _;

    let jws: serde_json::Value = serde_json::from_slice(body).ok()?;
    let payload_b64 = jws.get("payload")?.as_str()?;
    if payload_b64.is_empty() {
        return Some(serde_json::Value::Null);
    }
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .ok()?;
    serde_json::from_slice(&decoded).ok()
}

fn issue_leaf_for_csr(
    csr_der: &[u8],
    domain: &str,
    inter_issuer: &rcgen::Issuer<'static, rcgen::KeyPair>,
    inter_cert_pem: &str,
    inter_cert_der: &[u8],
    provider: &miraserve_tls::CryptoProvider,
) -> Result<(String, Vec<Vec<u8>>), String> {
    use x509_parser::certification_request::X509CertificationRequest;
    use x509_parser::prelude::FromDer as _;

    let (rem, csr) =
        X509CertificationRequest::from_der(csr_der).map_err(|err| format!("bad CSR DER: {err}"))?;
    if !rem.is_empty() {
        return Err("trailing DER bytes after CSR".to_owned());
    }
    verify_csr_self_signature(&csr, provider).map_err(|err| err.to_string())?;
    let curve_oid = extract_ec_curve_oid(&csr.certification_request_info.subject_pki)
        .map_err(|err| err.to_string())?;
    let alg = match curve_oid.as_str() {
        OID_SECP384R1 => &rcgen::PKCS_ECDSA_P384_SHA384,
        OID_SECP256R1 => &rcgen::PKCS_ECDSA_P256_SHA256,
        other => return Err(format!("unsupported CSR EC curve OID: {other}")),
    };
    let csr_pub = RawCsrPublicKey {
        alg,
        der_bytes: csr
            .certification_request_info
            .subject_pki
            .subject_public_key
            .as_ref()
            .to_vec(),
    };
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    let dns_name = domain
        .to_owned()
        .try_into()
        .map_err(|err| format!("bad DNS name '{domain}': {err}"))?;
    params.subject_alt_names = vec![rcgen::SanType::DnsName(dns_name)];
    let now = std::time::SystemTime::now();
    params.not_before = (now - Duration::from_hours(1)).into();
    params.not_after = (now + Duration::from_hours(24 * 90)).into();
    params.use_authority_key_identifier_extension = true;
    let cert = params
        .signed_by(&csr_pub, inter_issuer)
        .map_err(|err| format!("leaf signing failed: {err}"))?;
    let chain_pem = format!("{}\n{inter_cert_pem}", cert.pem());
    let chain_der = vec![cert.der().as_ref().to_vec(), inter_cert_der.to_vec()];
    Ok((chain_pem, chain_der))
}

fn is_http_tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

#[derive(Debug)]
struct TlsAlpn01ChallengeVerifier {
    provider: Arc<miraserve_tls::CryptoProvider>,
    observed_scheme: Arc<std::sync::Mutex<Option<rustls::SignatureScheme>>>,
}

impl rustls::client::danger::ServerCertVerifier for TlsAlpn01ChallengeVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        use x509_parser::prelude::{FromDer as _, X509Certificate};

        if !intermediates.is_empty() {
            return Err(rustls::Error::General(
                "TLS-ALPN-01 challenge must present only a self-signed leaf certificate".to_owned(),
            ));
        }
        let (rem, _) = X509Certificate::from_der(end_entity.as_ref()).map_err(|err| {
            rustls::Error::General(format!("invalid TLS-ALPN-01 challenge cert DER: {err}"))
        })?;
        if !rem.is_empty() {
            return Err(rustls::Error::General(
                "trailing DER bytes in TLS-ALPN-01 challenge certificate".to_owned(),
            ));
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General(
            "TLS-ALPN-01 challenge verifier requires TLS 1.3".to_owned(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        use x509_parser::prelude::{FromDer as _, X509Certificate};

        let (rem, parsed) = X509Certificate::from_der(cert.as_ref()).map_err(|err| {
            rustls::Error::General(format!("invalid TLS-ALPN-01 challenge cert DER: {err}"))
        })?;
        if !rem.is_empty() {
            return Err(rustls::Error::General(
                "trailing DER bytes in TLS-ALPN-01 challenge certificate".to_owned(),
            ));
        }
        if let Ok(mut guard) = self.observed_scheme.lock() {
            *guard = Some(dss.scheme);
        }
        let spki = rustls::pki_types::SubjectPublicKeyInfoDer::from(parsed.public_key().raw);
        rustls::crypto::verify_tls13_signature_with_raw_key(
            message,
            &spki,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Performs a bounded RFC 8737 `acme-tls/1` TLS 1.3 challenge handshake against `alpn_ck`
/// through `TlsConfigSet::acme_alpn` and cryptographically verifies the server's handshake
/// signature against the presented challenge certificate's SPKI.
#[allow(clippy::too_many_lines)]
async fn verify_tls_alpn01_challenge_handshake(
    domain: &str,
    alpn_ck: Arc<rustls::sign::CertifiedKey>,
    provider: &Arc<miraserve_tls::CryptoProvider>,
) -> Result<(Vec<u8>, Option<rustls::SignatureScheme>), String> {
    if alpn_ck.cert.len() != 1 {
        return Err(format!(
            "TLS-ALPN-01 challenge CertifiedKey for '{domain}' must have 1 certificate, got {}",
            alpn_ck.cert.len()
        ));
    }
    let expected_leaf = alpn_ck
        .cert
        .first()
        .ok_or_else(|| format!("missing TLS-ALPN-01 challenge leaf for '{domain}'"))?
        .as_ref()
        .to_vec();

    let challenge_store = Arc::new(AcmeChallengeStore::new());
    challenge_store.set_alpn_cert(domain, alpn_ck);
    let resolver = Arc::new(DynamicCertResolver::new(challenge_store));
    let tls_set = TlsConfigSet::build(resolver, &[Protocol::H2, Protocol::H1])
        .map_err(|err| format!("failed to build acme_alpn TLS config: {err}"))?;

    let observed_scheme = Arc::new(std::sync::Mutex::new(None));
    let verifier = Arc::new(TlsAlpn01ChallengeVerifier {
        provider: Arc::clone(provider),
        observed_scheme: Arc::clone(&observed_scheme),
    });
    let mut client_cfg = ClientConfig::builder_with_provider(Arc::clone(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| format!("failed to configure TLS-ALPN-01 client: {err}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"acme-tls/1".to_vec()];

    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let acceptor = TlsAcceptor::from(Arc::clone(&tls_set.acme_alpn));
    let connector = TlsConnector::from(Arc::new(client_cfg));
    let server_name = ServerName::try_from(domain.to_owned())
        .map_err(|err| format!("invalid TLS-ALPN-01 SNI '{domain}': {err}"))?;

    let mut srv_task = tokio::spawn(async move {
        tokio::time::timeout(IO_WAIT_DEADLINE, async move {
            let mut tls = acceptor.accept(server_io).await?;
            tls.shutdown().await?;
            Ok::<(), std::io::Error>(())
        })
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("TLS-ALPN-01 challenge server timed out within {IO_WAIT_DEADLINE:?}"),
            )
        })?
    });

    let hs_res = tokio::time::timeout(IO_WAIT_DEADLINE, async {
        let mut client_tls = connector
            .connect(server_name, client_io)
            .await
            .map_err(|err| format!("TLS-ALPN-01 challenge client handshake failed: {err}"))?;
        let (_, conn) = client_tls.get_ref();
        if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
            return Err(format!(
                "TLS-ALPN-01 challenge handshake expected TLS 1.3, got {:?}",
                conn.protocol_version()
            ));
        }
        if conn.alpn_protocol() != Some(b"acme-tls/1".as_slice()) {
            return Err(format!(
                "TLS-ALPN-01 challenge handshake did not negotiate acme-tls/1: {:?}",
                conn.alpn_protocol()
            ));
        }
        let peer_certs = conn
            .peer_certificates()
            .ok_or_else(|| "TLS-ALPN-01 challenge missing peer certificate".to_owned())?;
        if peer_certs.len() != 1 {
            return Err(format!(
                "TLS-ALPN-01 challenge presented {} certificates, expected 1",
                peer_certs.len()
            ));
        }
        let presented_leaf = peer_certs
            .first()
            .ok_or_else(|| "TLS-ALPN-01 challenge missing leaf certificate".to_owned())?
            .as_ref()
            .to_vec();
        if presented_leaf != expected_leaf {
            return Err(
                "TLS-ALPN-01 challenge presented leaf does not match captured challenge cert"
                    .to_owned(),
            );
        }
        let _ = client_tls.shutdown().await;
        match (&mut srv_task).await {
            Ok(Ok(())) => {}
            Ok(Err(err))
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::UnexpectedEof
                ) => {}
            Ok(Err(err)) => {
                return Err(format!(
                    "TLS-ALPN-01 challenge server handshake failed: {err}"
                ));
            }
            Err(join_err) => {
                return Err(format!(
                    "TLS-ALPN-01 challenge server task failed: {join_err}"
                ));
            }
        }
        let scheme = *observed_scheme
            .lock()
            .map_err(|_| "TLS-ALPN-01 observed_scheme lock poisoned".to_owned())?;
        Ok((presented_leaf, scheme))
    })
    .await;

    match hs_res {
        Ok(Ok(pair)) => Ok(pair),
        Ok(Err(err)) => {
            srv_task.abort();
            Err(err)
        }
        Err(_) => {
            srv_task.abort();
            Err(format!(
                "TLS-ALPN-01 challenge handshake timed out for '{domain}' within {IO_WAIT_DEADLINE:?}"
            ))
        }
    }
}

fn is_forbidden_http_field_value_byte(byte: u8) -> bool {
    matches!(byte, 0x00..=0x08 | 0x0A..=0x1F | 0x7F)
}

fn parse_mock_ca_headers(
    header_text: &str,
    require_http_status_line: bool,
) -> Result<(&str, Option<usize>), String> {
    let mut lines = header_text.split("\r\n");
    let start_line = lines
        .next()
        .ok_or_else(|| "missing HTTP start line".to_owned())?;
    if start_line.is_empty()
        || start_line.contains(['\r', '\n'])
        || start_line.bytes().any(is_forbidden_http_field_value_byte)
    {
        return Err(format!("malformed HTTP start line '{start_line}'"));
    }
    if require_http_status_line && !start_line.starts_with("HTTP/1.1 ") {
        return Err(format!("malformed HTTP status line '{start_line}'"));
    }
    let mut content_length: Option<usize> = None;
    for line in lines {
        if line.contains(['\r', '\n']) {
            return Err(format!("bare line break in HTTP header '{line}'"));
        }
        if line.starts_with([' ', '\t']) {
            return Err(format!(
                "obs-fold continuation line in HTTP headers: '{line}'"
            ));
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| format!("malformed HTTP header line '{line}'"))?;
        if name.is_empty()
            || name.chars().any(char::is_whitespace)
            || !name.bytes().all(is_http_tchar)
        {
            return Err(format!(
                "invalid HTTP header field name '{name}' in '{line}'"
            ));
        }
        if value.bytes().any(is_forbidden_http_field_value_byte) {
            return Err(format!("control byte in HTTP header '{name}' value"));
        }
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(format!(
                "unexpected Transfer-Encoding header in fixed-length message: '{line}'"
            ));
        }
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err("duplicate or conflicting Content-Length header".to_owned());
            }
            let trimmed_val = value.trim_matches([' ', '\t']);
            if trimmed_val.is_empty() || !trimmed_val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("invalid Content-Length header '{value}'"));
            }
            let parsed = trimmed_val
                .parse::<usize>()
                .map_err(|err| format!("invalid Content-Length header '{value}': {err}"))?;
            content_length = Some(parsed);
        }
    }
    Ok((start_line, content_length))
}

fn parse_mock_ca_request_content_length(header_text: &str) -> Result<usize, String> {
    let (_, content_length) = parse_mock_ca_headers(header_text, false)?;
    Ok(content_length.unwrap_or(0))
}

fn validate_mock_ca_http_response(resp: &str) -> Result<(&str, &str), String> {
    let (headers, body) = resp
        .split_once("\r\n\r\n")
        .ok_or_else(|| format!("malformed HTTP response from mock ACME CA: {resp}"))?;
    let (status_line, content_length) = parse_mock_ca_headers(headers, true)?;
    let declared_len = content_length
        .ok_or_else(|| "missing Content-Length header in mock ACME CA HTTP response".to_owned())?;
    if body.len() != declared_len {
        return Err(format!(
            "mock ACME CA HTTP response body length mismatch: declared Content-Length={declared_len}, received {} bytes",
            body.len()
        ));
    }
    Ok((status_line, body))
}

async fn spawn_local_mock_acme_ca(
    provider: &Arc<miraserve_tls::CryptoProvider>,
) -> Result<MockAcmeCaHandle, Box<dyn std::error::Error>> {
    spawn_local_mock_acme_ca_with_store(provider, None).await
}

#[allow(clippy::too_many_lines)]
async fn spawn_local_mock_acme_ca_with_store(
    provider: &Arc<miraserve_tls::CryptoProvider>,
    challenge_store: Option<Arc<AcmeChallengeStore>>,
) -> Result<MockAcmeCaHandle, Box<dyn std::error::Error>> {
    use base64::Engine as _;
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    // Build a real local root CA (P-256) and a signed intermediate CA (P-256) so both
    // `instant-acme` and test TLS clients trust ONLY the root CA while ACME-issued leaves chain
    // through the intermediate.
    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    ca_params.distinguished_name = rcgen::DistinguishedName::new();
    ca_params.distinguished_name.push(
        rcgen::DnType::CommonName,
        "MiraServe Test Local ACME Root CA",
    );
    let now = std::time::SystemTime::now();
    ca_params.not_before = (now - Duration::from_hours(24)).into();
    ca_params.not_after = (now + Duration::from_hours(24 * 365)).into();
    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let ca_cert_pem = ca_cert.pem();
    let ca_issuer = Arc::new(rcgen::Issuer::new(ca_params, ca_key));

    let mut inter_params = rcgen::CertificateParams::default();
    inter_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    inter_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    inter_params.distinguished_name = rcgen::DistinguishedName::new();
    inter_params.distinguished_name.push(
        rcgen::DnType::CommonName,
        "MiraServe Test Local ACME Intermediate CA",
    );
    inter_params.not_before = (now - Duration::from_hours(12)).into();
    inter_params.not_after = (now + Duration::from_hours(24 * 180)).into();
    inter_params.use_authority_key_identifier_extension = true;
    let inter_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let inter_cert = inter_params.signed_by(&inter_key, &ca_issuer)?;
    let inter_cert_pem = inter_cert.pem();
    let inter_cert_der = inter_cert.der().as_ref().to_vec();
    let inter_issuer = Arc::new(rcgen::Issuer::new(inter_params, inter_key));

    let mut srv_params =
        rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])?;
    srv_params.not_before = (now - Duration::from_hours(1)).into();
    srv_params.not_after = (now + Duration::from_hours(24 * 30)).into();
    srv_params.use_authority_key_identifier_extension = true;
    let srv_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let srv_cert = srv_params.signed_by(&srv_key, &inter_issuer)?;
    let srv_chain_pem = format!("{}\n{inter_cert_pem}", srv_cert.pem());
    let ck = miraserve_tls::load_certified_key_from_pem(
        srv_chain_pem.as_bytes(),
        srv_key.serialize_pem().as_bytes(),
        provider,
    )?;

    let resolver = Arc::new(DynamicCertResolver::new(
        Arc::new(AcmeChallengeStore::new()),
    ));
    resolver.set_default(ck);
    let mut server_cfg = rustls::ServerConfig::builder_with_provider(Arc::clone(provider))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));

    let listener = with_timeout(
        IO_WAIT_DEADLINE,
        "mock ACME CA listener bind",
        tokio::net::TcpListener::bind("127.0.0.1:0"),
    )
    .await??;
    let addr = listener.local_addr()?;
    let base_url = format!("https://{addr}");
    let directory_url = format!("{base_url}/directory");
    let directory_hits = Arc::new(AtomicUsize::new(0));
    let new_account_hits = Arc::new(AtomicUsize::new(0));
    let nonce_seq = Arc::new(AtomicUsize::new(1));
    let order_seq = Arc::new(AtomicUsize::new(0));
    let orders: Arc<Mutex<HashMap<usize, MockOrderRecord>>> = Arc::new(Mutex::new(HashMap::new()));
    let ordered_domains: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let submitted_csrs: Arc<Mutex<Vec<MockSubmittedCsr>>> = Arc::new(Mutex::new(Vec::new()));
    let issued_chains: Arc<Mutex<HashMap<usize, Vec<Vec<u8>>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let finalize_scripts: Arc<Mutex<HashMap<usize, MockFinalizeBehavior>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let finalize_counts_by_order: Arc<Mutex<std::collections::BTreeMap<usize, usize>>> =
        Arc::new(Mutex::new(std::collections::BTreeMap::new()));
    let finalize_unparsed_order_hits = Arc::new(AtomicUsize::new(0));
    let (finalize_events_tx, finalize_events_rx) =
        tokio::sync::mpsc::unbounded_channel::<MockFinalizeEvent>();
    let observed_http01_challenges: Arc<Mutex<Vec<ObservedHttp01Challenge>>> =
        Arc::new(Mutex::new(Vec::new()));
    let observed_alpn_challenge_certs: Arc<Mutex<Vec<ObservedAlpnChallenge>>> =
        Arc::new(Mutex::new(Vec::new()));
    let accepted_workers = Arc::new(AtomicUsize::new(0));
    let worker_shutdown_delay: Arc<Mutex<Option<Duration>>> = Arc::new(Mutex::new(None));
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

    let dir_hits_bg = Arc::clone(&directory_hits);
    let acct_hits_bg = Arc::clone(&new_account_hits);
    let orders_bg = Arc::clone(&orders);
    let ordered_domains_bg = Arc::clone(&ordered_domains);
    let submitted_csrs_bg = Arc::clone(&submitted_csrs);
    let issued_chains_bg = Arc::clone(&issued_chains);
    let finalize_scripts_bg = Arc::clone(&finalize_scripts);
    let finalize_counts_bg = Arc::clone(&finalize_counts_by_order);
    let finalize_unparsed_bg = Arc::clone(&finalize_unparsed_order_hits);
    let obs_http_bg = Arc::clone(&observed_http01_challenges);
    let obs_alpn_bg = Arc::clone(&observed_alpn_challenge_certs);
    let accepted_workers_bg = Arc::clone(&accepted_workers);
    let shutdown_delay_bg = Arc::clone(&worker_shutdown_delay);
    let inter_issuer_bg = Arc::clone(&inter_issuer);
    let inter_cert_pem_bg = Arc::new(inter_cert_pem);
    let inter_cert_der_bg = Arc::new(inter_cert_der.clone());
    let provider_bg = Arc::clone(provider);
    let base_bg = base_url.clone();

    let task = tokio::spawn(async move {
        let mut conns: tokio::task::JoinSet<(usize, Result<(), String>)> =
            tokio::task::JoinSet::new();
        let mut active_deadlines: HashMap<usize, tokio::time::Instant> = HashMap::new();
        let mut next_conn_id = 0_usize;
        let mut errors: Vec<String> = Vec::new();
        let (worker_shutdown_tx, worker_shutdown_rx) = tokio::sync::watch::channel(false);
        loop {
            let tcp = tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                res = listener.accept() => match res {
                    Ok((tcp, _)) => tcp,
                    Err(err) => {
                        errors.push(format!("mock ACME CA accept failed: {err}"));
                        break;
                    }
                }
            };
            let acc = acceptor.clone();
            let dh = Arc::clone(&dir_hits_bg);
            let ah = Arc::clone(&acct_hits_bg);
            let ns = Arc::clone(&nonce_seq);
            let os = Arc::clone(&order_seq);
            let orders_c = Arc::clone(&orders_bg);
            let ordered_c = Arc::clone(&ordered_domains_bg);
            let csrs_c = Arc::clone(&submitted_csrs_bg);
            let issued_chains_c = Arc::clone(&issued_chains_bg);
            let fin_scripts_c = Arc::clone(&finalize_scripts_bg);
            let fin_counts_c = Arc::clone(&finalize_counts_bg);
            let fin_unparsed_c = Arc::clone(&finalize_unparsed_bg);
            let fin_tx_c = finalize_events_tx.clone();
            let obs_http_c = Arc::clone(&obs_http_bg);
            let obs_alpn_c = Arc::clone(&obs_alpn_bg);
            let accepted_workers_c = Arc::clone(&accepted_workers_bg);
            let shutdown_delay_c = Arc::clone(&shutdown_delay_bg);
            let store_c = challenge_store.clone();
            let inter_issuer_c = Arc::clone(&inter_issuer_bg);
            let inter_cert_pem_c = Arc::clone(&inter_cert_pem_bg);
            let inter_cert_der_c = Arc::clone(&inter_cert_der_bg);
            let prov_c = Arc::clone(&provider_bg);
            let base_inner = base_bg.clone();
            let mut conn_shutdown = worker_shutdown_rx.clone();
            let conn_id = next_conn_id;
            next_conn_id = next_conn_id.saturating_add(1);
            let conn_deadline = tokio::time::Instant::now() + MOCK_CA_CONN_TIMEOUT;
            active_deadlines.insert(conn_id, conn_deadline);

            conns.spawn(async move {
                accepted_workers_c.fetch_add(1, Ordering::SeqCst);
                let handle_conn = async move {
                    let mut tls = acc
                        .accept(tcp)
                        .await
                        .map_err(|err| format!("mock ACME CA TLS handshake failed: {err}"))?;
                    let mut req_buf = Vec::with_capacity(4096);
                    let mut chunk = [0_u8; 2048];
                    let header_end = loop {
                        let n = tls
                            .read(&mut chunk)
                            .await
                            .map_err(|err| format!("mock ACME CA header read failed: {err}"))?;
                        if n == 0 {
                            return Err(if req_buf.is_empty() {
                                "mock ACME CA peer closed connection before sending request headers"
                                    .to_owned()
                            } else {
                                "mock ACME CA peer closed connection mid-headers".to_owned()
                            });
                        }
                        if let Some(slice) = chunk.get(..n) {
                            req_buf.extend_from_slice(slice);
                        }
                        if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let end = pos + 4;
                            if end > 64 * 1024 {
                                return Err(
                                    "mock ACME CA request headers exceeded 64 KiB".to_owned(),
                                );
                            }
                            break end;
                        }
                        if req_buf.len() > 64 * 1024 {
                            return Err("mock ACME CA request headers exceeded 64 KiB".to_owned());
                        }
                    };
                    let header_block_bytes = req_buf
                        .get(..header_end.saturating_sub(4))
                        .ok_or_else(|| "mock ACME CA request header slice missing".to_owned())?;
                    let header_text = std::str::from_utf8(header_block_bytes)
                        .map_err(|err| format!("mock ACME CA request headers not UTF-8: {err}"))?
                        .to_owned();
                    let content_len = parse_mock_ca_request_content_length(&header_text)?;
                    if header_end.saturating_add(content_len) > 256 * 1024
                        || req_buf.len() > 256 * 1024
                    {
                        return Err("mock ACME CA request body exceeded 256 KiB".to_owned());
                    }
                    while req_buf.len().saturating_sub(header_end) < content_len {
                        let n = tls
                            .read(&mut chunk)
                            .await
                            .map_err(|err| format!("mock ACME CA body read failed: {err}"))?;
                        if n == 0 {
                            return Err(format!(
                                "mock ACME CA peer closed connection after {}/{} body bytes",
                                req_buf.len().saturating_sub(header_end),
                                content_len
                            ));
                        }
                        if let Some(slice) = chunk.get(..n) {
                            req_buf.extend_from_slice(slice);
                        }
                        if req_buf.len() > 256 * 1024 {
                            return Err("mock ACME CA request body exceeded 256 KiB".to_owned());
                        }
                    }
                    let body_end = header_end.saturating_add(content_len).min(req_buf.len());
                    let body_bytes = req_buf.get(header_end..body_end).unwrap_or_default();

                    let first_line = header_text.lines().next().unwrap_or_default();
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or_default();
                    let path = parts.next().unwrap_or_default();
                    let nonce = ns.fetch_add(1, Ordering::SeqCst);

                    let mut completed_finalize: Option<MockFinalizeEvent> = None;

                    let resp = match (method, path) {
                        ("GET", "/directory") => {
                            dh.fetch_add(1, Ordering::SeqCst);
                            let body = format!(
                                r#"{{"newNonce":"{base_inner}/new-nonce","newAccount":"{base_inner}/new-account","newOrder":"{base_inner}/new-order"}}"#
                            );
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        }
                        ("HEAD" | "GET", "/new-nonce") => {
                            format!(
                                "HTTP/1.1 200 OK\r\nReplay-Nonce: test-nonce-{nonce}\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            )
                        }
                        ("POST", "/new-account") => {
                            let acct_num = ah.fetch_add(1, Ordering::SeqCst) + 1;
                            let body = r#"{"status":"valid"}"#;
                            format!(
                                "HTTP/1.1 201 Created\r\nReplay-Nonce: test-nonce-{nonce}\r\nLocation: {base_inner}/acct/{acct_num}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        }
                        ("POST", "/new-order") => {
                            let domain = decode_jws_payload_json(body_bytes)
                                .and_then(|v| {
                                    v.get("identifiers")?
                                        .as_array()?
                                        .first()?
                                        .get("value")?
                                        .as_str()
                                        .map(str::to_owned)
                                })
                                .unwrap_or_default();
                            let id = os.fetch_add(1, Ordering::SeqCst) + 1;
                            let token = format!("tok-order-{id}");
                            {
                                let mut list = ordered_c.lock().map_err(|_| {
                                    "mock ACME CA ordered_domains lock poisoned".to_owned()
                                })?;
                                list.push(domain.clone());
                            }
                            {
                                let mut map = orders_c.lock().map_err(|_| {
                                    "mock ACME CA orders lock poisoned".to_owned()
                                })?;
                                map.insert(
                                    id,
                                    MockOrderRecord {
                                        domain: domain.clone(),
                                        token,
                                        status: "pending",
                                        authz_status: "pending",
                                        cert_pem: None,
                                    },
                                );
                            }
                            let body = serde_json::json!({
                                "status": "pending",
                                "identifiers": [{"type": "dns", "value": domain}],
                                "authorizations": [format!("{base_inner}/authz/{id}")],
                                "finalize": format!("{base_inner}/finalize/{id}"),
                            })
                            .to_string();
                            format!(
                                "HTTP/1.1 201 Created\r\nReplay-Nonce: test-nonce-{nonce}\r\nLocation: {base_inner}/order/{id}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        }
                        ("POST", p) if p.starts_with("/authz/") => {
                            let id = p.trim_start_matches("/authz/").parse::<usize>().ok();
                            let body_opt = match id {
                                Some(oid) => {
                                    let map = orders_c.lock().map_err(|_| {
                                        "mock ACME CA orders lock poisoned".to_owned()
                                    })?;
                                    map.get(&oid).map(|rec| {
                                        serde_json::json!({
                                            "identifier": {"type": "dns", "value": rec.domain},
                                            "status": rec.authz_status,
                                            "challenges": [
                                                {
                                                    "type": "http-01",
                                                    "url": format!("{base_inner}/chall/{oid}/http"),
                                                    "token": rec.token,
                                                    "status": rec.authz_status,
                                                },
                                                {
                                                    "type": "tls-alpn-01",
                                                    "url": format!("{base_inner}/chall/{oid}/alpn"),
                                                    "token": rec.token,
                                                    "status": rec.authz_status,
                                                },
                                            ],
                                        })
                                        .to_string()
                                    })
                                }
                                None => None,
                            };
                            match body_opt {
                                Some(body) => format!(
                                    "HTTP/1.1 200 OK\r\nReplay-Nonce: test-nonce-{nonce}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                ),
                                None => format!(
                                    "HTTP/1.1 404 Not Found\r\nReplay-Nonce: test-nonce-{nonce}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                ),
                            }
                        }
                        ("POST", p) if p.starts_with("/chall/") => {
                            let rest = p.trim_start_matches("/chall/");
                            let parsed = rest
                                .split_once('/')
                                .and_then(|(id_s, kind)| Some((id_s.parse::<usize>().ok()?, kind)));
                            let outcome = if let Some((oid, kind)) = parsed {
                                let order_info = {
                                    let map = orders_c.lock().map_err(|_| {
                                        "mock ACME CA orders lock poisoned".to_owned()
                                    })?;
                                    map.get(&oid).map(|rec| (rec.domain.clone(), rec.token.clone()))
                                };
                                if let Some((domain, token)) = order_info {
                                    let mut challenge_err: Option<String> = None;
                                    if let Some(store) = &store_c {
                                        if kind == "http" {
                                            let val = store.get_http01_token(&domain, &token);
                                            let mut list = obs_http_c.lock().map_err(|_| {
                                                "mock ACME CA observed_http01_challenges lock poisoned"
                                                    .to_owned()
                                            })?;
                                            list.push(ObservedHttp01Challenge {
                                                domain: domain.clone(),
                                                token: token.clone(),
                                                key_auth: val,
                                            });
                                        } else if kind == "alpn" {
                                            if let Some(alpn_ck) = store.get_alpn_cert(&domain) {
                                                match verify_tls_alpn01_challenge_handshake(
                                                    &domain,
                                                    Arc::clone(&alpn_ck),
                                                    &prov_c,
                                                )
                                                .await
                                                {
                                                    Ok((presented_leaf, observed_scheme)) => {
                                                        let mut list =
                                                            obs_alpn_c.lock().map_err(|_| {
                                                                "mock ACME CA observed_alpn_challenge_certs lock poisoned"
                                                                    .to_owned()
                                                            })?;
                                                        list.push(ObservedAlpnChallenge {
                                                            domain: domain.clone(),
                                                            leaf_der: presented_leaf,
                                                            certified_key: alpn_ck,
                                                            observed_scheme,
                                                        });
                                                    }
                                                    Err(err) => {
                                                        challenge_err = Some(format!(
                                                            "TLS-ALPN-01 live challenge handshake failed for '{domain}': {err}"
                                                        ));
                                                    }
                                                }
                                            } else {
                                                challenge_err = Some(format!(
                                                    "missing live TLS-ALPN-01 challenge CertifiedKey for '{domain}'"
                                                ));
                                            }
                                        }
                                    }
                                    let mut map = orders_c.lock().map_err(|_| {
                                        "mock ACME CA orders lock poisoned".to_owned()
                                    })?;
                                    if let Some(rec) = map.get_mut(&oid) {
                                        if let Some(detail) = challenge_err {
                                            rec.authz_status = "invalid";
                                            rec.status = "invalid";
                                            Err(detail)
                                        } else {
                                            rec.authz_status = "valid";
                                            rec.status = "ready";
                                            let ctype = if kind == "http" {
                                                "http-01"
                                            } else {
                                                "tls-alpn-01"
                                            };
                                            Ok(Some(
                                                serde_json::json!({
                                                    "type": ctype,
                                                    "url": format!("{base_inner}{p}"),
                                                    "token": rec.token,
                                                    "status": "valid",
                                                })
                                                .to_string(),
                                            ))
                                        }
                                    } else {
                                        Ok(None)
                                    }
                                } else {
                                    Ok(None)
                                }
                            } else {
                                Ok(None)
                            };
                            match outcome {
                                Ok(Some(body)) => format!(
                                    "HTTP/1.1 200 OK\r\nReplay-Nonce: test-nonce-{nonce}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                ),
                                Ok(None) => format!(
                                    "HTTP/1.1 404 Not Found\r\nReplay-Nonce: test-nonce-{nonce}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                ),
                                Err(detail) => {
                                    let body = serde_json::json!({
                                        "type": "urn:ietf:params:acme:error:tls",
                                        "detail": detail,
                                        "status": 400,
                                    })
                                    .to_string();
                                    format!(
                                        "HTTP/1.1 400 Bad Request\r\nReplay-Nonce: test-nonce-{nonce}\r\nContent-Type: application/problem+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                        body.len()
                                    )
                                }
                            }
                        }
                        ("POST", p) if p.starts_with("/order/") => {
                            let id = p.trim_start_matches("/order/").parse::<usize>().ok();
                            let body_opt = match id {
                                Some(oid) => {
                                    let map = orders_c.lock().map_err(|_| {
                                        "mock ACME CA orders lock poisoned".to_owned()
                                    })?;
                                    map.get(&oid).map(|rec| {
                                        let mut obj = serde_json::json!({
                                            "status": rec.status,
                                            "identifiers": [{"type": "dns", "value": rec.domain}],
                                            "authorizations": [format!("{base_inner}/authz/{oid}")],
                                            "finalize": format!("{base_inner}/finalize/{oid}"),
                                        });
                                        if rec.cert_pem.is_some()
                                            && let Some(m) = obj.as_object_mut()
                                        {
                                            m.insert(
                                                "certificate".to_owned(),
                                                serde_json::Value::String(format!(
                                                    "{base_inner}/cert/{oid}"
                                                )),
                                            );
                                        }
                                        obj.to_string()
                                    })
                                }
                                None => None,
                            };
                            match body_opt {
                                Some(body) => format!(
                                    "HTTP/1.1 200 OK\r\nReplay-Nonce: test-nonce-{nonce}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                ),
                                None => format!(
                                    "HTTP/1.1 404 Not Found\r\nReplay-Nonce: test-nonce-{nonce}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                ),
                            }
                        }
                        ("POST", p) if p.starts_with("/finalize/") => {
                            let id = p.trim_start_matches("/finalize/").parse::<usize>().ok();
                            if let Some(oid) = id {
                                let mut counts = fin_counts_c.lock().map_err(|_| {
                                    "mock ACME CA finalize_counts_by_order lock poisoned".to_owned()
                                })?;
                                *counts.entry(oid).or_insert(0) += 1;
                            } else {
                                fin_unparsed_c.fetch_add(1, Ordering::SeqCst);
                            }
                            let csr_der_opt = decode_jws_payload_json(body_bytes).and_then(|v| {
                                let csr_b64 = v.get("csr")?.as_str()?;
                                base64::engine::general_purpose::URL_SAFE_NO_PAD
                                    .decode(csr_b64)
                                    .ok()
                            });
                            let domain_opt = match id {
                                Some(oid) => {
                                    let map = orders_c.lock().map_err(|_| {
                                        "mock ACME CA orders lock poisoned".to_owned()
                                    })?;
                                    map.get(&oid).map(|r| r.domain.clone())
                                }
                                None => None,
                            };
                            if let (Some(oid), Some(domain), Some(csr_der)) =
                                (id, domain_opt.as_ref(), csr_der_opt.as_ref())
                            {
                                let mut list = csrs_c.lock().map_err(|_| {
                                    "mock ACME CA submitted_csrs lock poisoned".to_owned()
                                })?;
                                list.push(MockSubmittedCsr {
                                    order_id: oid,
                                    domain: domain.clone(),
                                    csr_der: csr_der.clone(),
                                });
                            }
                            let behavior = match id {
                                Some(oid) => {
                                    let map = fin_scripts_c.lock().map_err(|_| {
                                        "mock ACME CA finalize_scripts lock poisoned".to_owned()
                                    })?;
                                    map.get(&oid).cloned()
                                }
                                None => None,
                            }
                            .unwrap_or(MockFinalizeBehavior::Accept);
                            match (behavior, id, domain_opt, csr_der_opt) {
                                (
                                    MockFinalizeBehavior::Reject {
                                        problem_type,
                                        detail,
                                    },
                                    Some(oid),
                                    Some(domain),
                                    Some(csr_der),
                                ) => {
                                    completed_finalize = Some(MockFinalizeEvent {
                                        order_id: Some(oid),
                                        domain: Some(domain),
                                        outcome: MockFinalizeOutcome::Rejected {
                                            problem_type: problem_type.clone(),
                                        },
                                        csr_der: Some(csr_der),
                                    });
                                    let body = serde_json::json!({
                                        "type": problem_type,
                                        "detail": detail,
                                        "status": 400,
                                    })
                                    .to_string();
                                    format!(
                                        "HTTP/1.1 400 Bad Request\r\nReplay-Nonce: test-nonce-{nonce}\r\nContent-Type: application/problem+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                        body.len()
                                    )
                                }
                                (
                                    MockFinalizeBehavior::Accept,
                                    Some(oid),
                                    Some(domain),
                                    Some(csr_der),
                                ) => match issue_leaf_for_csr(
                                    &csr_der,
                                    &domain,
                                    &inter_issuer_c,
                                    &inter_cert_pem_c,
                                    &inter_cert_der_c,
                                    &prov_c,
                                ) {
                                    Ok((cert_pem, chain_der)) => {
                                        {
                                            let mut map = orders_c.lock().map_err(|_| {
                                                "mock ACME CA orders lock poisoned".to_owned()
                                            })?;
                                            if let Some(rec) = map.get_mut(&oid) {
                                                rec.status = "valid";
                                                rec.cert_pem = Some(cert_pem);
                                            }
                                        }
                                        {
                                            let mut chains =
                                                issued_chains_c.lock().map_err(|_| {
                                                    "mock ACME CA issued_chains lock poisoned"
                                                        .to_owned()
                                                })?;
                                            chains.insert(oid, chain_der);
                                        }
                                        completed_finalize = Some(MockFinalizeEvent {
                                            order_id: Some(oid),
                                            domain: Some(domain.clone()),
                                            outcome: MockFinalizeOutcome::Accepted,
                                            csr_der: Some(csr_der),
                                        });
                                        let body = serde_json::json!({
                                            "status": "valid",
                                            "identifiers": [{"type": "dns", "value": domain}],
                                            "authorizations": [format!("{base_inner}/authz/{oid}")],
                                            "finalize": format!("{base_inner}/finalize/{oid}"),
                                            "certificate": format!("{base_inner}/cert/{oid}"),
                                        })
                                        .to_string();
                                        format!(
                                            "HTTP/1.1 200 OK\r\nReplay-Nonce: test-nonce-{nonce}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                            body.len()
                                        )
                                    }
                                    Err(detail) => {
                                        let problem_type =
                                            "urn:ietf:params:acme:error:badCSR".to_owned();
                                        completed_finalize = Some(MockFinalizeEvent {
                                            order_id: Some(oid),
                                            domain: Some(domain),
                                            outcome: MockFinalizeOutcome::Rejected {
                                                problem_type: problem_type.clone(),
                                            },
                                            csr_der: Some(csr_der),
                                        });
                                        let body = serde_json::json!({
                                            "type": problem_type,
                                            "detail": detail,
                                            "status": 400,
                                        })
                                        .to_string();
                                        format!(
                                            "HTTP/1.1 400 Bad Request\r\nReplay-Nonce: test-nonce-{nonce}\r\nContent-Type: application/problem+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                            body.len()
                                        )
                                    }
                                },
                                (_, oid, domain, csr_der) => {
                                    let detail = match (oid, domain.as_ref(), csr_der.as_ref()) {
                                        (None, _, _) => "invalid order id",
                                        (Some(_), None, _) => "unknown order",
                                        (Some(_), Some(_), None) => "missing or undecodable CSR",
                                        (Some(_), Some(_), Some(_)) => "malformed finalize request",
                                    };
                                    completed_finalize = Some(MockFinalizeEvent {
                                        order_id: oid,
                                        domain,
                                        outcome: MockFinalizeOutcome::Malformed {
                                            detail: detail.to_owned(),
                                        },
                                        csr_der,
                                    });
                                    let body = serde_json::json!({
                                        "type": "urn:ietf:params:acme:error:malformed",
                                        "detail": detail,
                                        "status": 400,
                                    })
                                    .to_string();
                                    format!(
                                        "HTTP/1.1 400 Bad Request\r\nReplay-Nonce: test-nonce-{nonce}\r\nContent-Type: application/problem+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                        body.len()
                                    )
                                }
                            }
                        }
                        ("POST", p) if p.starts_with("/cert/") => {
                            let id = p.trim_start_matches("/cert/").parse::<usize>().ok();
                            let pem_opt = match id {
                                Some(oid) => {
                                    let map = orders_c.lock().map_err(|_| {
                                        "mock ACME CA orders lock poisoned".to_owned()
                                    })?;
                                    map.get(&oid).and_then(|rec| rec.cert_pem.clone())
                                }
                                None => None,
                            };
                            match pem_opt {
                                Some(pem) => format!(
                                    "HTTP/1.1 200 OK\r\nReplay-Nonce: test-nonce-{nonce}\r\nContent-Type: application/pem-certificate-chain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{pem}",
                                    pem.len()
                                ),
                                None => format!(
                                    "HTTP/1.1 404 Not Found\r\nReplay-Nonce: test-nonce-{nonce}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                ),
                            }
                        }
                        _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_owned(),
                    };
                    tls.write_all(resp.as_bytes())
                        .await
                        .map_err(|err| format!("mock ACME CA response write failed: {err}"))?;
                    tls.flush()
                        .await
                        .map_err(|err| format!("mock ACME CA response flush failed: {err}"))?;
                    // HTTP/1.1 `Connection: close` clients may close the socket right after
                    // reading `Content-Length` bytes before TLS `close_notify` is sent.
                    if let Err(err) = tls.shutdown().await
                        && !matches!(
                            err.kind(),
                            std::io::ErrorKind::NotConnected
                                | std::io::ErrorKind::BrokenPipe
                                | std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::ConnectionAborted
                        )
                    {
                        return Err(format!("mock ACME CA TLS shutdown failed: {err}"));
                    }
                    if let Some(ev) = completed_finalize
                        && fin_tx_c.send(ev).is_err()
                    {
                        return Err(
                            "mock ACME CA finalize event receiver closed unexpectedly".to_owned()
                        );
                    }
                    Ok::<(), String>(())
                };
                let res = if tokio::time::Instant::now() >= conn_deadline {
                    Err(format!(
                        "mock ACME CA connection timed out after {MOCK_CA_CONN_TIMEOUT:?}"
                    ))
                } else {
                    match tokio::time::timeout_at(conn_deadline, async move {
                        tokio::select! {
                            biased;
                            _ = conn_shutdown.wait_for(|&stopped| stopped) => {
                                if let Ok(guard) = shutdown_delay_c.lock()
                                    && let Some(delay) = *guard
                                {
                                    std::thread::sleep(delay);
                                }
                                if tokio::time::Instant::now() >= conn_deadline {
                                    Err(format!(
                                        "mock ACME CA connection timed out after {MOCK_CA_CONN_TIMEOUT:?}"
                                    ))
                                } else {
                                    Ok(())
                                }
                            }
                            res = handle_conn => {
                                if tokio::time::Instant::now() >= conn_deadline {
                                    match res {
                                        Err(err) => Err(err),
                                        Ok(()) => Err(format!(
                                            "mock ACME CA connection timed out after {MOCK_CA_CONN_TIMEOUT:?}"
                                        )),
                                    }
                                } else {
                                    res
                                }
                            }
                        }
                    })
                    .await
                    {
                        Ok(res) => res,
                        Err(_) => Err(format!(
                            "mock ACME CA connection timed out after {MOCK_CA_CONN_TIMEOUT:?}"
                        )),
                    }
                };
                (conn_id, res)
            });
            while let Some(join_res) = conns.try_join_next() {
                record_mock_ca_conn_join(&mut errors, &mut active_deadlines, join_res);
            }
        }
        while let Some(join_res) = conns.try_join_next() {
            record_mock_ca_conn_join(&mut errors, &mut active_deadlines, join_res);
        }
        let drain_deadline = tokio::time::Instant::now() + MOCK_CA_DRAIN_TIMEOUT;
        let _ = worker_shutdown_tx.send(true);
        let drain_res = tokio::time::timeout_at(drain_deadline, async {
            while let Some(join_res) = conns.join_next().await {
                record_mock_ca_conn_join(&mut errors, &mut active_deadlines, join_res);
            }
        })
        .await;
        if drain_res.is_err() {
            let now = tokio::time::Instant::now();
            let expired_count = active_deadlines
                .values()
                .filter(|&&deadline| now >= deadline)
                .count();
            if expired_count > 0 {
                errors.push(format!(
                    "{expired_count} mock ACME CA connection task(s) exceeded peer deadline {MOCK_CA_CONN_TIMEOUT:?} before shutdown abort"
                ));
            }
            errors.push(format!(
                "timed out draining {} mock ACME CA connection task(s) within {MOCK_CA_DRAIN_TIMEOUT:?}",
                conns.len()
            ));
            conns.abort_all();
            let _ = tokio::time::timeout(MOCK_CA_DRAIN_TIMEOUT, async {
                while let Some(join_res) = conns.join_next().await {
                    record_mock_ca_conn_join(&mut errors, &mut active_deadlines, join_res);
                }
            })
            .await;
        } else if tokio::time::Instant::now() >= drain_deadline {
            errors.push(format!(
                "mock ACME CA connection drain completed after drain deadline {MOCK_CA_DRAIN_TIMEOUT:?}"
            ));
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    });

    Ok(MockAcmeCaHandle {
        directory_url,
        ca_cert_pem,
        inter_cert_der,
        ca_issuer,
        directory_hits,
        new_account_hits,
        ordered_domains,
        submitted_csrs,
        issued_chains,
        finalize_scripts,
        finalize_counts_by_order,
        finalize_unparsed_order_hits,
        finalize_events_rx: tokio::sync::Mutex::new(finalize_events_rx),
        observed_http01_challenges,
        observed_alpn_challenge_certs,
        accepted_workers,
        worker_shutdown_delay,
        shutdown_tx,
        task,
    })
}

/// ACME accounts written by first registration OR migrated from legacy flat
/// `account.json` MUST be reused by a fresh manager with the same state directory and email
/// (`account-<email hash>.json`), with ZERO second `POST /new-account` request and unchanged
/// credential bytes on disk.
#[tokio::test]
async fn acme_account_reuses_saved_and_migrated_credentials_without_reregistering() -> TestResult {
    use std::sync::atomic::Ordering;

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let base = std::env::temp_dir().join(format!(
        "miraserve-acme-acct-{}-{nanos}",
        std::process::id()
    ));
    create_test_dir_with_mode(&base, 0o755)?;

    let provider = build_crypto_provider(false);
    let ca = spawn_local_mock_acme_ca(&provider).await?;
    let ca_cert_path = base.join("ca.crt");
    write_test_file_with_mode(&ca_cert_path, ca.ca_cert_pem.as_bytes(), 0o644)?;

    let challenges = Arc::new(AcmeChallengeStore::new());
    let make_mgr = |state_dir: &std::path::Path| {
        let resolver = Arc::new(DynamicCertResolver::new(Arc::clone(&challenges)));
        let cfg = miraserve_config::AcmeConfig {
            email: "ops@example.test".to_owned(),
            challenge: miraserve_config::AcmeChallenge::TlsAlpn01,
            directory: Some(ca.directory_url.clone()),
            ari: false,
            short_lived: false,
        };
        miraserve_tls::AcmeManager::new(
            cfg,
            state_dir.to_path_buf(),
            Arc::clone(&challenges),
            resolver,
            Arc::clone(&provider),
        )
        .with_ca_root_pem(&ca_cert_path)
    };

    // 1. First registration creates and persists `account-<email hash>.json`.
    let state_dir = base.join("state");
    let mgr1 = make_mgr(&state_dir);
    let acc1 = mgr1.load_or_create_account().await?;
    assert!(
        acc1.id().ends_with("/acct/1"),
        "expected first registration account URL, got: {}",
        acc1.id()
    );
    assert_eq!(ca.new_account_hits.load(Ordering::SeqCst), 1);
    let saved_bytes = std::fs::read(mgr1.account_path())?;

    // 2. Fresh manager (simulating restart) MUST reuse the saved account with NO second registration.
    let mgr2 = make_mgr(&state_dir);
    let acc2 = mgr2.load_or_create_account().await?;
    assert_eq!(
        acc2.id(),
        acc1.id(),
        "restart must reuse original account ID"
    );
    assert_eq!(
        ca.new_account_hits.load(Ordering::SeqCst),
        1,
        "restart must NOT send a second POST /new-account registration"
    );
    assert!(
        ca.directory_hits.load(Ordering::SeqCst) >= 2,
        "fresh manager must still load directory metadata from the CA"
    );
    assert_eq!(
        std::fs::read(mgr2.account_path())?,
        saved_bytes,
        "stored account credentials must remain unchanged across restart"
    );

    // 3. Legacy flat `account.json` migration MUST also reuse the original account without re-registering.
    let legacy_state = base.join("legacy-state");
    create_test_dir_with_mode(&legacy_state, 0o700)?;
    miraserve_tls::write_secret_file(&legacy_state.join("account.json"), &saved_bytes)?;
    let mgr3 = make_mgr(&legacy_state);
    let acc3 = mgr3.load_or_create_account().await?;
    assert_eq!(
        acc3.id(),
        acc1.id(),
        "migrated legacy account must reuse original account ID"
    );
    assert_eq!(
        ca.new_account_hits.load(Ordering::SeqCst),
        1,
        "migrated legacy account must NOT trigger a new registration"
    );
    assert!(
        !legacy_state.join("account.json").exists(),
        "legacy flat account.json must be migrated out of root"
    );
    assert_eq!(std::fs::read(mgr3.account_path())?, saved_bytes);

    ca.shutdown().await?;
    let _ = std::fs::remove_dir_all(&base);
    Ok(())
}

/// `KeydClient::with_expected_server_uid` MUST NOT reuse pooled connections
/// authenticated under an earlier policy or share a pool with differently pinned clones.
#[cfg(unix)]
#[tokio::test]
async fn keyd_client_uid_pin_isolates_warm_pool_and_clones() -> TestResult {
    let sock_dir = std::path::PathBuf::from(format!("/tmp/ms-keyd-uidpin-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&sock_dir);
    std::fs::create_dir_all(&sock_dir)?;
    let sock_path = sock_dir.join("keyd.sock");

    let provider = build_crypto_provider(true);
    let (ck, _) = generate_dev_certificate(&["keyd-pin.example.test".to_owned()], &provider)?;
    let mut store = miraserve_tls::KeydKeyStore::new();
    store.insert_certified_key("pin", vec!["keyd-pin.example.test".to_owned()], true, ck)?;

    let endpoint = miraserve_tls::KeydEndpoint::Unix(sock_path.clone());
    let running = miraserve_tls::KeydServer::start(endpoint.clone(), store, false).await?;

    // Warm the default client's pool so it holds a live idle Unix connection.
    let warm_client =
        miraserve_tls::KeydClient::new(endpoint).with_io_timeout(Duration::from_secs(2));
    let warm_probe = warm_client.clone();
    let warm_count = tokio::task::spawn_blocking(move || warm_probe.probe_access()).await??;
    assert_eq!(warm_count, 1);

    let my_uid = std::fs::symlink_metadata(&sock_dir)?;
    let actual_uid = {
        use std::os::unix::fs::MetadataExt as _;
        my_uid.uid()
    };
    let wrong_uid = actual_uid.wrapping_add(12_345).max(1);

    // 1. A clone pinned to a wrong UID MUST NOT reuse `warm_client`'s warmed connection.
    let clone_wrong = warm_client.clone().with_expected_server_uid(wrong_uid);
    let clone_wrong_res = tokio::task::spawn_blocking(move || clone_wrong.probe_access()).await?;
    assert!(
        clone_wrong_res.is_err(),
        "cloned keyd client pinned to a different UID must reject and not reuse the warm pool"
    );

    // 2. Probe a clone of the warmed client with a different expected UID.
    let self_wrong = warm_client.clone().with_expected_server_uid(wrong_uid);
    let self_wrong_res = tokio::task::spawn_blocking(move || self_wrong.probe_access()).await?;
    assert!(
        self_wrong_res.is_err(),
        "re-pinning a warmed keyd client to a different UID must not reuse its prior pool"
    );

    // 3. Independently pinned clones: matching UID succeeds while mismatched clone still fails.
    let clone_ok = warm_client.clone().with_expected_server_uid(actual_uid);
    let clone_bad = clone_ok.clone().with_expected_server_uid(wrong_uid);
    let ok_res = tokio::task::spawn_blocking(move || clone_ok.probe_access()).await??;
    assert_eq!(ok_res, 1);
    let bad_res = tokio::task::spawn_blocking(move || clone_bad.probe_access()).await?;
    assert!(
        bad_res.is_err(),
        "clone re-pinned away from an authenticated UID must fail"
    );

    running.shutdown().await;
    let _ = std::fs::remove_dir_all(&sock_dir);
    Ok(())
}

/// Checks stale FIFO handling with a two-second watchdog and loads an ordinary cached certificate.
#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn acme_cache_rejects_stale_fifo_while_loading_valid_cache() -> TestResult {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let base = std::env::temp_dir().join(format!(
        "miraserve-acme-fifo-{}-{nanos}",
        std::process::id()
    ));
    let provider = build_crypto_provider(false);
    let challenges = Arc::new(AcmeChallengeStore::new());
    let resolver = Arc::new(DynamicCertResolver::new(Arc::clone(&challenges)));
    let cfg = miraserve_config::AcmeConfig {
        email: "fifo@example.test".to_owned(),
        challenge: miraserve_config::AcmeChallenge::TlsAlpn01,
        directory: Some("https://acme-staging-v02.api.letsencrypt.org/directory".to_owned()),
        ari: false,
        short_lived: false,
    };
    let mgr = Arc::new(miraserve_tls::AcmeManager::new(
        cfg,
        base.clone(),
        Arc::clone(&challenges),
        Arc::clone(&resolver),
        Arc::clone(&provider),
    ));

    let good_domain = "good-fifo.example.test";
    let fifo_domain = "stale-fifo.example.test";
    let (_, good_pem) = generate_dev_certificate(&[good_domain.to_owned()], &provider)?;
    mgr.install_and_persist_certificate_pem(good_domain, &good_pem.cert_pem, &good_pem.key_pem)?;

    // Place a stale FIFO with NO writer at `<certs_dir>/<fifo_domain>.bundle.pem` AND at the
    // account credentials path.
    let fifo_bundle = mgr.certs_dir().join(format!("{fifo_domain}.bundle.pem"));
    let fifo_acct = mgr.account_path();
    for fifo_path in [&fifo_bundle, &fifo_acct] {
        let status = std::process::Command::new("mkfifo")
            .arg(fifo_path)
            .status()?;
        assert!(
            status.success(),
            "mkfifo failed for {}",
            fifo_path.display()
        );
    }

    // Arm an independent OS watchdog thread around each probe.
    // After a two-second timeout, set `blocked` and attempt a nonblocking writer open every 20 ms
    // until the probe finishes.
    let run_with_fifo_watchdog = |fifo: &std::path::Path, f: &mut dyn FnMut()| -> bool {
        use std::sync::atomic::{AtomicBool, Ordering};
        let blocked = Arc::new(AtomicBool::new(false));
        let finished = Arc::new(AtomicBool::new(false));
        let blocked_bg = Arc::clone(&blocked);
        let finished_bg = Arc::clone(&finished);
        let fifo_bg = fifo.to_path_buf();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let watchdog = std::thread::spawn(move || {
            if done_rx.recv_timeout(Duration::from_secs(2)).is_err() {
                blocked_bg.store(true, Ordering::SeqCst);
                while !finished_bg.load(Ordering::SeqCst) {
                    let _ = rustix::fs::openat(
                        rustix::fs::CWD,
                        &fifo_bg,
                        rustix::fs::OFlags::WRONLY
                            | rustix::fs::OFlags::NONBLOCK
                            | rustix::fs::OFlags::CLOEXEC,
                        rustix::fs::Mode::empty(),
                    );
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        });
        f();
        finished.store(true, Ordering::SeqCst);
        let _ = done_tx.send(());
        let _ = watchdog.join();
        blocked.load(Ordering::SeqCst)
    };

    let mut fifo_needs_renew = false;
    let mut fifo_ari = None;
    let cache_blocked = run_with_fifo_watchdog(&fifo_bundle, &mut || {
        mgr.load_cached_certificates(&[fifo_domain.to_owned(), good_domain.to_owned()]);
        fifo_needs_renew = mgr.needs_renewal(fifo_domain);
        fifo_ari = mgr.cached_cert_ari_id(fifo_domain);
    });
    assert!(
        !cache_blocked,
        "two-second watchdog expired during the ACME cache probe"
    );
    assert!(
        fifo_needs_renew,
        "stale FIFO cert must be rejected as needing renewal"
    );
    assert!(fifo_ari.is_none(), "stale FIFO cert must yield no ARI id");
    assert!(
        resolver.lookup_host(fifo_domain).is_none(),
        "stale FIFO cert must not be loaded into the resolver"
    );
    assert!(
        resolver.lookup_host(good_domain).is_some(),
        "ordinary cached certificate must still load alongside a stale FIFO"
    );

    // Run `load_or_create_account` on a fresh runtime inside the watchdog-monitored closure.
    let mgr_acct = Arc::clone(&mgr);
    let mut acct_is_err = false;
    let acct_blocked = run_with_fifo_watchdog(&fifo_acct, &mut || {
        if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            acct_is_err = rt.block_on(mgr_acct.load_or_create_account()).is_err();
        }
    });
    assert!(
        !acct_blocked,
        "two-second watchdog expired during the ACME account probe"
    );
    assert!(acct_is_err, "expected an error for the FIFO account path");

    let _ = std::fs::remove_dir_all(&base);
    Ok(())
}

const EVENT_WAIT_DEADLINE: Duration = Duration::from_secs(30);
const IO_WAIT_DEADLINE: Duration = Duration::from_secs(15);
const MOCK_CA_CONN_TIMEOUT: Duration = Duration::from_secs(10);
const MOCK_CA_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

fn record_mock_ca_conn_join(
    errors: &mut Vec<String>,
    active_deadlines: &mut std::collections::HashMap<usize, tokio::time::Instant>,
    join_res: Result<(usize, Result<(), String>), tokio::task::JoinError>,
) {
    match join_res {
        Ok((conn_id, Ok(()))) => {
            active_deadlines.remove(&conn_id);
        }
        Ok((conn_id, Err(err))) => {
            active_deadlines.remove(&conn_id);
            errors.push(err);
        }
        Err(join_err) => {
            errors.push(format!("mock ACME CA connection task failed: {join_err}"));
        }
    }
}

async fn with_timeout<F, T>(
    deadline: Duration,
    label: &str,
    fut: F,
) -> Result<T, Box<dyn std::error::Error>>
where
    F: std::future::Future<Output = T>,
{
    tokio::time::timeout(deadline, fut)
        .await
        .map_err(|_| format!("timed out waiting for {label} within {deadline:?}").into())
}

fn create_test_dir_with_mode(path: &std::path::Path, mode: u32) -> std::io::Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

fn write_test_file_with_mode(
    path: &std::path::Path,
    contents: &[u8],
    mode: u32,
) -> std::io::Result<()> {
    std::fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    Ok(())
}

fn assert_path_absent(path: &std::path::Path) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => Err(format!(
            "expected path '{}' to be absent, found {:?}",
            path.display(),
            meta.file_type()
        )),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!(
            "failed to inspect expected-absent path '{}': {err}",
            path.display()
        )),
    }
}

fn assert_regular_file(path: &std::path::Path) -> Result<(), String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|err| format!("expected regular file '{}' to exist: {err}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "expected '{}' to be a regular file, found {:?}",
            path.display(),
            meta.file_type()
        ));
    }
    Ok(())
}

#[derive(Debug, Clone)]
enum SupervisorEvent {
    Issued { domain: String },
    Failed { domain: String, error: String },
}

#[derive(Default)]
struct SupervisorFieldVisitor {
    message: Option<String>,
    domain: Option<String>,
    error: Option<String>,
}

impl tracing::field::Visit for SupervisorFieldVisitor {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        match field.name() {
            "message" => self.message = Some(value.to_owned()),
            "domain" => self.domain = Some(value.to_owned()),
            "error" => self.error = Some(value.to_owned()),
            _ => {}
        }
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        match field.name() {
            "message" => self.message = Some(format!("{value:?}")),
            "domain" => self.domain = Some(format!("{value:?}")),
            "error" => self.error = Some(format!("{value:?}")),
            _ => {}
        }
    }
}

struct SupervisorEventSubscriber {
    tx: tokio::sync::mpsc::UnboundedSender<SupervisorEvent>,
}

impl tracing::Subscriber for SupervisorEventSubscriber {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut visitor = SupervisorFieldVisitor::default();
        event.record(&mut visitor);
        match visitor.message.as_deref() {
            Some("ACME certificate issued/renewed and installed live") => {
                if let Some(domain) = visitor.domain {
                    let _ = self.tx.send(SupervisorEvent::Issued { domain });
                }
            }
            Some("ACME certificate issuance failed; will retry with backoff") => {
                if let (Some(domain), Some(error)) = (visitor.domain, visitor.error) {
                    let _ = self.tx.send(SupervisorEvent::Failed { domain, error });
                }
            }
            _ => {}
        }
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

struct WithDispatch<F> {
    inner: std::pin::Pin<Box<F>>,
    dispatch: tracing::Dispatch,
}

impl<F: std::future::Future> std::future::Future for WithDispatch<F> {
    type Output = F::Output;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let dispatch = self.dispatch.clone();
        tracing::dispatcher::with_default(&dispatch, || self.inner.as_mut().poll(cx))
    }
}

struct ObservedRenewalLoop {
    stop_tx: tokio::sync::watch::Sender<bool>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl ObservedRenewalLoop {
    async fn stop(mut self, label: &str) -> TestResult {
        let signaled = self.stop_tx.send(true).is_ok();
        if let Some(mut handle) = self.handle.take() {
            if let Ok(join_res) = tokio::time::timeout(EVENT_WAIT_DEADLINE, &mut handle).await {
                join_res.map_err(|err| format!("{label} renewal loop panicked: {err}"))?;
            } else {
                handle.abort();
                return Err(format!(
                    "timed out waiting for {label} renewal loop to stop within {EVENT_WAIT_DEADLINE:?}"
                )
                .into());
            }
        }
        if !signaled {
            return Err(format!("{label} renewal loop exited before stop was requested").into());
        }
        Ok(())
    }
}

impl Drop for ObservedRenewalLoop {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

fn spawn_observed_renewal_loop<F>(
    mgr: Arc<miraserve_tls::AcmeManager>,
    domains_fn: F,
    reload_notify: Arc<tokio::sync::Notify>,
) -> (
    ObservedRenewalLoop,
    tokio::sync::mpsc::UnboundedReceiver<SupervisorEvent>,
)
where
    F: Fn() -> Vec<String> + Send + Sync + 'static,
{
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let dispatch = tracing::Dispatch::new(SupervisorEventSubscriber { tx });
    let fut = WithDispatch {
        inner: Box::pin(async move {
            mgr.run_renewal_loop_with_domains_and_notify(domains_fn, reload_notify, stop_rx)
                .await;
        }),
        dispatch,
    };
    (
        ObservedRenewalLoop {
            stop_tx,
            handle: Some(tokio::spawn(fut)),
        },
        rx,
    )
}

async fn recv_supervisor_event(
    rx: &mut tokio::sync::mpsc::UnboundedReceiver<SupervisorEvent>,
    deadline: Duration,
) -> Result<SupervisorEvent, Box<dyn std::error::Error>> {
    tokio::time::timeout(deadline, rx.recv())
        .await
        .map_err(|_| format!("timed out waiting for ACME supervisor event within {deadline:?}"))?
        .ok_or_else(|| "ACME supervisor event channel closed".into())
}

/// A tenant site's wildcard certificate never answers for a name another site owns
/// (that site falls back to the default certificate), so the tenant's quarantine cannot take
/// a sibling's certificate away; names nobody else owns still use the wildcard.
#[test]
fn tenant_wildcard_skips_names_owned_by_other_sites() -> Result<(), Box<dyn std::error::Error>> {
    let provider = build_crypto_provider(true);
    let (wild_cert, _) = generate_dev_certificate(&["*.example.test".to_owned()], &provider)?;
    let (default_cert, _) = generate_dev_certificate(&["fallback.test".to_owned()], &provider)?;
    let resolver = DynamicCertResolver::new(Arc::new(AcmeChallengeStore::new()));
    let tenant_wildcards = std::collections::HashMap::from([("example.test".to_owned(), 1_usize)]);
    let owners = std::collections::HashMap::from([
        ("panel.example.test".to_owned(), 0_usize),
        ("shop.example.test".to_owned(), 1_usize),
    ]);
    resolver.replace_all_with_owners(
        [("*.example.test".to_owned(), Arc::clone(&wild_cert))],
        Some(Arc::clone(&default_cert)),
        tenant_wildcards,
        owners,
    );
    let panel = resolver
        .lookup_host("panel.example.test")
        .ok_or("panel cert")?;
    assert!(Arc::ptr_eq(&panel, &default_cert), "another site's name");
    let shop = resolver
        .lookup_host("shop.example.test")
        .ok_or("shop cert")?;
    assert!(Arc::ptr_eq(&shop, &wild_cert), "the tenant's own name");
    let other = resolver
        .lookup_host("any.example.test")
        .ok_or("unowned cert")?;
    assert!(Arc::ptr_eq(&other, &wild_cert), "a name no site owns");
    Ok(())
}

#[derive(Debug)]
struct SchemeFilterServerVerifier {
    inner: Arc<dyn rustls::client::danger::ServerCertVerifier>,
    schemes: Vec<rustls::SignatureScheme>,
    observed_scheme: Arc<std::sync::Mutex<Option<rustls::SignatureScheme>>>,
}

impl rustls::client::danger::ServerCertVerifier for SchemeFilterServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        if let Ok(mut guard) = self.observed_scheme.lock() {
            *guard = Some(dss.scheme);
        }
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        if let Ok(mut guard) = self.observed_scheme.lock() {
            *guard = Some(dss.scheme);
        }
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.schemes.clone()
    }
}

struct HandshakeOutcome {
    version: ProtocolVersion,
    leaf_der: Vec<u8>,
    chain_der: Vec<Vec<u8>>,
    observed_scheme: Option<rustls::SignatureScheme>,
}

struct HandshakeErrors {
    client_err: Option<std::io::Error>,
    server_err: Option<std::io::Error>,
}

#[allow(clippy::too_many_lines)]
async fn run_sni_handshake_with_schemes(
    server_cfg: Arc<rustls::ServerConfig>,
    ca_cert_pem: &str,
    sni: &str,
    protocol_version: &'static rustls::SupportedProtocolVersion,
    offered_schemes: Option<Vec<rustls::SignatureScheme>>,
) -> Result<Result<HandshakeOutcome, HandshakeErrors>, Box<dyn std::error::Error>> {
    let mut roots = RootCertStore::empty();
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(ca_cert_pem.as_bytes()).collect::<Result<_, _>>()?;
    let (added, _) = roots.add_parsable_certificates(certs);
    assert_eq!(added, 1, "expected exactly one CA root certificate");

    let observed_scheme = Arc::new(std::sync::Mutex::new(None));
    let client_provider = build_crypto_provider(false);
    let client_cfg = if let Some(schemes) = offered_schemes {
        let webpki_verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::clone(&client_provider),
        )
        .build()?;
        let filtered = Arc::new(SchemeFilterServerVerifier {
            inner: webpki_verifier,
            schemes,
            observed_scheme: Arc::clone(&observed_scheme),
        });
        ClientConfig::builder_with_provider(client_provider)
            .with_protocol_versions(&[protocol_version])?
            .dangerous()
            .with_custom_certificate_verifier(filtered)
            .with_no_client_auth()
    } else {
        ClientConfig::builder_with_provider(client_provider)
            .with_protocol_versions(&[protocol_version])?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };

    let (client_io, server_io) = tokio::io::duplex(32 * 1024);
    let acceptor = TlsAcceptor::from(server_cfg);
    let connector = TlsConnector::from(Arc::new(client_cfg));
    let server_name = ServerName::try_from(sni.to_owned())?;

    let mut srv_task = tokio::spawn(async move {
        tokio::time::timeout(IO_WAIT_DEADLINE, async move {
            let mut tls = acceptor.accept(server_io).await?;
            let mut ping = [0_u8; 4];
            tls.read_exact(&mut ping).await?;
            if &ping != b"ping" {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("unexpected SNI test ping payload: {ping:?}"),
                ));
            }
            tls.write_all(b"pong").await?;
            tls.shutdown().await?;
            Ok::<_, std::io::Error>(())
        })
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("timed out in SNI test server handshake within {IO_WAIT_DEADLINE:?}"),
            )
        })?
    });

    let hs_res = tokio::time::timeout(IO_WAIT_DEADLINE, async {
        match connector.connect(server_name, client_io).await {
            Ok(mut client_tls) => {
                client_tls.write_all(b"ping").await?;
                let mut pong = [0_u8; 4];
                client_tls.read_exact(&mut pong).await?;
                assert_eq!(&pong, b"pong");
                let (_, conn) = client_tls.get_ref();
                let version = conn
                    .protocol_version()
                    .ok_or("missing negotiated protocol version")?;
                let peer_chain = conn
                    .peer_certificates()
                    .ok_or("missing server certificate chain")?;
                let leaf_der = peer_chain
                    .first()
                    .ok_or("missing server leaf certificate")?
                    .as_ref()
                    .to_vec();
                let chain_der: Vec<Vec<u8>> = peer_chain
                    .iter()
                    .map(|cert| cert.as_ref().to_vec())
                    .collect();
                let srv_res = (&mut srv_task).await?;
                if let Err(server_err) = srv_res {
                    if server_err.kind() == std::io::ErrorKind::TimedOut {
                        return Err(server_err.into());
                    }
                    return Ok(Err(HandshakeErrors {
                        client_err: None,
                        server_err: Some(server_err),
                    }));
                }
                let observed_scheme = *observed_scheme
                    .lock()
                    .map_err(|_| "observed_scheme lock poisoned")?;
                Ok(Ok(HandshakeOutcome {
                    version,
                    leaf_der,
                    chain_der,
                    observed_scheme,
                }))
            }
            Err(client_err) => {
                let server_err = (&mut srv_task).await?.err();
                if let Some(err) = server_err.as_ref()
                    && err.kind() == std::io::ErrorKind::TimedOut
                {
                    return Err(format!("SNI test server timed out: {err}").into());
                }
                Ok(Err(HandshakeErrors {
                    client_err: Some(client_err),
                    server_err,
                }))
            }
        }
    })
    .await;

    if let Ok(res) = hs_res {
        if res.is_err() {
            srv_task.abort();
        }
        res
    } else {
        srv_task.abort();
        Err(
            format!("timed out during SNI TLS handshake for '{sni}' within {IO_WAIT_DEADLINE:?}")
                .into(),
        )
    }
}

fn test_acme_cache_stem(domain: &str) -> String {
    let lower = domain.to_ascii_lowercase();
    let safe_prefix: String = lower
        .chars()
        .take(48)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let full = miraserve_tls::sha256_hex(lower.as_bytes());
    let short_hash = full.get(..16).unwrap_or("0000000000000000");
    format!("{safe_prefix}_{short_hash}")
}

fn assert_persisted_p384_pkcs8_and_chain(
    bundle_path: &std::path::Path,
    crt_path: &std::path::Path,
    key_path: &std::path::Path,
    expected_chain: &[CertificateDer<'static>],
    provider: &Arc<miraserve_tls::CryptoProvider>,
) -> Result<Arc<rustls::sign::CertifiedKey>, Box<dyn std::error::Error>> {
    use rustls::SignatureScheme;
    use rustls::pki_types::PrivateKeyDer;

    let bundle_raw = std::fs::read(bundle_path)?;
    let crt_raw = std::fs::read(crt_path)?;
    let key_raw = std::fs::read(key_path)?;
    let key_str = std::str::from_utf8(&key_raw)?;
    let key_lines: Vec<&str> = key_str.lines().collect();
    assert_eq!(
        key_lines.first().copied(),
        Some("-----BEGIN PRIVATE KEY-----"),
        "persisted leaf key must begin with PKCS#8 PRIVATE KEY PEM header"
    );
    assert_eq!(
        key_lines.last().copied(),
        Some("-----END PRIVATE KEY-----"),
        "persisted leaf key must end with PKCS#8 PRIVATE KEY PEM footer"
    );

    let key_entries: Vec<PrivateKeyDer<'static>> =
        PrivateKeyDer::pem_slice_iter(&key_raw).collect::<Result<_, _>>()?;
    assert_eq!(
        key_entries.len(),
        1,
        "persisted .key must contain exactly one private key"
    );
    let PrivateKeyDer::Pkcs8(key_pkcs8) = key_entries
        .into_iter()
        .next()
        .ok_or("missing private key in persisted .key")?
    else {
        return Err("persisted .key private key must parse as PKCS#8".into());
    };

    let bundle_key_entries: Vec<PrivateKeyDer<'static>> =
        PrivateKeyDer::pem_slice_iter(&bundle_raw).collect::<Result<_, _>>()?;
    assert_eq!(
        bundle_key_entries.len(),
        1,
        "persisted .bundle.pem must contain exactly one private key"
    );
    let PrivateKeyDer::Pkcs8(bundle_pkcs8) = bundle_key_entries
        .into_iter()
        .next()
        .ok_or("missing private key in persisted .bundle.pem")?
    else {
        return Err("persisted .bundle.pem private key must parse as PKCS#8".into());
    };
    assert_eq!(
        bundle_pkcs8.secret_pkcs8_der(),
        key_pkcs8.secret_pkcs8_der(),
        "persisted .bundle.pem and .key PKCS#8 DER bytes must match"
    );

    assert_eq!(
        expected_chain.len(),
        2,
        "expected CA-recorded [leaf, intermediate] certificate chain"
    );
    let bundle_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(&bundle_raw).collect::<Result<_, _>>()?;
    let crt_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(&crt_raw).collect::<Result<_, _>>()?;
    assert_eq!(
        bundle_certs.as_slice(),
        expected_chain,
        "persisted .bundle.pem certificate DER sequence must match CA-recorded [leaf, intermediate]"
    );
    assert_eq!(
        crt_certs.as_slice(),
        expected_chain,
        "persisted .crt certificate DER sequence must match CA-recorded [leaf, intermediate]"
    );

    let reloaded_bundle =
        miraserve_tls::load_certified_key_from_pem(&bundle_raw, &bundle_raw, provider)?;
    let reloaded_pair = miraserve_tls::load_certified_key_from_pem(&crt_raw, &key_raw, provider)?;
    for (label, ck) in [
        ("bundle", &reloaded_bundle),
        ("legacy pair", &reloaded_pair),
    ] {
        assert_eq!(
            ck.cert.as_slice(),
            expected_chain,
            "reloaded P-384 {label} certificate chain must match CA-recorded [leaf, intermediate]"
        );
        let signer = ck
            .key
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP384_SHA384])
            .ok_or_else(|| {
                format!("reloaded P-384 {label} key must support ECDSA_NISTP384_SHA384")
            })?;
        assert_eq!(
            signer.scheme(),
            SignatureScheme::ECDSA_NISTP384_SHA384,
            "reloaded P-384 {label} signer must report scheme 0x0503"
        );
        assert!(
            ck.key
                .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
                .is_none(),
            "reloaded P-384 {label} key must not choose ECDSA_NISTP256_SHA256"
        );
    }
    Ok(reloaded_bundle)
}

fn assert_tls_alpn01_cert_identity(
    cert_der: &[u8],
    expected_domain: &str,
    expected_digest_hex: &str,
) -> TestResult {
    use std::fmt::Write as _;
    use x509_parser::extensions::{GeneralName, ParsedExtension};
    use x509_parser::prelude::{FromDer as _, X509Certificate};

    let (rem, alpn_cert) = X509Certificate::from_der(cert_der)
        .map_err(|err| format!("failed to parse ALPN challenge cert DER: {err}"))?;
    assert!(
        rem.is_empty(),
        "trailing DER bytes after ALPN challenge cert"
    );

    let mut san_ext_count = 0_usize;
    let mut san_entries: Vec<GeneralName<'_>> = Vec::new();
    let mut acme_ext_count = 0_usize;
    let mut acme_ext_match = None;
    for ext in alpn_cert.extensions() {
        let oid = ext.oid.to_id_string();
        if oid == "2.5.29.17" {
            san_ext_count += 1;
            let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() else {
                return Err("failed to parse SAN extension on ALPN challenge cert".into());
            };
            san_entries.extend(san.general_names.iter().cloned());
        } else if oid == "1.3.6.1.5.5.7.1.31" {
            acme_ext_count += 1;
            acme_ext_match = Some(ext);
        }
    }
    assert_eq!(
        san_ext_count, 1,
        "TLS-ALPN-01 challenge cert must contain exactly one SAN extension"
    );
    assert_eq!(
        san_entries,
        vec![GeneralName::DNSName(expected_domain)],
        "TLS-ALPN-01 challenge cert SAN list must contain only the expected DNS name"
    );

    assert_eq!(
        acme_ext_count, 1,
        "TLS-ALPN-01 challenge cert must contain exactly one id-pe-acmeIdentifier extension"
    );
    let acme_ext =
        acme_ext_match.ok_or("missing id-pe-acmeIdentifier extension in ALPN challenge cert")?;
    assert!(
        acme_ext.critical,
        "id-pe-acmeIdentifier extension must be critical"
    );
    assert_eq!(
        acme_ext.value.len(),
        34,
        "id-pe-acmeIdentifier value must be a 34-byte DER OCTET STRING TLV"
    );
    assert_eq!(
        acme_ext.value.get(..2),
        Some(&[0x04_u8, 0x20_u8][..]),
        "id-pe-acmeIdentifier value must begin with DER OCTET STRING (len 32)"
    );
    let mut actual_digest_hex = String::with_capacity(64);
    for &byte in acme_ext.value.get(2..).unwrap_or_default() {
        let _ = write!(&mut actual_digest_hex, "{byte:02x}");
    }
    assert_eq!(
        actual_digest_hex, expected_digest_hex,
        "TLS-ALPN-01 acmeIdentifier digest must match expected key authorization digest"
    );
    Ok(())
}

/// Offline end-to-end ACME issuance over HTTP-01 and TLS-ALPN-01 produces a P-384 CSR with an
/// empty subject, exact DNS SAN, P-384 SPKI, ECDSA-SHA384 signature OID, valid self-signature,
/// matching persisted PKCS#8 private key, and a working TLS 1.3 handshake, while challenge and
/// dev keys remain P-256.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn acme_obtain_certificate_issues_p384_leaf_via_http01_and_tls_alpn01() -> TestResult {
    use rustls::SignatureScheme;

    let nanos = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let base = std::env::temp_dir().join(format!(
        "miraserve-acme-p384-e2e-{}-{nanos}",
        std::process::id()
    ));
    create_test_dir_with_mode(&base, 0o755)?;

    let provider = build_crypto_provider(false);
    let challenges = Arc::new(AcmeChallengeStore::new());
    let ca = spawn_local_mock_acme_ca_with_store(&provider, Some(Arc::clone(&challenges))).await?;
    let ca_cert_path = base.join("ca.crt");
    write_test_file_with_mode(&ca_cert_path, ca.ca_cert_pem.as_bytes(), 0o644)?;

    let cases = [
        (
            "http01.example.test",
            miraserve_config::AcmeChallenge::Http01,
            base.join("state-http01"),
        ),
        (
            "alpn01.example.test",
            miraserve_config::AcmeChallenge::TlsAlpn01,
            base.join("state-alpn01"),
        ),
    ];

    let mut seen_spkis = std::collections::HashSet::new();
    let mut http01_account_thumbprint: Option<String> = None;
    let mut alpn01_account_thumbprint: Option<String> = None;
    for (idx, (domain, challenge_kind, state_dir)) in cases.iter().enumerate() {
        let expected_order_id = idx + 1;
        let resolver = Arc::new(DynamicCertResolver::new(Arc::clone(&challenges)));
        let cfg = miraserve_config::AcmeConfig {
            email: "ops@example.test".to_owned(),
            challenge: *challenge_kind,
            directory: Some(ca.directory_url.clone()),
            ari: false,
            short_lived: false,
        };
        let mgr = miraserve_tls::AcmeManager::new(
            cfg,
            state_dir.clone(),
            Arc::clone(&challenges),
            Arc::clone(&resolver),
            Arc::clone(&provider),
        )
        .with_ca_root_pem(&ca_cert_path);

        let account = with_timeout(
            EVENT_WAIT_DEADLINE,
            &format!("AcmeManager::load_or_create_account ({domain})"),
            mgr.load_or_create_account(),
        )
        .await??;
        match challenge_kind {
            miraserve_config::AcmeChallenge::Http01 => {
                http01_account_thumbprint = Some(account.key_thumbprint().to_owned());
            }
            miraserve_config::AcmeChallenge::TlsAlpn01 => {
                alpn01_account_thumbprint = Some(account.key_thumbprint().to_owned());
            }
            miraserve_config::AcmeChallenge::Dns01 => {
                return Err("unexpected DNS-01 case in HTTP-01/TLS-ALPN-01 test".into());
            }
        }
        let issued = with_timeout(
            EVENT_WAIT_DEADLINE,
            &format!("AcmeManager::obtain_certificate ({domain})"),
            mgr.obtain_certificate(&account, domain),
        )
        .await??;
        let fin_ev = ca.recv_finalize_event(EVENT_WAIT_DEADLINE).await?;
        assert_eq!(fin_ev.order_id, Some(expected_order_id));
        assert_eq!(fin_ev.domain.as_deref(), Some(*domain));
        assert_eq!(fin_ev.outcome, MockFinalizeOutcome::Accepted);
        assert!(ca.try_recv_finalize_event().await?.is_none());
        assert_eq!(ca.finalize_count_for_order(expected_order_id)?, 1);
        assert_eq!(ca.total_finalize_count()?, expected_order_id);

        // Inspect submitted CSR for this order.
        let fin_csr_der = fin_ev
            .csr_der
            .as_deref()
            .ok_or("expected CSR DER in accepted finalize event")?;
        let csr_spki_der = verify_p384_csr_strict(fin_csr_der, domain, &provider)?;
        assert!(
            seen_spkis.insert(csr_spki_der.clone()),
            "each ACME order must generate a distinct P-384 CSR public key"
        );
        {
            let csrs = ca
                .submitted_csrs
                .lock()
                .map_err(|_| "submitted_csrs lock poisoned")?;
            assert_eq!(csrs.len(), expected_order_id);
            let entry = csrs
                .get(idx)
                .ok_or("expected submitted CSR for ACME order")?;
            assert_eq!(entry.order_id, expected_order_id);
            assert_eq!(entry.domain, *domain);
            assert_eq!(entry.csr_der.as_slice(), fin_csr_der);
        }

        // Compare against the CA's independently recorded [leaf, intermediate] DER sequence.
        let expected_chain_der = ca.issued_chain_der(expected_order_id)?;
        assert_eq!(
            expected_chain_der.len(),
            2,
            "mock CA must independently record a 2-cert [leaf, intermediate] chain"
        );
        assert_eq!(
            expected_chain_der.get(1).map(Vec::as_slice),
            Some(ca.inter_cert_der.as_slice()),
            "second cert in CA-recorded chain must be the intermediate CA"
        );
        assert_ne!(
            expected_chain_der.first(),
            expected_chain_der.get(1),
            "leaf and intermediate certs must differ"
        );
        let expected_chain = ca.issued_chain_certs(expected_order_id)?;
        assert_eq!(
            issued.cert, expected_chain,
            "obtain_certificate must return the CA-recorded [leaf, intermediate] chain"
        );

        // Issued leaf SPKI must match the submitted CSR's P-384 public key byte-for-byte,
        // and the live resolver must hold the exact CA-recorded chain.
        let installed = resolver
            .lookup_host(domain)
            .ok_or("obtain_certificate must install issued certificate into resolver")?;
        assert_eq!(
            installed.cert, expected_chain,
            "installed resolver certificate chain must match CA-recorded [leaf, intermediate] chain"
        );
        let issued_leaf = expected_chain
            .first()
            .ok_or("CA-recorded chain missing leaf cert")?;
        let leaf_spki_der = assert_cert_der_ec_curve(issued_leaf.as_ref(), OID_SECP384R1, None)?;
        assert_eq!(
            leaf_spki_der, csr_spki_der,
            "issued leaf certificate SPKI must match the CSR's public key"
        );

        // Persisted PKCS#8 private key and full [leaf, intermediate] chain in `.bundle.pem` and
        // `.crt`/`.key` match the CA's independently recorded DER sequence and select only `0x0503`.
        let certs_dir = mgr.certs_dir();
        let stem = test_acme_cache_stem(domain);
        let reloaded_bundle = assert_persisted_p384_pkcs8_and_chain(
            &certs_dir.join(format!("{stem}.bundle.pem")),
            &certs_dir.join(format!("{stem}.crt")),
            &certs_dir.join(format!("{stem}.key")),
            &expected_chain,
            &provider,
        )?;

        // Complete a real TLS 1.3 handshake using the persisted key and chain against a root-only
        // trust store and verify the full presented chain.
        let hs_resolver = Arc::new(DynamicCertResolver::new(
            Arc::new(AcmeChallengeStore::new()),
        ));
        hs_resolver.upsert_acme_host(domain, reloaded_bundle);
        let tls_set = TlsConfigSet::build(hs_resolver, &[Protocol::H2, Protocol::H1])?;
        let outcome = run_sni_handshake_with_schemes(
            Arc::clone(&tls_set.tls13_pqc),
            &ca.ca_cert_pem,
            domain,
            &rustls::version::TLS13,
            None,
        )
        .await?
        .map_err(|errs| {
            format!(
                "persisted P-384 handshake failed: client={:?} server={:?}",
                errs.client_err, errs.server_err
            )
        })?;
        assert_eq!(outcome.version, ProtocolVersion::TLSv1_3);
        assert_eq!(outcome.leaf_der, issued_leaf.as_ref());
        assert_eq!(
            outcome.chain_der, expected_chain_der,
            "persisted P-384 handshake must present the full CA-recorded [leaf, intermediate] chain"
        );
    }

    // Verify HTTP-01 token was observed while active and cleaned up afterwards.
    {
        let http_obs = ca
            .observed_http01_challenges
            .lock()
            .map_err(|_| "http01 lock poisoned")?;
        assert_eq!(http_obs.len(), 1);
        let obs = http_obs
            .first()
            .ok_or("missing observed HTTP-01 challenge")?;
        assert_eq!(obs.domain, "http01.example.test");
        assert_eq!(obs.token, "tok-order-1");
        let thumbprint = http01_account_thumbprint
            .as_deref()
            .ok_or("missing saved HTTP-01 account thumbprint")?;
        let key_auth = obs
            .key_auth
            .as_deref()
            .ok_or("HTTP-01 key authorization must be present during set_ready")?;
        assert_eq!(
            key_auth,
            format!("{}.{thumbprint}", obs.token),
            "unexpected HTTP-01 key authorization for token '{}'",
            obs.token
        );
        assert!(
            !challenges.has_http01_token(&obs.domain, &obs.token),
            "HTTP-01 token must be cleared after issuance"
        );
    }

    // Verify TLS-ALPN-01 challenge key captured during live issuance (and direct helper) is still P-256.
    {
        let alpn_obs = ca
            .observed_alpn_challenge_certs
            .lock()
            .map_err(|_| "alpn lock poisoned")?;
        assert_eq!(alpn_obs.len(), 1);
        let obs = alpn_obs
            .first()
            .ok_or("missing observed TLS-ALPN-01 challenge cert")?;
        assert_eq!(obs.domain, "alpn01.example.test");
        assert_cert_der_ec_curve(&obs.leaf_der, OID_SECP256R1, Some(OID_ECDSA_WITH_SHA256))?;
        let alpn_thumbprint = alpn01_account_thumbprint
            .as_deref()
            .ok_or("missing saved TLS-ALPN-01 account thumbprint")?;
        let expected_digest_hex =
            miraserve_tls::sha256_hex(format!("tok-order-2.{alpn_thumbprint}").as_bytes());
        assert_tls_alpn01_cert_identity(
            &obs.leaf_der,
            "alpn01.example.test",
            &expected_digest_hex,
        )?;
        assert_eq!(
            obs.observed_scheme,
            Some(SignatureScheme::ECDSA_NISTP256_SHA256),
            "live TLS-ALPN-01 challenge handshake must sign with P-256 (0x0403)"
        );
        let live_alpn_signer = obs
            .certified_key
            .key
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .ok_or("live TLS-ALPN-01 challenge key must support ECDSA_NISTP256_SHA256")?;
        assert_eq!(
            live_alpn_signer.scheme(),
            SignatureScheme::ECDSA_NISTP256_SHA256
        );
        assert!(
            obs.certified_key
                .key
                .choose_scheme(&[SignatureScheme::ECDSA_NISTP384_SHA384])
                .is_none()
        );
        assert!(
            !challenges.has_alpn_challenge(&obs.domain),
            "TLS-ALPN-01 challenge cert must be cleared after issuance"
        );
    }
    let direct_alpn = build_tls_alpn_01_cert("alpn-check.example.test", &[0x5A_u8; 32], &provider)?;
    let (direct_alpn_presented, direct_alpn_scheme) = verify_tls_alpn01_challenge_handshake(
        "alpn-check.example.test",
        Arc::clone(&direct_alpn),
        &provider,
    )
    .await?;
    assert_eq!(
        direct_alpn_scheme,
        Some(SignatureScheme::ECDSA_NISTP256_SHA256)
    );
    let direct_alpn_leaf = direct_alpn
        .cert
        .first()
        .ok_or("missing ALPN cert leaf")?
        .as_ref();
    assert_eq!(direct_alpn_presented.as_slice(), direct_alpn_leaf);
    assert_cert_der_ec_curve(direct_alpn_leaf, OID_SECP256R1, Some(OID_ECDSA_WITH_SHA256))?;
    assert_tls_alpn01_cert_identity(
        direct_alpn_leaf,
        "alpn-check.example.test",
        &"5a".repeat(32),
    )?;
    let direct_alpn_signer = direct_alpn
        .key
        .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
        .ok_or("TLS-ALPN-01 challenge key must support ECDSA_NISTP256_SHA256")?;
    assert_eq!(
        direct_alpn_signer.scheme(),
        SignatureScheme::ECDSA_NISTP256_SHA256
    );
    assert!(
        direct_alpn
            .key
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP384_SHA384])
            .is_none()
    );

    // Verify dev keys are still P-256, and confirm the TLS-ALPN-01 challenge handshake rejects a
    // valid challenge certificate paired with a different P-256 signing key.
    let (dev_ck, _) = generate_dev_certificate(&["dev.example.test".to_owned()], &provider)?;
    let mismatched_alpn = Arc::new(rustls::sign::CertifiedKey::new(
        direct_alpn.cert.clone(),
        Arc::clone(&dev_ck.key),
    ));
    assert!(
        verify_tls_alpn01_challenge_handshake(
            "alpn-check.example.test",
            mismatched_alpn,
            &provider,
        )
        .await
        .is_err(),
        "TLS-ALPN-01 challenge handshake must reject a certificate paired with a mismatched P-256 key"
    );
    assert_cert_der_ec_curve(
        dev_ck.cert.first().ok_or("missing dev cert leaf")?.as_ref(),
        OID_SECP256R1,
        Some(OID_ECDSA_WITH_SHA256),
    )?;
    let dev_signer = dev_ck
        .key
        .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
        .ok_or("dev certificate key must support ECDSA_NISTP256_SHA256")?;
    assert_eq!(dev_signer.scheme(), SignatureScheme::ECDSA_NISTP256_SHA256);
    assert!(
        dev_ck
            .key
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP384_SHA384])
            .is_none()
    );

    // Negative control (audit item 6): a validly re-signed P-384 CSR with DER NULL (`05 00`)
    // appended inside the SAN extension value after the valid GeneralNames SEQUENCE must be
    // rejected by `verify_p384_csr_strict`, even though x509-parser's `ParsedExtension` helper
    // discards unconsumed trailing SAN bytes.
    {
        use x509_parser::certification_request::X509CertificationRequest;
        use x509_parser::extensions::{GeneralName, ParsedExtension};
        use x509_parser::prelude::FromDer as _;

        let san_check_domain = "san-check.example.test";
        let clean_csr_der =
            build_resigned_p384_csr_with_san_suffix(san_check_domain, &[], &provider)?;
        verify_p384_csr_strict(&clean_csr_der, san_check_domain, &provider)?;

        let mutated_csr_der =
            build_resigned_p384_csr_with_san_suffix(san_check_domain, &[0x05, 0x00], &provider)?;
        let (rem, parsed_mutated) = X509CertificationRequest::from_der(&mutated_csr_der)
            .map_err(|err| format!("failed to parse mutated P-384 CSR: {err}"))?;
        assert!(
            rem.is_empty(),
            "mutated CSR outer DER must have no trailing bytes"
        );
        assert_eq!(parsed_mutated.signature_value.unused_bits, 0);
        verify_csr_self_signature(&parsed_mutated, &provider)?;
        let mut saw_x509_parsed_san = false;
        for attr in parsed_mutated.certification_request_info.iter_attributes() {
            if let x509_parser::cri_attributes::ParsedCriAttribute::ExtensionRequest(requested) =
                attr.parsed_attribute()
            {
                for ext in &requested.extensions {
                    if ext.oid.to_id_string() == OID_EXT_SUBJECT_ALT_NAME
                        && let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension()
                        && san.general_names == [GeneralName::DNSName(san_check_domain)]
                    {
                        saw_x509_parsed_san = true;
                    }
                }
            }
        }
        assert!(
            saw_x509_parsed_san,
            "mutated CSR must reproduce x509-parser's discarded-suffix SAN parse"
        );
        assert!(
            verify_p384_csr_strict(&mutated_csr_der, san_check_domain, &provider).is_err(),
            "verify_p384_csr_strict must reject a re-signed CSR with 05 00 appended inside SAN extnValue"
        );
    }

    ca.shutdown().await?;
    let _ = std::fs::remove_dir_all(&base);
    Ok(())
}

/// Mixed P-256 and P-384 operation: a valid cached P-256 host in 0.1.9 layout coexists with a
/// newly issued P-384 host before and after reload, receives no curve-triggered order, renews to
/// P-384 when due, and reloads cleanly in fresh in-process managers from a bundle-only cache and
/// a legacy-pair-only cache.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn acme_mixed_p256_and_p384_hosts_reload_renewal_and_cache_restarts() -> TestResult {
    use std::collections::HashSet;

    let nanos = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let base = std::env::temp_dir().join(format!(
        "miraserve-acme-mixed-{}-{nanos}",
        std::process::id()
    ));
    create_test_dir_with_mode(&base, 0o755)?;

    let provider = build_crypto_provider(false);
    let challenges = Arc::new(AcmeChallengeStore::new());
    let ca = spawn_local_mock_acme_ca_with_store(&provider, Some(Arc::clone(&challenges))).await?;
    let ca_cert_path = base.join("ca.crt");
    write_test_file_with_mode(&ca_cert_path, ca.ca_cert_pem.as_bytes(), 0o644)?;

    let state_dir = base.join("state");
    let make_mgr_in = |dir: &std::path::Path, resolver: Arc<DynamicCertResolver>| {
        let cfg = miraserve_config::AcmeConfig {
            email: "mixed@example.test".to_owned(),
            challenge: miraserve_config::AcmeChallenge::Http01,
            directory: Some(ca.directory_url.clone()),
            ari: false,
            short_lived: false,
        };
        Arc::new(
            miraserve_tls::AcmeManager::new(
                cfg,
                dir.to_path_buf(),
                Arc::clone(&challenges),
                resolver,
                Arc::clone(&provider),
            )
            .with_ca_root_pem(&ca_cert_path)
            .with_min_order_interval(Duration::ZERO),
        )
    };
    let make_mgr = |resolver: Arc<DynamicCertResolver>| make_mgr_in(&state_dir, resolver);

    let p256_host = "p256-cached.example.test";
    let p384_host = "p384-issued.example.test";

    // 1. Seed a valid P-256 cached host in 0.1.9 layout (`certs/<host>.{bundle.pem,crt,key}`).
    let now = std::time::SystemTime::now();
    let (p256_cert_pem, p256_key_pem) = ca.issue_p256_leaf(
        p256_host,
        now - Duration::from_hours(24),
        now + Duration::from_hours(24 * 80),
    )?;
    let seeded_p256_leaf_der = CertificateDer::from_pem_slice(p256_cert_pem.as_bytes())?
        .as_ref()
        .to_vec();
    let seed_resolver = Arc::new(DynamicCertResolver::new(Arc::clone(&challenges)));
    let seed_mgr = make_mgr(seed_resolver);
    let certs_dir = seed_mgr.certs_dir();
    miraserve_tls::create_private_dir_all(&certs_dir)?;
    let p256_stem = test_acme_cache_stem(p256_host);
    let p384_stem = test_acme_cache_stem(p384_host);
    let bundle_contents = format!("{p256_key_pem}\n{p256_cert_pem}");
    miraserve_tls::write_secret_file(
        &certs_dir.join(format!("{p256_stem}.bundle.pem")),
        bundle_contents.as_bytes(),
    )?;
    write_test_file_with_mode(
        &certs_dir.join(format!("{p256_stem}.crt")),
        p256_cert_pem.as_bytes(),
        0o644,
    )?;
    miraserve_tls::write_secret_file(
        &certs_dir.join(format!("{p256_stem}.key")),
        p256_key_pem.as_bytes(),
    )?;

    // 2. Start a manager that loads the cached P-256 host and runs the ACME supervisor over both
    //    hosts: the P-256 host must NOT be ordered, while the second host is issued with P-384.
    let resolver = Arc::new(DynamicCertResolver::new(Arc::clone(&challenges)));
    let mgr = make_mgr(Arc::clone(&resolver));
    mgr.load_cached_certificates(&[p256_host.to_owned(), p384_host.to_owned()]);
    assert!(
        !mgr.needs_renewal(p256_host),
        "valid cached P-256 host must not trigger renewal solely because of its curve"
    );
    assert!(mgr.needs_renewal(p384_host));

    let reload_notify = Arc::new(tokio::sync::Notify::new());
    let (loop_handle, mut sup_rx) = spawn_observed_renewal_loop(
        Arc::clone(&mgr),
        move || vec![p256_host.to_owned(), p384_host.to_owned()],
        Arc::clone(&reload_notify),
    );

    let first_sup_ev = recv_supervisor_event(&mut sup_rx, EVENT_WAIT_DEADLINE).await?;
    assert!(
        matches!(first_sup_ev, SupervisorEvent::Issued { ref domain } if domain == p384_host),
        "expected supervisor issuance event for {p384_host}, got {first_sup_ev:?}"
    );
    let first_fin_ev = ca.recv_finalize_event(EVENT_WAIT_DEADLINE).await?;
    assert_eq!(first_fin_ev.order_id, Some(1));
    assert_eq!(first_fin_ev.domain.as_deref(), Some(p384_host));
    assert_eq!(first_fin_ev.outcome, MockFinalizeOutcome::Accepted);
    assert!(ca.try_recv_finalize_event().await?.is_none());
    assert_eq!(ca.finalize_count_for_order(1)?, 1);
    assert_eq!(ca.total_finalize_count()?, 1);
    let first_csr_der = first_fin_ev
        .csr_der
        .as_deref()
        .ok_or("expected CSR DER in order 1 finalize event")?;
    let order1_spki = verify_p384_csr_strict(first_csr_der, p384_host, &provider)?;
    let order1_chain_der = ca.issued_chain_der(1)?;
    assert_eq!(order1_chain_der.len(), 2);
    assert_eq!(
        order1_chain_der.get(1).map(Vec::as_slice),
        Some(ca.inter_cert_der.as_slice())
    );
    let order1_chain = ca.issued_chain_certs(1)?;
    assert_persisted_p384_pkcs8_and_chain(
        &certs_dir.join(format!("{p384_stem}.bundle.pem")),
        &certs_dir.join(format!("{p384_stem}.crt")),
        &certs_dir.join(format!("{p384_stem}.key")),
        &order1_chain,
        &provider,
    )?;

    assert!(
        resolver.lookup_host(p384_host).is_some(),
        "supervisor must issue P-384 host"
    );
    loop_handle.stop("mixed-initial").await?;
    assert!(
        sup_rx.try_recv().is_err(),
        "mixed-initial renewal loop must not emit extra supervisor events"
    );

    {
        let ordered = ca
            .ordered_domains
            .lock()
            .map_err(|_| "ordered_domains lock poisoned")?;
        assert_eq!(
            ordered.as_slice(),
            &[p384_host.to_owned()],
            "valid P-256 host must receive no order because of its curve"
        );
    }

    // 3. Verify both hosts by SNI over live TLS 1.3 handshakes BEFORE reload.
    let tls_set = TlsConfigSet::build(Arc::clone(&resolver), &[Protocol::H2, Protocol::H1])?;
    let hs_p256_before = run_sni_handshake_with_schemes(
        Arc::clone(&tls_set.tls13_pqc),
        &ca.ca_cert_pem,
        p256_host,
        &rustls::version::TLS13,
        None,
    )
    .await?
    .map_err(|errs| {
        format!(
            "pre-reload P-256 handshake failed: {:?}/{:?}",
            errs.client_err, errs.server_err
        )
    })?;
    assert_eq!(hs_p256_before.version, ProtocolVersion::TLSv1_3);
    assert_eq!(
        hs_p256_before.leaf_der, seeded_p256_leaf_der,
        "pre-reload P-256 host must serve the seeded leaf DER"
    );
    assert_cert_der_ec_curve(&hs_p256_before.leaf_der, OID_SECP256R1, None)?;

    let hs_p384_before = run_sni_handshake_with_schemes(
        Arc::clone(&tls_set.tls13_pqc),
        &ca.ca_cert_pem,
        p384_host,
        &rustls::version::TLS13,
        None,
    )
    .await?
    .map_err(|errs| {
        format!(
            "pre-reload P-384 handshake failed: {:?}/{:?}",
            errs.client_err, errs.server_err
        )
    })?;
    assert_eq!(hs_p384_before.version, ProtocolVersion::TLSv1_3);
    assert_eq!(hs_p384_before.chain_der, order1_chain_der);
    let p384_before_spki = assert_cert_der_ec_curve(&hs_p384_before.leaf_der, OID_SECP384R1, None)?;
    assert_eq!(
        p384_before_spki, order1_spki,
        "pre-reload P-384 host SPKI must match order 1 CSR public key"
    );

    // 4. Reload (`staged` resolver + `commit_reload_preserving_acme`): give `p256_host` a fresh
    //    distinct valid leaf in `staged_resolver`, leave `p384_host` absent from `staged_resolver`
    //    so reload preserves it via `keep_hosts`, and verify exact leaf DERs for both hosts AFTER
    //    reload.
    let (staged_p256_cert_pem, staged_p256_key_pem) = ca.issue_p256_leaf(
        p256_host,
        now - Duration::from_hours(12),
        now + Duration::from_hours(24 * 85),
    )?;
    let staged_p256_leaf_der = CertificateDer::from_pem_slice(staged_p256_cert_pem.as_bytes())?
        .as_ref()
        .to_vec();
    assert_ne!(
        staged_p256_leaf_der, seeded_p256_leaf_der,
        "staged P-256 leaf must differ from the pre-reload leaf"
    );
    let staged_state_dir = base.join("state-staged");
    let staged_resolver = Arc::new(DynamicCertResolver::new(Arc::clone(&challenges)));
    let staged_mgr = make_mgr_in(&staged_state_dir, Arc::clone(&staged_resolver));
    let staged_certs_dir = staged_mgr.certs_dir();
    miraserve_tls::create_private_dir_all(&staged_certs_dir)?;
    let staged_bundle = format!("{staged_p256_key_pem}\n{staged_p256_cert_pem}");
    miraserve_tls::write_secret_file(
        &staged_certs_dir.join(format!("{p256_stem}.bundle.pem")),
        staged_bundle.as_bytes(),
    )?;
    staged_mgr.load_cached_certificates(&[p256_host.to_owned()]);
    assert!(staged_resolver.lookup_host(p256_host).is_some());
    assert!(
        staged_resolver.lookup_host(p384_host).is_none(),
        "staged resolver must omit p384_host so reload preservation is exercised"
    );
    let keep_hosts: HashSet<String> = [p256_host.to_owned(), p384_host.to_owned()]
        .into_iter()
        .collect();
    resolver.commit_reload_preserving_acme(&staged_resolver, &keep_hosts, false);

    let hs_p256_after = run_sni_handshake_with_schemes(
        Arc::clone(&tls_set.tls13_pqc),
        &ca.ca_cert_pem,
        p256_host,
        &rustls::version::TLS13,
        None,
    )
    .await?
    .map_err(|errs| {
        format!(
            "post-reload P-256 handshake failed: {:?}/{:?}",
            errs.client_err, errs.server_err
        )
    })?;
    assert_eq!(hs_p256_after.version, ProtocolVersion::TLSv1_3);
    assert_eq!(
        hs_p256_after.leaf_der, staged_p256_leaf_der,
        "post-reload P-256 host must serve the exact staged leaf DER"
    );
    assert_ne!(
        hs_p256_after.leaf_der, hs_p256_before.leaf_der,
        "post-reload P-256 leaf must replace the pre-reload leaf"
    );
    assert_cert_der_ec_curve(&hs_p256_after.leaf_der, OID_SECP256R1, None)?;

    let hs_p384_after = run_sni_handshake_with_schemes(
        Arc::clone(&tls_set.tls13_pqc),
        &ca.ca_cert_pem,
        p384_host,
        &rustls::version::TLS13,
        None,
    )
    .await?
    .map_err(|errs| {
        format!(
            "post-reload P-384 handshake failed: {:?}/{:?}",
            errs.client_err, errs.server_err
        )
    })?;
    assert_eq!(hs_p384_after.version, ProtocolVersion::TLSv1_3);
    assert_eq!(hs_p384_after.chain_der, order1_chain_der);
    assert_eq!(
        hs_p384_after.leaf_der, hs_p384_before.leaf_der,
        "post-reload retained P-384 host must serve its exact pre-reload leaf DER"
    );
    assert_cert_der_ec_curve(&hs_p384_after.leaf_der, OID_SECP384R1, None)?;

    // 5. Fresh in-process managers reading strictly from a bundle-only cache (legacy `.crt`/`.key`
    //    absent) and from a legacy-pair-only cache (`.bundle.pem` absent). Separate-process
    //    `miraserve` binary startup tests cover full process startup in `miraserve-bin/tests/`.
    let bundle_only_state = base.join("state-bundle-only");
    let bundle_resolver = Arc::new(DynamicCertResolver::new(Arc::clone(&challenges)));
    let bundle_mgr = make_mgr_in(&bundle_only_state, Arc::clone(&bundle_resolver));
    let bundle_only_certs = bundle_mgr.certs_dir();
    miraserve_tls::create_private_dir_all(&bundle_only_certs)?;
    let p384_bundle_bytes = std::fs::read(certs_dir.join(format!("{p384_stem}.bundle.pem")))?;
    miraserve_tls::write_secret_file(
        &bundle_only_certs.join(format!("{p384_stem}.bundle.pem")),
        &p384_bundle_bytes,
    )?;
    assert_regular_file(&bundle_only_certs.join(format!("{p384_stem}.bundle.pem")))?;
    assert_path_absent(&bundle_only_certs.join(format!("{p384_stem}.crt")))?;
    assert_path_absent(&bundle_only_certs.join(format!("{p384_stem}.key")))?;
    bundle_mgr.load_cached_certificates(&[p384_host.to_owned()]);
    let bundle_tls = TlsConfigSet::build(bundle_resolver, &[Protocol::H2, Protocol::H1])?;
    let hs_bundle = run_sni_handshake_with_schemes(
        Arc::clone(&bundle_tls.tls13_pqc),
        &ca.ca_cert_pem,
        p384_host,
        &rustls::version::TLS13,
        None,
    )
    .await?
    .map_err(|errs| {
        format!(
            "bundle-only in-process cache handshake failed: {:?}/{:?}",
            errs.client_err, errs.server_err
        )
    })?;
    assert_eq!(hs_bundle.version, ProtocolVersion::TLSv1_3);
    assert_eq!(
        hs_bundle.chain_der, order1_chain_der,
        "bundle-only cache must serve the full CA-recorded [leaf, intermediate] chain"
    );
    assert_eq!(
        hs_bundle.leaf_der, hs_p384_before.leaf_der,
        "bundle-only cache must serve the exact issued P-384 leaf DER"
    );
    assert_cert_der_ec_curve(&hs_bundle.leaf_der, OID_SECP384R1, None)?;

    std::fs::remove_file(certs_dir.join(format!("{p384_stem}.bundle.pem")))?;
    assert_path_absent(&certs_dir.join(format!("{p384_stem}.bundle.pem")))?;
    assert_regular_file(&certs_dir.join(format!("{p384_stem}.crt")))?;
    assert_regular_file(&certs_dir.join(format!("{p384_stem}.key")))?;
    let legacy_resolver = Arc::new(DynamicCertResolver::new(Arc::clone(&challenges)));
    let legacy_mgr = make_mgr(Arc::clone(&legacy_resolver));
    legacy_mgr.load_cached_certificates(&[p384_host.to_owned()]);
    let legacy_tls = TlsConfigSet::build(legacy_resolver, &[Protocol::H2, Protocol::H1])?;
    let hs_legacy = run_sni_handshake_with_schemes(
        Arc::clone(&legacy_tls.tls13_pqc),
        &ca.ca_cert_pem,
        p384_host,
        &rustls::version::TLS13,
        None,
    )
    .await?
    .map_err(|errs| {
        format!(
            "legacy-pair-only in-process cache handshake failed: {:?}/{:?}",
            errs.client_err, errs.server_err
        )
    })?;
    assert_eq!(hs_legacy.version, ProtocolVersion::TLSv1_3);
    assert_eq!(
        hs_legacy.chain_der, order1_chain_der,
        "legacy-pair-only cache must serve the full CA-recorded [leaf, intermediate] chain"
    );
    assert_eq!(
        hs_legacy.leaf_der, hs_p384_before.leaf_der,
        "legacy-pair-only cache must serve the exact issued P-384 leaf DER"
    );
    assert_cert_der_ec_curve(&hs_legacy.leaf_der, OID_SECP384R1, None)?;

    // 6. When the P-256 host becomes due for renewal, it renews cleanly to a P-384 leaf.
    let (due_p256_cert, due_p256_key) = ca.issue_p256_leaf(
        p256_host,
        now - Duration::from_hours(24 * 89),
        now + Duration::from_hours(24),
    )?;
    let due_p256_leaf_der = CertificateDer::from_pem_slice(due_p256_cert.as_bytes())?
        .as_ref()
        .to_vec();
    let due_bundle = format!("{due_p256_key}\n{due_p256_cert}");
    miraserve_tls::write_secret_file(
        &certs_dir.join(format!("{p256_stem}.bundle.pem")),
        due_bundle.as_bytes(),
    )?;
    write_test_file_with_mode(
        &certs_dir.join(format!("{p256_stem}.crt")),
        due_p256_cert.as_bytes(),
        0o644,
    )?;
    miraserve_tls::write_secret_file(
        &certs_dir.join(format!("{p256_stem}.key")),
        due_p256_key.as_bytes(),
    )?;

    let renew_resolver = Arc::new(DynamicCertResolver::new(Arc::clone(&challenges)));
    let renew_mgr = make_mgr(Arc::clone(&renew_resolver));
    renew_mgr.load_cached_certificates(&[p256_host.to_owned()]);
    assert!(
        renew_mgr.needs_renewal(p256_host),
        "near-expiry P-256 cert must be due for renewal"
    );
    let initial_due_leaf = renew_resolver
        .lookup_host(p256_host)
        .and_then(|ck| ck.cert.first().cloned())
        .ok_or("expected initial near-expiry P-256 leaf in resolver")?;
    assert_eq!(
        initial_due_leaf.as_ref(),
        due_p256_leaf_der.as_slice(),
        "initial resolver leaf must match near-expiry P-256 cert"
    );
    assert_cert_der_ec_curve(initial_due_leaf.as_ref(), OID_SECP256R1, None)?;

    let (renew_handle, mut renew_sup_rx) = spawn_observed_renewal_loop(
        Arc::clone(&renew_mgr),
        move || vec![p256_host.to_owned()],
        Arc::new(tokio::sync::Notify::new()),
    );

    let renew_sup_ev = recv_supervisor_event(&mut renew_sup_rx, EVENT_WAIT_DEADLINE).await?;
    assert!(
        matches!(renew_sup_ev, SupervisorEvent::Issued { ref domain } if domain == p256_host),
        "expected supervisor renewal event for {p256_host}, got {renew_sup_ev:?}"
    );
    let renew_fin_ev = ca.recv_finalize_event(EVENT_WAIT_DEADLINE).await?;
    assert_eq!(renew_fin_ev.order_id, Some(2));
    assert_eq!(renew_fin_ev.domain.as_deref(), Some(p256_host));
    assert_eq!(renew_fin_ev.outcome, MockFinalizeOutcome::Accepted);
    assert!(ca.try_recv_finalize_event().await?.is_none());
    assert_eq!(ca.finalize_count_for_order(1)?, 1);
    assert_eq!(ca.finalize_count_for_order(2)?, 1);
    assert_eq!(ca.total_finalize_count()?, 2);
    let renew_csr_der = renew_fin_ev
        .csr_der
        .as_deref()
        .ok_or("expected CSR DER in order 2 finalize event")?;
    let order2_spki = verify_p384_csr_strict(renew_csr_der, p256_host, &provider)?;
    assert_ne!(
        order2_spki, order1_spki,
        "each ACME order must submit a distinct P-384 CSR public key"
    );
    let order2_chain_der = ca.issued_chain_der(2)?;
    assert_eq!(order2_chain_der.len(), 2);
    assert_eq!(
        order2_chain_der.get(1).map(Vec::as_slice),
        Some(ca.inter_cert_der.as_slice())
    );
    let order2_chain = ca.issued_chain_certs(2)?;
    assert_persisted_p384_pkcs8_and_chain(
        &certs_dir.join(format!("{p256_stem}.bundle.pem")),
        &certs_dir.join(format!("{p256_stem}.crt")),
        &certs_dir.join(format!("{p256_stem}.key")),
        &order2_chain,
        &provider,
    )?;
    renew_handle.stop("mixed-renewal").await?;
    assert!(
        renew_sup_rx.try_recv().is_err(),
        "mixed-renewal loop must not emit extra supervisor events"
    );

    let renew_tls = TlsConfigSet::build(renew_resolver, &[Protocol::H2, Protocol::H1])?;
    let hs_renewed = run_sni_handshake_with_schemes(
        Arc::clone(&renew_tls.tls13_pqc),
        &ca.ca_cert_pem,
        p256_host,
        &rustls::version::TLS13,
        None,
    )
    .await?
    .map_err(|errs| {
        format!(
            "renewed P-384 handshake failed: {:?}/{:?}",
            errs.client_err, errs.server_err
        )
    })?;
    assert_eq!(hs_renewed.version, ProtocolVersion::TLSv1_3);
    assert_eq!(
        hs_renewed.chain_der, order2_chain_der,
        "renewed P-384 handshake must present the full CA-recorded [leaf, intermediate] chain"
    );
    assert_ne!(hs_renewed.leaf_der, initial_due_leaf.as_ref());
    let renewed_spki = assert_cert_der_ec_curve(&hs_renewed.leaf_der, OID_SECP384R1, None)?;
    assert_eq!(
        renewed_spki, order2_spki,
        "renewed P-384 leaf SPKI must match order 2 CSR public key"
    );

    ca.shutdown().await?;
    let _ = std::fs::remove_dir_all(&base);
    Ok(())
}

/// Finalize rejections (`badCSR` and `badPublicKey`) send exactly one P-384 finalize per distinct
/// order with a fresh CSR public key per order and no automatic P-256 fallback, leave existing
/// resolver entries and on-disk cache bytes unchanged (and leave a fresh hostname uninstalled with
/// all three cache paths absent after each rejection), and allow subsequent supervisor retries to
/// succeed.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn acme_finalize_rejections_preserve_state_and_supervisor_retries() -> TestResult {
    use std::collections::HashSet;

    let nanos = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let base = std::env::temp_dir().join(format!(
        "miraserve-acme-reject-{}-{nanos}",
        std::process::id()
    ));
    create_test_dir_with_mode(&base, 0o755)?;

    let provider = build_crypto_provider(false);
    let challenges = Arc::new(AcmeChallengeStore::new());
    let ca = spawn_local_mock_acme_ca_with_store(&provider, Some(Arc::clone(&challenges))).await?;
    let ca_cert_path = base.join("ca.crt");
    write_test_file_with_mode(&ca_cert_path, ca.ca_cert_pem.as_bytes(), 0o644)?;

    // Script finalize outcomes explicitly by order ID for all six orders.
    ca.script_order_finalize(
        1,
        MockFinalizeBehavior::Reject {
            problem_type: "urn:ietf:params:acme:error:badCSR".to_owned(),
            detail: "unsupported leaf key curve".to_owned(),
        },
    )?;
    ca.script_order_finalize(
        2,
        MockFinalizeBehavior::Reject {
            problem_type: "urn:ietf:params:acme:error:badPublicKey".to_owned(),
            detail: "policy requires P-256".to_owned(),
        },
    )?;
    ca.script_order_finalize(3, MockFinalizeBehavior::Accept)?;
    ca.script_order_finalize(
        4,
        MockFinalizeBehavior::Reject {
            problem_type: "urn:ietf:params:acme:error:badCSR".to_owned(),
            detail: "rejected fresh CSR".to_owned(),
        },
    )?;
    ca.script_order_finalize(
        5,
        MockFinalizeBehavior::Reject {
            problem_type: "urn:ietf:params:acme:error:badPublicKey".to_owned(),
            detail: "rejected fresh key".to_owned(),
        },
    )?;
    ca.script_order_finalize(6, MockFinalizeBehavior::Accept)?;

    let mut seen_csr_spkis: HashSet<Vec<u8>> = HashSet::new();

    // Part A: Existing cached near-expiry P-256 host (orders 1..=3).
    let existing_host = "renew-reject.example.test";
    let state_a = base.join("state-existing");
    let resolver_a = Arc::new(DynamicCertResolver::new(Arc::clone(&challenges)));
    let mgr_a = Arc::new(
        miraserve_tls::AcmeManager::new(
            miraserve_config::AcmeConfig {
                email: "reject@example.test".to_owned(),
                challenge: miraserve_config::AcmeChallenge::Http01,
                directory: Some(ca.directory_url.clone()),
                ari: false,
                short_lived: false,
            },
            state_a,
            Arc::clone(&challenges),
            Arc::clone(&resolver_a),
            Arc::clone(&provider),
        )
        .with_ca_root_pem(&ca_cert_path)
        .with_min_order_interval(Duration::ZERO),
    );

    let now = std::time::SystemTime::now();
    let (seed_cert, seed_key) = ca.issue_p256_leaf(
        existing_host,
        now - Duration::from_hours(24 * 89),
        now + Duration::from_hours(24),
    )?;
    let seeded_ck =
        mgr_a.install_and_persist_certificate_pem(existing_host, &seed_cert, &seed_key)?;
    assert!(mgr_a.needs_renewal(existing_host));

    let certs_dir_a = mgr_a.certs_dir();
    let existing_stem = test_acme_cache_stem(existing_host);
    let bundle_path_a = certs_dir_a.join(format!("{existing_stem}.bundle.pem"));
    let crt_path_a = certs_dir_a.join(format!("{existing_stem}.crt"));
    let key_path_a = certs_dir_a.join(format!("{existing_stem}.key"));
    let orig_bundle_bytes = std::fs::read(&bundle_path_a)?;
    let orig_crt_bytes = std::fs::read(&crt_path_a)?;
    let orig_key_bytes = std::fs::read(&key_path_a)?;

    let reload_notify_existing = Arc::new(tokio::sync::Notify::new());
    let (loop_a, mut sup_rx_a) = spawn_observed_renewal_loop(
        Arc::clone(&mgr_a),
        move || vec![existing_host.to_owned()],
        Arc::clone(&reload_notify_existing),
    );

    // Order 1: reject finalize with `badCSR`.
    let sup_ev_1 = recv_supervisor_event(&mut sup_rx_a, EVENT_WAIT_DEADLINE).await?;
    let SupervisorEvent::Failed {
        domain: sup_dom_1,
        error: sup_err_1,
    } = sup_ev_1
    else {
        return Err(
            format!("expected failed supervisor event for order 1, got {sup_ev_1:?}").into(),
        );
    };
    assert_eq!(sup_dom_1, existing_host);
    assert_eq!(
        sup_err_1,
        "ACME error: ACME finalize failed: API error: unsupported leaf key curve (urn:ietf:params:acme:error:badCSR)",
        "unexpected supervisor finalize error for order 1: {sup_err_1}"
    );
    let fin_ev_1 = ca.recv_finalize_event(EVENT_WAIT_DEADLINE).await?;
    assert_eq!(fin_ev_1.order_id, Some(1));
    assert_eq!(fin_ev_1.domain.as_deref(), Some(existing_host));
    assert_eq!(
        fin_ev_1.outcome,
        MockFinalizeOutcome::Rejected {
            problem_type: "urn:ietf:params:acme:error:badCSR".to_owned(),
        }
    );
    assert!(
        ca.try_recv_finalize_event().await?.is_none(),
        "badCSR rejection must not send a fallback finalize request"
    );
    assert_eq!(ca.finalize_count_for_order(1)?, 1);
    assert_eq!(ca.total_finalize_count()?, 1);
    let fin_csr_1 = fin_ev_1
        .csr_der
        .as_deref()
        .ok_or("expected CSR DER in order 1 finalize event")?;
    let spki_1 = verify_p384_csr_strict(fin_csr_1, existing_host, &provider)?;
    assert!(seen_csr_spkis.insert(spki_1));
    let after_bad_csr_ck = resolver_a
        .lookup_host(existing_host)
        .ok_or("existing resolver entry must remain after badCSR")?;
    assert!(Arc::ptr_eq(&after_bad_csr_ck, &seeded_ck));
    assert_eq!(std::fs::read(&bundle_path_a)?, orig_bundle_bytes);
    assert_eq!(std::fs::read(&crt_path_a)?, orig_crt_bytes);
    assert_eq!(std::fs::read(&key_path_a)?, orig_key_bytes);

    // Order 2: wake supervisor for retry; mock CA rejects order 2 with `badPublicKey`.
    reload_notify_existing.notify_one();
    let sup_ev_2 = recv_supervisor_event(&mut sup_rx_a, EVENT_WAIT_DEADLINE).await?;
    let SupervisorEvent::Failed {
        domain: sup_dom_2,
        error: sup_err_2,
    } = sup_ev_2
    else {
        return Err(
            format!("expected failed supervisor event for order 2, got {sup_ev_2:?}").into(),
        );
    };
    assert_eq!(sup_dom_2, existing_host);
    assert_eq!(
        sup_err_2,
        "ACME error: ACME finalize failed: API error: policy requires P-256 (urn:ietf:params:acme:error:badPublicKey)",
        "unexpected supervisor finalize error for order 2: {sup_err_2}"
    );
    let fin_ev_2 = ca.recv_finalize_event(EVENT_WAIT_DEADLINE).await?;
    assert_eq!(fin_ev_2.order_id, Some(2));
    assert_eq!(fin_ev_2.domain.as_deref(), Some(existing_host));
    assert_eq!(
        fin_ev_2.outcome,
        MockFinalizeOutcome::Rejected {
            problem_type: "urn:ietf:params:acme:error:badPublicKey".to_owned(),
        }
    );
    assert!(
        ca.try_recv_finalize_event().await?.is_none(),
        "badPublicKey rejection must not send a fallback finalize request"
    );
    assert_eq!(ca.finalize_count_for_order(1)?, 1);
    assert_eq!(ca.finalize_count_for_order(2)?, 1);
    assert_eq!(ca.total_finalize_count()?, 2);
    let fin_csr_2 = fin_ev_2
        .csr_der
        .as_deref()
        .ok_or("expected CSR DER in order 2 finalize event")?;
    let spki_2 = verify_p384_csr_strict(fin_csr_2, existing_host, &provider)?;
    assert!(
        seen_csr_spkis.insert(spki_2),
        "order 2 must use a fresh CSR public key distinct from order 1"
    );
    let after_bad_pk_ck = resolver_a
        .lookup_host(existing_host)
        .ok_or("existing resolver entry must remain after badPublicKey")?;
    assert!(Arc::ptr_eq(&after_bad_pk_ck, &seeded_ck));
    assert_eq!(std::fs::read(&bundle_path_a)?, orig_bundle_bytes);
    assert_eq!(std::fs::read(&crt_path_a)?, orig_crt_bytes);
    assert_eq!(std::fs::read(&key_path_a)?, orig_key_bytes);

    // Order 3: wake supervisor for retry; mock CA accepts order 3 and upgrades host to P-384.
    reload_notify_existing.notify_one();
    let sup_ev_3 = recv_supervisor_event(&mut sup_rx_a, EVENT_WAIT_DEADLINE).await?;
    assert!(
        matches!(sup_ev_3, SupervisorEvent::Issued { ref domain } if domain == existing_host),
        "expected issued supervisor event for order 3, got {sup_ev_3:?}"
    );
    let fin_ev_3 = ca.recv_finalize_event(EVENT_WAIT_DEADLINE).await?;
    assert_eq!(fin_ev_3.order_id, Some(3));
    assert_eq!(fin_ev_3.domain.as_deref(), Some(existing_host));
    assert_eq!(fin_ev_3.outcome, MockFinalizeOutcome::Accepted);
    assert!(ca.try_recv_finalize_event().await?.is_none());
    let fin_csr_3 = fin_ev_3
        .csr_der
        .as_deref()
        .ok_or("expected CSR DER in order 3 finalize event")?;
    let spki_3 = verify_p384_csr_strict(fin_csr_3, existing_host, &provider)?;
    assert!(
        seen_csr_spkis.insert(spki_3.clone()),
        "order 3 must use a fresh CSR public key distinct from prior orders"
    );
    loop_a.stop("existing-host-rejections").await?;
    assert_eq!(ca.finalize_count_for_order(1)?, 1);
    assert_eq!(ca.finalize_count_for_order(2)?, 1);
    assert_eq!(ca.finalize_count_for_order(3)?, 1);
    assert_eq!(ca.total_finalize_count()?, 3);
    let order3_chain = ca.issued_chain_certs(3)?;
    assert_eq!(order3_chain.len(), 2);
    assert_eq!(
        order3_chain.get(1).map(AsRef::as_ref),
        Some(ca.inter_cert_der.as_slice())
    );
    let renewed_ck = resolver_a
        .lookup_host(existing_host)
        .ok_or("missing renewed entry after retry")?;
    assert!(!Arc::ptr_eq(&renewed_ck, &seeded_ck));
    assert_eq!(
        renewed_ck.cert, order3_chain,
        "renewed resolver chain must match CA-recorded [leaf, intermediate]"
    );
    let renewed_leaf_spki = assert_cert_der_ec_curve(
        renewed_ck
            .cert
            .first()
            .ok_or("missing renewed leaf")?
            .as_ref(),
        OID_SECP384R1,
        None,
    )?;
    assert_eq!(renewed_leaf_spki, spki_3);
    assert_ne!(std::fs::read(&bundle_path_a)?, orig_bundle_bytes);
    assert_ne!(std::fs::read(&crt_path_a)?, orig_crt_bytes);
    assert_ne!(std::fs::read(&key_path_a)?, orig_key_bytes);
    assert_persisted_p384_pkcs8_and_chain(
        &bundle_path_a,
        &crt_path_a,
        &key_path_a,
        &order3_chain,
        &provider,
    )?;

    // Part B: Fresh hostname with no prior certificate or cache files (orders 4..=6).
    let fresh_host = "fresh-reject.example.test";
    let state_b = base.join("state-fresh");
    let resolver_b = Arc::new(DynamicCertResolver::new(Arc::clone(&challenges)));
    let mgr_b = Arc::new(
        miraserve_tls::AcmeManager::new(
            miraserve_config::AcmeConfig {
                email: "fresh-reject@example.test".to_owned(),
                challenge: miraserve_config::AcmeChallenge::Http01,
                directory: Some(ca.directory_url.clone()),
                ari: false,
                short_lived: false,
            },
            state_b,
            Arc::clone(&challenges),
            Arc::clone(&resolver_b),
            Arc::clone(&provider),
        )
        .with_ca_root_pem(&ca_cert_path)
        .with_min_order_interval(Duration::ZERO),
    );
    let certs_dir_b = mgr_b.certs_dir();
    let fresh_stem = test_acme_cache_stem(fresh_host);
    let bundle_path_b = certs_dir_b.join(format!("{fresh_stem}.bundle.pem"));
    let crt_path_b = certs_dir_b.join(format!("{fresh_stem}.crt"));
    let key_path_b = certs_dir_b.join(format!("{fresh_stem}.key"));

    let reload_notify_fresh = Arc::new(tokio::sync::Notify::new());
    let (loop_b, mut sup_rx_b) = spawn_observed_renewal_loop(
        Arc::clone(&mgr_b),
        move || vec![fresh_host.to_owned()],
        Arc::clone(&reload_notify_fresh),
    );

    // Order 4: fresh host `badCSR` rejection -> no resolver entry, all 3 cache paths absent.
    let sup_ev_4 = recv_supervisor_event(&mut sup_rx_b, EVENT_WAIT_DEADLINE).await?;
    let SupervisorEvent::Failed {
        domain: sup_dom_4,
        error: sup_err_4,
    } = sup_ev_4
    else {
        return Err(
            format!("expected failed supervisor event for order 4, got {sup_ev_4:?}").into(),
        );
    };
    assert_eq!(sup_dom_4, fresh_host);
    assert_eq!(
        sup_err_4,
        "ACME error: ACME finalize failed: API error: rejected fresh CSR (urn:ietf:params:acme:error:badCSR)",
        "unexpected supervisor finalize error for order 4: {sup_err_4}"
    );
    let fin_ev_4 = ca.recv_finalize_event(EVENT_WAIT_DEADLINE).await?;
    assert_eq!(fin_ev_4.order_id, Some(4));
    assert_eq!(fin_ev_4.domain.as_deref(), Some(fresh_host));
    assert_eq!(
        fin_ev_4.outcome,
        MockFinalizeOutcome::Rejected {
            problem_type: "urn:ietf:params:acme:error:badCSR".to_owned(),
        }
    );
    assert!(ca.try_recv_finalize_event().await?.is_none());
    assert_eq!(ca.finalize_count_for_order(4)?, 1);
    assert_eq!(ca.total_finalize_count()?, 4);
    let fin_csr_4 = fin_ev_4
        .csr_der
        .as_deref()
        .ok_or("expected CSR DER in order 4 finalize event")?;
    let spki_4 = verify_p384_csr_strict(fin_csr_4, fresh_host, &provider)?;
    assert!(seen_csr_spkis.insert(spki_4));
    assert!(resolver_b.lookup_host(fresh_host).is_none());
    assert_path_absent(&bundle_path_b)?;
    assert_path_absent(&crt_path_b)?;
    assert_path_absent(&key_path_b)?;

    // Order 5: fresh host `badPublicKey` rejection -> no resolver entry, all 3 cache paths absent.
    reload_notify_fresh.notify_one();
    let sup_ev_5 = recv_supervisor_event(&mut sup_rx_b, EVENT_WAIT_DEADLINE).await?;
    let SupervisorEvent::Failed {
        domain: sup_dom_5,
        error: sup_err_5,
    } = sup_ev_5
    else {
        return Err(
            format!("expected failed supervisor event for order 5, got {sup_ev_5:?}").into(),
        );
    };
    assert_eq!(sup_dom_5, fresh_host);
    assert_eq!(
        sup_err_5,
        "ACME error: ACME finalize failed: API error: rejected fresh key (urn:ietf:params:acme:error:badPublicKey)",
        "unexpected supervisor finalize error for order 5: {sup_err_5}"
    );
    let fin_ev_5 = ca.recv_finalize_event(EVENT_WAIT_DEADLINE).await?;
    assert_eq!(fin_ev_5.order_id, Some(5));
    assert_eq!(fin_ev_5.domain.as_deref(), Some(fresh_host));
    assert_eq!(
        fin_ev_5.outcome,
        MockFinalizeOutcome::Rejected {
            problem_type: "urn:ietf:params:acme:error:badPublicKey".to_owned(),
        }
    );
    assert!(ca.try_recv_finalize_event().await?.is_none());
    assert_eq!(ca.finalize_count_for_order(4)?, 1);
    assert_eq!(ca.finalize_count_for_order(5)?, 1);
    assert_eq!(ca.total_finalize_count()?, 5);
    let fin_csr_5 = fin_ev_5
        .csr_der
        .as_deref()
        .ok_or("expected CSR DER in order 5 finalize event")?;
    let spki_5 = verify_p384_csr_strict(fin_csr_5, fresh_host, &provider)?;
    assert!(
        seen_csr_spkis.insert(spki_5),
        "order 5 must use a fresh CSR public key distinct from prior orders"
    );
    assert!(resolver_b.lookup_host(fresh_host).is_none());
    assert_path_absent(&bundle_path_b)?;
    assert_path_absent(&crt_path_b)?;
    assert_path_absent(&key_path_b)?;

    // Order 6: fresh host retry succeeds -> installed and all 3 cache files written.
    reload_notify_fresh.notify_one();
    let sup_ev_6 = recv_supervisor_event(&mut sup_rx_b, EVENT_WAIT_DEADLINE).await?;
    assert!(
        matches!(sup_ev_6, SupervisorEvent::Issued { ref domain } if domain == fresh_host),
        "expected issued supervisor event for order 6, got {sup_ev_6:?}"
    );
    let fin_ev_6 = ca.recv_finalize_event(EVENT_WAIT_DEADLINE).await?;
    assert_eq!(fin_ev_6.order_id, Some(6));
    assert_eq!(fin_ev_6.domain.as_deref(), Some(fresh_host));
    assert_eq!(fin_ev_6.outcome, MockFinalizeOutcome::Accepted);
    assert!(ca.try_recv_finalize_event().await?.is_none());
    let fin_csr_6 = fin_ev_6
        .csr_der
        .as_deref()
        .ok_or("expected CSR DER in order 6 finalize event")?;
    let spki_6 = verify_p384_csr_strict(fin_csr_6, fresh_host, &provider)?;
    assert!(seen_csr_spkis.insert(spki_6.clone()));
    loop_b.stop("fresh-host-rejections").await?;

    for order_id in 1..=6 {
        assert_eq!(
            ca.finalize_count_for_order(order_id)?,
            1,
            "order {order_id} must receive exactly one finalize request"
        );
    }
    assert_eq!(ca.total_finalize_count()?, 6);
    let expected_fin_csrs: [&[u8]; 6] = [
        fin_csr_1, fin_csr_2, fin_csr_3, fin_csr_4, fin_csr_5, fin_csr_6,
    ];
    {
        let csrs = ca
            .submitted_csrs
            .lock()
            .map_err(|_| "submitted_csrs lock poisoned")?;
        assert_eq!(csrs.len(), expected_fin_csrs.len());
        for (idx, (entry, expected_csr)) in csrs.iter().zip(expected_fin_csrs).enumerate() {
            assert_eq!(entry.order_id, idx + 1);
            let expected_dom = if idx < 3 { existing_host } else { fresh_host };
            assert_eq!(entry.domain, expected_dom);
            assert_eq!(
                entry.csr_der.as_slice(),
                expected_csr,
                "recorded submitted CSR for order {} must match finalize-event CSR bytes",
                idx + 1
            );
        }
    }
    assert_eq!(
        seen_csr_spkis.len(),
        6,
        "all six orders must submit pairwise distinct CSR public keys"
    );
    let order6_chain = ca.issued_chain_certs(6)?;
    assert_eq!(order6_chain.len(), 2);
    assert_eq!(
        order6_chain.get(1).map(AsRef::as_ref),
        Some(ca.inter_cert_der.as_slice())
    );
    let fresh_ck = resolver_b
        .lookup_host(fresh_host)
        .ok_or("fresh hostname should be installed after retry succeeds")?;
    assert_eq!(
        fresh_ck.cert, order6_chain,
        "fresh resolver chain must match CA-recorded [leaf, intermediate]"
    );
    let fresh_leaf_spki = assert_cert_der_ec_curve(
        fresh_ck.cert.first().ok_or("missing fresh leaf")?.as_ref(),
        OID_SECP384R1,
        None,
    )?;
    assert_eq!(fresh_leaf_spki, spki_6);
    assert_regular_file(&bundle_path_b)?;
    assert_regular_file(&crt_path_b)?;
    assert_regular_file(&key_path_b)?;
    assert_persisted_p384_pkcs8_and_chain(
        &bundle_path_b,
        &crt_path_b,
        &key_path_b,
        &order6_chain,
        &provider,
    )?;

    ca.shutdown().await?;
    let _ = std::fs::remove_dir_all(&base);
    Ok(())
}

/// Full handshakes forced to TLS 1.3 and TLS 1.2 against a CA-issued P-384 leaf certificate:
/// offering `0x0503` succeeds on both versions, while offering only `0x0403` against a trusted
/// chain fails specifically on handshake signature-scheme negotiation.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn p384_leaf_signature_scheme_negotiation_tls13_and_tls12() -> TestResult {
    use rustls::SignatureScheme;
    use rustls::client::danger::ServerCertVerifier as _;

    let nanos = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let base = std::env::temp_dir().join(format!(
        "miraserve-p384-sigscheme-{}-{nanos}",
        std::process::id()
    ));
    create_test_dir_with_mode(&base, 0o755)?;

    let provider = build_crypto_provider(false);
    let challenges = Arc::new(AcmeChallengeStore::new());
    let ca = spawn_local_mock_acme_ca_with_store(&provider, Some(Arc::clone(&challenges))).await?;
    let ca_cert_path = base.join("ca.crt");
    write_test_file_with_mode(&ca_cert_path, ca.ca_cert_pem.as_bytes(), 0o644)?;

    let domain = "sigscheme.example.test";
    let resolver = Arc::new(DynamicCertResolver::new(Arc::clone(&challenges)));
    let mgr = miraserve_tls::AcmeManager::new(
        miraserve_config::AcmeConfig {
            email: "sig@example.test".to_owned(),
            challenge: miraserve_config::AcmeChallenge::Http01,
            directory: Some(ca.directory_url.clone()),
            ari: false,
            short_lived: false,
        },
        base.join("state"),
        Arc::clone(&challenges),
        Arc::clone(&resolver),
        Arc::clone(&provider),
    )
    .with_ca_root_pem(&ca_cert_path);

    let account = with_timeout(
        EVENT_WAIT_DEADLINE,
        "AcmeManager::load_or_create_account (sigscheme)",
        mgr.load_or_create_account(),
    )
    .await??;
    let issued = with_timeout(
        EVENT_WAIT_DEADLINE,
        &format!("AcmeManager::obtain_certificate ({domain})"),
        mgr.obtain_certificate(&account, domain),
    )
    .await??;
    let expected_chain_der = ca.issued_chain_der(1)?;
    let expected_chain = ca.issued_chain_certs(1)?;
    assert_eq!(expected_chain_der.len(), 2);
    assert_eq!(issued.cert, expected_chain);
    let leaf = issued.cert.first().ok_or("missing issued P-384 leaf")?;
    assert_cert_der_ec_curve(leaf.as_ref(), OID_SECP384R1, None)?;

    // Independently confirm the issued leaf chains cleanly to the trusted CA root so the negative
    // handshakes below isolate signature-scheme negotiation rather than certificate trust.
    let mut roots = RootCertStore::empty();
    let ca_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(ca.ca_cert_pem.as_bytes()).collect::<Result<_, _>>()?;
    let (added, _) = roots.add_parsable_certificates(ca_certs);
    assert_eq!(added, 1);
    let chain_verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        build_crypto_provider(false),
    )
    .build()?;
    let intermediates = issued.cert.get(1..).unwrap_or(&[]);
    chain_verifier.verify_server_cert(
        leaf,
        intermediates,
        &ServerName::try_from(domain)?,
        &[],
        rustls::pki_types::UnixTime::now(),
    )?;

    let tls_set = TlsConfigSet::build(resolver, &[Protocol::H2, Protocol::H1])?;

    // 1. Forced TLS 1.3 + 0x0503 offered -> success.
    let tls13_ok = run_sni_handshake_with_schemes(
        Arc::clone(&tls_set.tls13_pqc),
        &ca.ca_cert_pem,
        domain,
        &rustls::version::TLS13,
        Some(vec![SignatureScheme::ECDSA_NISTP384_SHA384]),
    )
    .await?
    .map_err(|errs| {
        format!(
            "TLS 1.3 + 0x0503 failed: client={:?} server={:?}",
            errs.client_err, errs.server_err
        )
    })?;
    assert_eq!(tls13_ok.version, ProtocolVersion::TLSv1_3);
    assert_eq!(tls13_ok.leaf_der, leaf.as_ref());
    assert_eq!(tls13_ok.chain_der, expected_chain_der);
    assert_eq!(
        tls13_ok.observed_scheme,
        Some(SignatureScheme::ECDSA_NISTP384_SHA384),
        "TLS 1.3 handshake must verify a 0x0503 server signature"
    );

    // 2. Forced TLS 1.3 + 0x0403-only offered -> signature-scheme failure.
    let Err(tls13_err) = run_sni_handshake_with_schemes(
        Arc::clone(&tls_set.tls13_pqc),
        &ca.ca_cert_pem,
        domain,
        &rustls::version::TLS13,
        Some(vec![SignatureScheme::ECDSA_NISTP256_SHA256]),
    )
    .await?
    else {
        return Err("TLS 1.3 with 0x0403-only must fail for a P-384 leaf".into());
    };
    let srv13_err = tls13_err
        .server_err
        .ok_or("expected server error for TLS 1.3 0x0403-only handshake")?;
    let srv13_rustls = srv13_err
        .get_ref()
        .and_then(|e| e.downcast_ref::<rustls::Error>());
    assert!(
        matches!(
            srv13_rustls,
            Some(rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::NoSignatureSchemesInCommon
            ))
        ),
        "expected TLS 1.3 NoSignatureSchemesInCommon on server, got: {srv13_err} ({srv13_rustls:?})"
    );

    // 3. Forced TLS 1.2 + 0x0503 offered against compat `tls12_pqc` -> success.
    let tls12_ok = run_sni_handshake_with_schemes(
        Arc::clone(&tls_set.tls12_pqc),
        &ca.ca_cert_pem,
        domain,
        &rustls::version::TLS12,
        Some(vec![SignatureScheme::ECDSA_NISTP384_SHA384]),
    )
    .await?
    .map_err(|errs| {
        format!(
            "TLS 1.2 + 0x0503 failed: client={:?} server={:?}",
            errs.client_err, errs.server_err
        )
    })?;
    assert_eq!(tls12_ok.version, ProtocolVersion::TLSv1_2);
    assert_eq!(tls12_ok.leaf_der, leaf.as_ref());
    assert_eq!(tls12_ok.chain_der, expected_chain_der);
    assert_eq!(
        tls12_ok.observed_scheme,
        Some(SignatureScheme::ECDSA_NISTP384_SHA384),
        "TLS 1.2 handshake must verify a 0x0503 server signature"
    );

    // 4. Forced TLS 1.2 + 0x0403-only offered against compat `tls12_pqc` -> signing-key /
    //    signature-scheme failure.
    let Err(tls12_err) = run_sni_handshake_with_schemes(
        Arc::clone(&tls_set.tls12_pqc),
        &ca.ca_cert_pem,
        domain,
        &rustls::version::TLS12,
        Some(vec![SignatureScheme::ECDSA_NISTP256_SHA256]),
    )
    .await?
    else {
        return Err("TLS 1.2 with 0x0403-only must fail for a P-384 leaf".into());
    };
    let srv12_err = tls12_err
        .server_err
        .ok_or("expected server error for TLS 1.2 0x0403-only handshake")?;
    let srv12_rustls = srv12_err
        .get_ref()
        .and_then(|e| e.downcast_ref::<rustls::Error>());
    assert!(
        matches!(
            srv12_rustls,
            Some(rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::NoSignatureSchemesInCommon
            ))
        ) || matches!(
            srv12_rustls,
            Some(rustls::Error::General(msg)) if msg == "incompatible signing key"
        ),
        "expected TLS 1.2 signature-scheme / signing-key failure on server, got: {srv12_err} ({srv12_rustls:?})"
    );

    ca.shutdown().await?;
    let _ = std::fs::remove_dir_all(&base);
    Ok(())
}

/// Verifies that the local mock ACME CA counts every `POST /finalize/<id>` immediately upon
/// parsing the order ID (before CSR decoding) and emits explicit malformed finalize events.
#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn mock_acme_ca_counts_and_records_malformed_finalize_requests() -> TestResult {
    use base64::Engine as _;

    let provider = build_crypto_provider(false);
    let ca = spawn_local_mock_acme_ca(&provider).await?;
    let authority = ca
        .directory_url
        .strip_prefix("https://")
        .and_then(|rest| rest.strip_suffix("/directory"))
        .ok_or("unexpected mock CA directory URL")?
        .to_owned();

    let mut roots = RootCertStore::empty();
    let ca_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(ca.ca_cert_pem.as_bytes()).collect::<Result<_, _>>()?;
    let (added, _) = roots.add_parsable_certificates(ca_certs);
    assert_eq!(added, 1);
    let client_cfg = Arc::new(
        ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let connector = TlsConnector::from(client_cfg);

    let post_ca = |path: &str, body: &str| {
        let authority = authority.clone();
        let connector = connector.clone();
        let path_owned = path.to_owned();
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/jose+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        async move {
            tokio::time::timeout(IO_WAIT_DEADLINE, async move {
                let tcp = tokio::net::TcpStream::connect(&authority).await?;
                let server_name = ServerName::try_from("localhost".to_owned())?;
                let mut tls = connector.connect(server_name, tcp).await?;
                tls.write_all(req.as_bytes()).await?;
                tls.flush().await?;
                let mut raw = Vec::new();
                tls.read_to_end(&mut raw).await?;
                Ok::<String, Box<dyn std::error::Error>>(String::from_utf8(raw)?)
            })
            .await
            .map_err(|_| -> Box<dyn std::error::Error> {
                format!(
                    "timed out during POST {path_owned} to mock ACME CA within {IO_WAIT_DEADLINE:?}"
                )
                .into()
            })?
        }
    };

    // Verify strict HTTP response framing helper rejects contradictory lengths, Transfer-Encoding,
    // missing Content-Length, obs-fold / whitespace in field names, malformed headers, and body
    // mismatches across the complete header block.
    assert!(
        validate_mock_ca_http_response(
            "HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\nContent-Length: 0\r\n\r\n{}",
        )
        .is_err()
    );
    assert!(
        validate_mock_ca_http_response(
            "HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
        )
        .is_err()
    );
    assert!(
        validate_mock_ca_http_response(
            "HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{}",
        )
        .is_err()
    );
    assert!(
        validate_mock_ca_http_response("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n{}")
            .is_err()
    );
    assert!(
        validate_mock_ca_http_response(
            "HTTP/1.1 400 Bad Request\r\nX-Probe: ok\r\n Content-Length: 2\r\n\r\n{}",
        )
        .is_err()
    );
    assert!(
        validate_mock_ca_http_response(
            "HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\nMalformedHeader\r\n\r\n{}",
        )
        .is_err()
    );
    assert!(
        validate_mock_ca_http_response("HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\n\r\n{}")
            .is_err()
    );
    // Reject any forbidden control byte (0x00..=0x08, 0x0A..=0x1F, 0x7F, including CR/LF and NUL)
    // in header field values while still permitting HTAB (0x09) and valid RFC 9110 field names.
    for ctl in (0x00_u8..=0x08_u8)
        .chain(0x0A_u8..=0x1F_u8)
        .chain(std::iter::once(0x7F_u8))
    {
        let ctl_char = char::from(ctl);
        let bad_resp = format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\nConnection: clo{ctl_char}se\r\n\r\n{{}}"
        );
        assert!(
            validate_mock_ca_http_response(&bad_resp).is_err(),
            "response header validator must reject control byte 0x{ctl:02X} in field value"
        );
    }
    assert!(
        validate_mock_ca_http_response(
            "HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\nConnection:\tclose\r\n\r\n{}",
        )
        .is_ok()
    );
    for bad_header in [
        "X-Bad(Name): 1",
        "X-Bad/Name: 1",
        "X-Bad Name: 1",
        "X-Bad\0Name: 1",
        "X-Bad\x7fName: 1",
        ": empty-name",
    ] {
        let bad_resp =
            format!("HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\n{bad_header}\r\n\r\n{{}}");
        assert!(
            validate_mock_ca_http_response(&bad_resp).is_err(),
            "response header validator must reject non-token field name in '{bad_header}'"
        );
    }

    let assert_malformed_problem_response = |resp: &str, expected_detail: &str| -> TestResult {
        let (status_line, body) = validate_mock_ca_http_response(resp)?;
        assert_eq!(
            status_line, "HTTP/1.1 400 Bad Request",
            "unexpected HTTP status line: {status_line}"
        );
        let problem: serde_json::Value = serde_json::from_str(body)?;
        assert_eq!(
            problem.get("type").and_then(serde_json::Value::as_str),
            Some("urn:ietf:params:acme:error:malformed"),
            "unexpected ACME problem type in body: {body}"
        );
        assert_eq!(
            problem.get("detail").and_then(serde_json::Value::as_str),
            Some(expected_detail),
            "unexpected ACME problem detail in body: {body}"
        );
        assert_eq!(
            problem.get("status").and_then(serde_json::Value::as_u64),
            Some(400),
            "unexpected ACME problem status in body: {body}"
        );
        Ok(())
    };

    // Create order 1 for `malformed-fin.example.test`.
    let order_payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
        serde_json::json!({
            "identifiers": [{"type": "dns", "value": "malformed-fin.example.test"}]
        })
        .to_string(),
    );
    let order_body = serde_json::json!({"payload": order_payload}).to_string();
    let order_resp = post_ca("/new-order", &order_body).await?;
    let (order_status_line, order_resp_body) = validate_mock_ca_http_response(&order_resp)?;
    assert_eq!(
        order_status_line, "HTTP/1.1 201 Created",
        "unexpected /new-order status line: {order_status_line}"
    );
    let order_json: serde_json::Value = serde_json::from_str(order_resp_body)?;
    assert_eq!(
        order_json.get("status").and_then(serde_json::Value::as_str),
        Some("pending")
    );
    assert_eq!(
        order_json
            .get("finalize")
            .and_then(serde_json::Value::as_str),
        Some(format!("https://{authority}/finalize/1").as_str())
    );

    // 1. Missing CSR field for known order 1 -> 400 malformed, counted on order 1, event emitted.
    let missing_csr_payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("{}");
    let missing_csr_body = serde_json::json!({"payload": missing_csr_payload}).to_string();
    let resp_1 = post_ca("/finalize/1", &missing_csr_body).await?;
    assert_malformed_problem_response(&resp_1, "missing or undecodable CSR")?;
    // Negative control (audit item 9): inserting a NUL byte inside the real response's
    // `Connection: close` value while preserving status, Content-Length, and JSON body must fail.
    let mutated_resp_1 = resp_1.replacen("Connection: close\r\n", "Connection: clo\0se\r\n", 1);
    assert_ne!(
        mutated_resp_1, resp_1,
        "expected malformed-finalize response to include Connection: close header"
    );
    assert!(
        assert_malformed_problem_response(&mutated_resp_1, "missing or undecodable CSR").is_err(),
        "malformed-finalize response assertion must reject NUL byte inside Connection: close"
    );
    let ev_1 = ca.recv_finalize_event(EVENT_WAIT_DEADLINE).await?;
    assert_eq!(ev_1.order_id, Some(1));
    assert_eq!(ev_1.domain.as_deref(), Some("malformed-fin.example.test"));
    assert_eq!(
        ev_1.outcome,
        MockFinalizeOutcome::Malformed {
            detail: "missing or undecodable CSR".to_owned(),
        }
    );
    assert!(ev_1.csr_der.is_none());
    assert_eq!(ca.finalize_count_for_order(1)?, 1);
    assert_eq!(ca.total_finalize_count()?, 1);

    // 2. Undecodable base64url CSR for known order 1 -> increments order 1 count to 2.
    let bad_csr_payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(serde_json::json!({"csr": "***not-base64url***"}).to_string());
    let bad_csr_body = serde_json::json!({"payload": bad_csr_payload}).to_string();
    let resp_2 = post_ca("/finalize/1", &bad_csr_body).await?;
    assert_malformed_problem_response(&resp_2, "missing or undecodable CSR")?;
    let ev_2 = ca.recv_finalize_event(EVENT_WAIT_DEADLINE).await?;
    assert_eq!(ev_2.order_id, Some(1));
    assert_eq!(ev_2.domain.as_deref(), Some("malformed-fin.example.test"));
    assert_eq!(
        ev_2.outcome,
        MockFinalizeOutcome::Malformed {
            detail: "missing or undecodable CSR".to_owned(),
        }
    );
    assert!(ev_2.csr_der.is_none());
    assert_eq!(ca.finalize_count_for_order(1)?, 2);
    assert_eq!(ca.total_finalize_count()?, 2);

    // 3. Unknown order ID -> counted under order 99 and in total count.
    let resp_3 = post_ca("/finalize/99", &missing_csr_body).await?;
    assert_malformed_problem_response(&resp_3, "unknown order")?;
    let ev_3 = ca.recv_finalize_event(EVENT_WAIT_DEADLINE).await?;
    assert_eq!(ev_3.order_id, Some(99));
    assert!(ev_3.domain.is_none());
    assert_eq!(
        ev_3.outcome,
        MockFinalizeOutcome::Malformed {
            detail: "unknown order".to_owned(),
        }
    );
    assert_eq!(ca.finalize_count_for_order(99)?, 1);
    assert_eq!(ca.total_finalize_count()?, 3);

    // 4. Unparseable order ID -> counted in total count and emitted with order_id=None.
    let resp_4 = post_ca("/finalize/not-a-number", &missing_csr_body).await?;
    assert_malformed_problem_response(&resp_4, "invalid order id")?;
    let ev_4 = ca.recv_finalize_event(EVENT_WAIT_DEADLINE).await?;
    assert!(ev_4.order_id.is_none());
    assert!(ev_4.domain.is_none());
    assert_eq!(
        ev_4.outcome,
        MockFinalizeOutcome::Malformed {
            detail: "invalid order id".to_owned(),
        }
    );
    assert_eq!(ca.total_finalize_count()?, 4);
    assert!(ca.try_recv_finalize_event().await?.is_none());

    ca.shutdown().await?;

    // Negative control (audit item 3): on the single-thread test runtime, delay a fresh worker's
    // cooperative shutdown for 2.1 seconds (past the 2s drain deadline while its 10s peer deadline
    // is still open) and let it return Ok(()). Shutdown must still fail because the drain deadline
    // has already passed when `timeout_at(...)` returns `Ok`.
    {
        use std::sync::atomic::Ordering;

        let slow_ca = spawn_local_mock_acme_ca(&provider).await?;
        slow_ca.set_worker_shutdown_delay(Duration::from_millis(2100))?;
        let slow_authority = slow_ca
            .directory_url
            .strip_prefix("https://")
            .and_then(|rest| rest.strip_suffix("/directory"))
            .ok_or("unexpected slow mock CA directory URL")?
            .to_owned();
        let held_tcp = with_timeout(
            IO_WAIT_DEADLINE,
            "connect held TCP socket to slow mock ACME CA",
            tokio::net::TcpStream::connect(&slow_authority),
        )
        .await??;
        with_timeout(
            IO_WAIT_DEADLINE,
            "wait for slow mock ACME CA worker to start",
            async {
                while slow_ca.accepted_workers.load(Ordering::SeqCst) == 0 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            },
        )
        .await?;
        let slow_shutdown_res = slow_ca.shutdown().await;
        drop(held_tcp);
        let Err(err) = slow_shutdown_res else {
            return Err(
                "mock ACME CA shutdown must fail when cooperative drain completes after the 2s drain deadline"
                    .into(),
            );
        };
        let err_msg = err.to_string();
        assert!(
            err_msg.contains("completed after drain deadline"),
            "expected post-timeout drain-deadline failure from delayed cooperative shutdown, got: {err_msg}"
        );
        assert!(
            !err_msg.contains("peer deadline"),
            "worker's 10s peer deadline should still be open after 2.1s delay, got: {err_msg}"
        );
    }

    Ok(())
}
