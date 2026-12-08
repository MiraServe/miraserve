//! Tests for propagating the resolved client IP from a trusted proxy to FastCGI `REMOTE_ADDR`,
//! MCP gateway forwarding/audit, and `miraserve::access` logs, and stripping client-supplied
//! forwarding headers from untrusted peers. The untrusted-peer case uses the socket peer address.

mod common;

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::header::{CONTENT_TYPE, HOST, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use miraserve_config::parse_kdl;
use miraserve_fastcgi::protocol::{
    EndRequestBody, RecordType, decode_params, read_record, write_record, write_stream_records,
};
use miraserve_http::{HttpBody, HttpEngine, RequestContext, empty_http_body, full_http_body};
use miraserve_tls::AcmeChallengeStore;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

type TestResult = Result<(), Box<dyn std::error::Error>>;

async fn serve_mock_fastcgi<S>(
    mut stream: S,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut raw_params = Vec::new();
    let req_id;
    loop {
        let rec = read_record(&mut stream).await?;
        match rec.record_type {
            RecordType::Params if !rec.content.is_empty() => {
                raw_params.extend_from_slice(&rec.content);
            }
            RecordType::Stdin if rec.content.is_empty() => {
                req_id = rec.request_id;
                break;
            }
            _ => {}
        }
    }
    let params: HashMap<String, String> = decode_params(&raw_params)?.into_iter().collect();
    let remote_addr = params.get("REMOTE_ADDR").map_or("", String::as_str);
    let http_xff = params
        .get("HTTP_X_FORWARDED_FOR")
        .map_or("<none>", String::as_str);
    let http_real_ip = params
        .get("HTTP_X_REAL_IP")
        .map_or("<none>", String::as_str);
    let http_proto = params
        .get("HTTP_X_FORWARDED_PROTO")
        .map_or("<none>", String::as_str);
    let http_fwd = params
        .get("HTTP_FORWARDED")
        .map_or("<none>", String::as_str);
    let payload = format!(
        "Content-Type: text/plain\r\n\r\nREMOTE_ADDR={remote_addr}\nHTTP_X_FORWARDED_FOR={http_xff}\nHTTP_X_REAL_IP={http_real_ip}\nHTTP_X_FORWARDED_PROTO={http_proto}\nHTTP_FORWARDED={http_fwd}"
    );
    write_stream_records(
        &mut stream,
        RecordType::Stdout,
        req_id,
        payload.as_bytes(),
        true,
    )
    .await?;
    let end = EndRequestBody {
        app_status: 0,
        protocol_status: 0,
    }
    .encode();
    write_record(&mut stream, RecordType::EndRequest, req_id, &end).await?;
    stream.flush().await?;
    Ok(())
}

/// Behind a trusted proxy (`127.0.0.1/32`), FastCGI receives the resolved client IP in
/// `REMOTE_ADDR` and MCP gateway receives it in its forwarded/audit context.
/// The untrusted-peer case uses the socket peer address and strips client-supplied forwarding
/// headers.
#[tokio::test]
async fn effective_client_ip_propagates_to_fastcgi_remote_addr_and_mcp_gateway() -> TestResult {
    // 1. Mock FastCGI TCP responder echoing `REMOTE_ADDR`.
    let fcgi_listener = TcpListener::bind("127.0.0.1:0").await?;
    let fcgi_addr = fcgi_listener.local_addr()?;
    let fcgi_task = tokio::spawn(async move {
        while let Ok((stream, _)) = fcgi_listener.accept().await {
            tokio::spawn(async move {
                let _ = serve_mock_fastcgi(stream).await;
            });
        }
    });

    // 2. Mock MCP upstream echoing the `X-Forwarded-For` header it received from the gateway.
    let mcp_listener = TcpListener::bind("127.0.0.1:0").await?;
    let mcp_addr = mcp_listener.local_addr()?;
    let mcp_task = tokio::spawn(async move {
        while let Ok((stream, _)) = mcp_listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let xff = req
                        .headers()
                        .get("x-forwarded-for")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("<none>")
                        .to_owned();
                    let json = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{{"xff":"{xff}"}}}}"#);
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(CONTENT_TYPE, "application/json")
                            .body(Full::new(Bytes::from(json)))
                            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                    )
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    // Create a temporary site root with `index.php` so FastCGI `exists_regular_file` passes.
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let root_dir = std::env::temp_dir().join(format!("miraserve-xff-prop-{stamp}"));
    std::fs::create_dir_all(&root_dir)?;
    std::fs::write(
        root_dir.join("index.php"),
        "<?php echo $_SERVER['REMOTE_ADDR']; ?>",
    )?;

    let kdl = format!(
        r#"
server {{
    listen "127.0.0.1:8443"
    tls {{ cert "/etc/miraserve/certs/a.crt"; key "/etc/miraserve/certs/a.key"; }}
    limits {{
        trusted-proxies "127.0.0.1/32"
    }}
}}
site "app.example.test" {{
    root "{}"
    route "*.php" {{
        fastcgi-pass "tcp://127.0.0.1:{}"
    }}
    route "/mcp/*" {{
        mcp-gateway upstream="http://127.0.0.1:{}" {{
            oauth-resource-metadata #false
            allow-tools "docs_search"
        }}
    }}
}}
"#,
        common::kdl_path(&root_dir),
        fcgi_addr.port(),
        mcp_addr.port(),
    );

    let (cfg, _) = parse_kdl("xff-prop.kdl", &kdl)?;
    let engine = HttpEngine::from_config(&cfg, Arc::new(AcmeChallengeStore::new()), None, 8443)?;

    let trusted_ctx = RequestContext {
        client_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        remote_port: Some(54321),
        server_addr: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        server_port: 8443,
        is_https: true,
        tls: None,
    };

    // Trusted proxy sends `\xff, 203.0.113.88` -> FastCGI must see `REMOTE_ADDR=203.0.113.88`!
    let fcgi_req = Request::builder()
        .method(Method::GET)
        .uri("/index.php")
        .header(HOST, "app.example.test")
        .header(
            "x-forwarded-for",
            HeaderValue::from_bytes(b"\xff, 203.0.113.88")?,
        )
        .body(empty_http_body())?;
    let fcgi_resp = engine.handle_request(fcgi_req, &trusted_ctx).await;
    assert_eq!(fcgi_resp.status(), StatusCode::OK);
    let fcgi_body = String::from_utf8(fcgi_resp.into_body().collect().await?.to_bytes().to_vec())?;
    assert!(
        fcgi_body.contains("REMOTE_ADDR=203.0.113.88")
            && fcgi_body.contains("HTTP_X_REAL_IP=203.0.113.88")
            && fcgi_body.contains("HTTP_FORWARDED=<none>"),
        "FastCGI must receive effective client IP in REMOTE_ADDR & HTTP_X_REAL_IP, got: {fcgi_body}"
    );

    // Untrusted peer sending client-supplied forwarding headers.
    // The untrusted-peer case uses the socket peer address (`198.51.100.9`) and strips those
    // headers.
    let untrusted_ctx = RequestContext {
        client_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))),
        remote_port: Some(54322),
        server_addr: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        server_port: 8443,
        is_https: true,
        tls: None,
    };
    let untrusted_req = Request::builder()
        .method(Method::GET)
        .uri("/index.php")
        .header(HOST, "app.example.test")
        .header("x-forwarded-for", "203.0.113.88")
        .header("x-real-ip", "203.0.113.88")
        .header("x-forwarded-proto", "http")
        .header("forwarded", "for=203.0.113.88")
        .body(empty_http_body())?;
    let resp = engine.handle_request(untrusted_req, &untrusted_ctx).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp_body = String::from_utf8(resp.into_body().collect().await?.to_bytes().to_vec())?;
    assert!(
        resp_body.contains("REMOTE_ADDR=198.51.100.9")
            && resp_body.contains("HTTP_X_FORWARDED_FOR=<none>")
            && resp_body.contains("HTTP_X_REAL_IP=<none>")
            && resp_body.contains("HTTP_X_FORWARDED_PROTO=<none>")
            && resp_body.contains("HTTP_FORWARDED=<none>"),
        "untrusted peer must have client forwarding headers stripped before FastCGI, got: {resp_body}"
    );

    // Trusted proxy sends MCP JSON-RPC request -> MCP gateway forwards effective client IP `203.0.113.88`!
    let mcp_req = Request::builder()
        .method(Method::POST)
        .uri("/mcp/rpc")
        .header(HOST, "app.example.test")
        .header(CONTENT_TYPE, "application/json")
        .header("x-forwarded-for", "203.0.113.88")
        .body(full_http_body(Bytes::from_static(
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"docs_search","arguments":{}}}"#,
        )))?;
    let mcp_resp = engine.handle_request(mcp_req, &trusted_ctx).await;
    assert_eq!(mcp_resp.status(), StatusCode::OK);
    let mcp_body = String::from_utf8(mcp_resp.into_body().collect().await?.to_bytes().to_vec())?;
    assert!(
        mcp_body.contains(r#""xff":"203.0.113.88""#),
        "MCP gateway must propagate effective client IP (got {mcp_body})"
    );

    fcgi_task.abort();
    mcp_task.abort();
    let _ = std::fs::remove_dir_all(&root_dir);
    Ok(())
}

/// `(lowercase, mixed_case_1, mixed_case_2, fastcgi_param, value)` for each additional
/// client-address header removed on FastCGI routes for untrusted peers.
const EXTRA_CLIENT_ADDRESS_HEADERS: &[(&str, &str, &str, &str, &str)] = &[
    (
        "cf-connecting-ip",
        "CF-Connecting-IP",
        "Cf-CoNnEcTiNg-Ip",
        "HTTP_CF_CONNECTING_IP",
        "203.0.113.10",
    ),
    (
        "cf-connecting-ipv6",
        "CF-Connecting-IPv6",
        "cf-CONNECTING-ipv6",
        "HTTP_CF_CONNECTING_IPV6",
        "2001:db8::10",
    ),
    (
        "true-client-ip",
        "True-Client-IP",
        "TRUE-client-ip",
        "HTTP_TRUE_CLIENT_IP",
        "203.0.113.12",
    ),
    (
        "client-ip",
        "Client-IP",
        "cLiEnT-iP",
        "HTTP_CLIENT_IP",
        "203.0.113.13",
    ),
    (
        "x-client-ip",
        "X-Client-IP",
        "x-CLIENT-ip",
        "HTTP_X_CLIENT_IP",
        "203.0.113.14",
    ),
    (
        "x-cluster-client-ip",
        "X-Cluster-Client-IP",
        "X-cluster-CLIENT-ip",
        "HTTP_X_CLUSTER_CLIENT_IP",
        "203.0.113.15",
    ),
    (
        "x-original-forwarded-for",
        "X-Original-Forwarded-For",
        "x-ORIGINAL-forwarded-FOR",
        "HTTP_X_ORIGINAL_FORWARDED_FOR",
        "203.0.113.16",
    ),
    (
        "fastly-client-ip",
        "Fastly-Client-IP",
        "FASTLY-client-IP",
        "HTTP_FASTLY_CLIENT_IP",
        "203.0.113.17",
    ),
    (
        "x-sucuri-clientip",
        "X-Sucuri-ClientIP",
        "x-SUCURI-clientip",
        "HTTP_X_SUCURI_CLIENTIP",
        "203.0.113.23",
    ),
    (
        "x-forwarded",
        "X-Forwarded",
        "x-FoRwArDeD",
        "HTTP_X_FORWARDED",
        "for=203.0.113.18",
    ),
    (
        "forwarded-for",
        "Forwarded-For",
        "FORWARDED-for",
        "HTTP_FORWARDED_FOR",
        "203.0.113.19",
    ),
];

async fn serve_recording_fastcgi<S>(
    mut stream: S,
    recorded: mpsc::UnboundedSender<Vec<(String, String)>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut raw_params = Vec::new();
    let req_id;
    loop {
        let rec = read_record(&mut stream).await?;
        match rec.record_type {
            RecordType::Params if !rec.content.is_empty() => {
                raw_params.extend_from_slice(&rec.content);
            }
            RecordType::Stdin if rec.content.is_empty() => {
                req_id = rec.request_id;
                break;
            }
            _ => {}
        }
    }
    let params = decode_params(&raw_params)?;
    let _ = recorded.send(params);
    write_stream_records(
        &mut stream,
        RecordType::Stdout,
        req_id,
        b"Content-Type: text/plain\r\n\r\nok",
        true,
    )
    .await?;
    let end = EndRequestBody {
        app_status: 0,
        protocol_status: 0,
    }
    .encode();
    write_record(&mut stream, RecordType::EndRequest, req_id, &end).await?;
    stream.flush().await?;
    Ok(())
}

struct RecordingFastCgiHarness {
    engine: HttpEngine,
    params_rx: mpsc::UnboundedReceiver<Vec<(String, String)>>,
    fcgi_task: JoinHandle<()>,
    root_dir: PathBuf,
}

impl RecordingFastCgiHarness {
    async fn start(tag: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let fcgi_listener = TcpListener::bind("127.0.0.1:0").await?;
        let fcgi_addr = fcgi_listener.local_addr()?;
        let (params_tx, params_rx) = mpsc::unbounded_channel();
        let fcgi_task = tokio::spawn(async move {
            while let Ok((stream, _)) = fcgi_listener.accept().await {
                let tx = params_tx.clone();
                tokio::spawn(async move {
                    let _ = serve_recording_fastcgi(stream, tx).await;
                });
            }
        });

        let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let pid = std::process::id();
        let root_dir = std::env::temp_dir().join(format!("miraserve-fcgi-{tag}-{pid}-{stamp}"));
        std::fs::create_dir_all(&root_dir)?;
        std::fs::write(root_dir.join("index.php"), "<?php echo 'ok'; ?>")?;

        let kdl = format!(
            r#"
server {{
    listen "127.0.0.1:8443"
    tls {{ cert "/etc/miraserve/certs/a.crt"; key "/etc/miraserve/certs/a.key"; }}
    limits {{
        trusted-proxies "127.0.0.1/32"
    }}
}}
site "app.example.test" {{
    root "{}"
    route "*.php" {{
        fastcgi-pass "tcp://127.0.0.1:{}"
    }}
}}
"#,
            common::kdl_path(&root_dir),
            fcgi_addr.port(),
        );
        let (cfg, _) = parse_kdl("fcgi-client-headers.kdl", &kdl)?;
        let engine =
            HttpEngine::from_config(&cfg, Arc::new(AcmeChallengeStore::new()), None, 8443)?;

        Ok(Self {
            engine,
            params_rx,
            fcgi_task,
            root_dir,
        })
    }

    async fn send_and_capture(
        &mut self,
        req: Request<HttpBody>,
        ctx: &RequestContext,
    ) -> Result<BTreeMap<String, String>, Box<dyn std::error::Error>> {
        let resp = self.engine.handle_request(req, ctx).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = String::from_utf8(resp.into_body().collect().await?.to_bytes().to_vec())?;
        assert_eq!(body, "ok");

        let raw_params = self
            .params_rx
            .recv()
            .await
            .ok_or("mock FastCGI server did not record request params")?;
        let mut params = BTreeMap::new();
        for (k, v) in raw_params {
            let prev = params.insert(k.clone(), v);
            assert_eq!(prev, None, "duplicate FastCGI param key: {k}");
        }
        Ok(params)
    }
}

impl Drop for RecordingFastCgiHarness {
    fn drop(&mut self) {
        self.fcgi_task.abort();
        let _ = std::fs::remove_dir_all(&self.root_dir);
    }
}

/// An untrusted peer's client-address and forwarding headers (including mixed case and duplicate
/// values) are removed before FastCGI dispatch while `REMOTE_ADDR` stays the socket peer address.
#[tokio::test]
async fn fastcgi_untrusted_peer_removes_client_address_headers() -> TestResult {
    let mut harness = RecordingFastCgiHarness::start("untrusted").await?;
    let untrusted_ctx = RequestContext {
        client_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))),
        remote_port: Some(54322),
        server_addr: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        server_port: 8443,
        is_https: true,
        tls: None,
    };

    let mut builder = Request::builder()
        .method(Method::GET)
        .uri("/index.php")
        .header(HOST, "app.example.test")
        .header("Forwarded", "for=203.0.113.20")
        .header("forwarded", "for=203.0.113.120")
        .header("X-Real-IP", "203.0.113.21")
        .header("x-real-ip", "203.0.113.121")
        .header("X-Forwarded-For", "203.0.113.22")
        .header("x-forwarded-for", "203.0.113.122")
        .header("X-Forwarded-Proto", "http")
        .header("x-forwarded-proto", "https")
        .header("X-Forwarded-Host", "other.example.test")
        .header("x-forwarded-host", "second.example.test")
        .header("X-Forwarded-Port", "8080")
        .header("x-forwarded-port", "8443")
        .header("X-App-Trace", "keep-me");

    for &(_, mixed_1, mixed_2, _, val) in EXTRA_CLIENT_ADDRESS_HEADERS {
        builder = builder
            .header(mixed_1, val)
            .header(mixed_2, format!("{val}-dup"));
    }

    let req = builder.body(empty_http_body())?;
    for &(lower, _, _, _, _) in EXTRA_CLIENT_ADDRESS_HEADERS {
        assert_eq!(
            req.headers().get_all(lower).iter().count(),
            2,
            "test request must carry duplicate values for {lower}"
        );
    }

    let params = harness.send_and_capture(req, &untrusted_ctx).await?;
    assert_eq!(
        params.get("REMOTE_ADDR").map(String::as_str),
        Some("198.51.100.9")
    );
    assert_eq!(
        params.get("HTTP_X_APP_TRACE").map(String::as_str),
        Some("keep-me")
    );

    for &(_, _, _, param_name, _) in EXTRA_CLIENT_ADDRESS_HEADERS {
        assert_eq!(
            params.get(param_name).map(String::as_str),
            None,
            "untrusted FastCGI request must omit {param_name}"
        );
    }

    for param_name in [
        "HTTP_FORWARDED",
        "HTTP_X_REAL_IP",
        "HTTP_X_FORWARDED_FOR",
        "HTTP_X_FORWARDED_PROTO",
        "HTTP_X_FORWARDED_HOST",
        "HTTP_X_FORWARDED_PORT",
    ] {
        assert_eq!(
            params.get(param_name).map(String::as_str),
            None,
            "untrusted FastCGI request must omit {param_name}"
        );
    }

    Ok(())
}

/// A trusted proxy's additional client-address headers reach FastCGI unchanged while `Forwarded`
/// is still removed, `REMOTE_ADDR` uses the effective client IP, and `X-Real-IP` is set to it.
#[tokio::test]
async fn fastcgi_trusted_peer_passes_client_address_headers_unchanged() -> TestResult {
    let mut harness = RecordingFastCgiHarness::start("trusted").await?;
    let trusted_ctx = RequestContext {
        client_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        remote_port: Some(54321),
        server_addr: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        server_port: 8443,
        is_https: true,
        tls: None,
    };

    let mut builder = Request::builder()
        .method(Method::GET)
        .uri("/index.php")
        .header(HOST, "app.example.test")
        .header("Forwarded", "for=203.0.113.20")
        .header("X-Real-IP", "198.51.100.77")
        .header("X-Forwarded-For", "203.0.113.88")
        .header("X-Forwarded-Proto", "https")
        .header("X-Forwarded-Host", "edge.example.test")
        .header("X-Forwarded-Port", "443")
        .header("X-App-Trace", "keep-me");

    for &(_, mixed_1, _, _, val) in EXTRA_CLIENT_ADDRESS_HEADERS {
        builder = builder.header(mixed_1, val);
    }

    let req = builder.body(empty_http_body())?;
    let params = harness.send_and_capture(req, &trusted_ctx).await?;

    assert_eq!(
        params.get("REMOTE_ADDR").map(String::as_str),
        Some("203.0.113.88")
    );
    assert_eq!(
        params.get("HTTP_X_REAL_IP").map(String::as_str),
        Some("203.0.113.88")
    );
    assert_eq!(
        params.get("HTTP_X_FORWARDED_FOR").map(String::as_str),
        Some("203.0.113.88")
    );
    assert_eq!(
        params.get("HTTP_X_FORWARDED_PROTO").map(String::as_str),
        Some("https")
    );
    assert_eq!(
        params.get("HTTP_X_FORWARDED_HOST").map(String::as_str),
        Some("edge.example.test")
    );
    assert_eq!(
        params.get("HTTP_X_FORWARDED_PORT").map(String::as_str),
        Some("443")
    );
    assert_eq!(
        params.get("HTTP_FORWARDED").map(String::as_str),
        None,
        "Forwarded must still be removed for trusted peers"
    );
    assert_eq!(
        params.get("HTTP_X_APP_TRACE").map(String::as_str),
        Some("keep-me")
    );

    for &(_, _, _, param_name, expected_val) in EXTRA_CLIENT_ADDRESS_HEADERS {
        assert_eq!(
            params.get(param_name).map(String::as_str),
            Some(expected_val),
            "trusted FastCGI request must pass {param_name} unchanged"
        );
    }

    Ok(())
}

/// Request headers whose names contain `.` produce no FastCGI `HTTP_*` parameters for either
/// untrusted or trusted peers.
#[tokio::test]
async fn fastcgi_dotted_header_names_produce_no_http_params_for_trusted_or_untrusted_peers()
-> TestResult {
    let mut harness = RecordingFastCgiHarness::start("dotted").await?;

    let untrusted_ctx = RequestContext {
        client_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))),
        remote_port: Some(54322),
        server_addr: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        server_port: 8443,
        is_https: true,
        tls: None,
    };
    let trusted_ctx = RequestContext {
        client_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        remote_port: Some(54321),
        server_addr: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        server_port: 8443,
        is_https: true,
        tls: None,
    };

    let build_dotted_request = |with_xff: Option<&str>| -> Result<Request<HttpBody>, http::Error> {
        let mut builder = Request::builder()
            .method(Method::GET)
            .uri("/index.php")
            .header(HOST, "app.example.test")
            .header("Example.Name", "dot-value")
            .header("CF.Connecting.IP", "203.0.113.30")
            .header("X.Forwarded.For", "203.0.113.31")
            .header("X-App-Trace", "keep-me");
        if let Some(xff) = with_xff {
            builder = builder.header("X-Forwarded-For", xff);
        }
        builder.body(empty_http_body())
    };

    let untrusted_params = harness
        .send_and_capture(build_dotted_request(None)?, &untrusted_ctx)
        .await?;
    assert_eq!(
        untrusted_params.get("REMOTE_ADDR").map(String::as_str),
        Some("198.51.100.9")
    );
    let untrusted_http_params: Vec<(&str, &str)> = untrusted_params
        .iter()
        .filter(|(k, _)| k.starts_with("HTTP_"))
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    assert_eq!(
        untrusted_http_params,
        vec![
            ("HTTP_HOST", "app.example.test"),
            ("HTTP_X_APP_TRACE", "keep-me"),
        ]
    );
    assert!(untrusted_params.keys().all(|k| !k.contains('.')));

    let trusted_params = harness
        .send_and_capture(build_dotted_request(None)?, &trusted_ctx)
        .await?;
    assert_eq!(
        trusted_params.get("REMOTE_ADDR").map(String::as_str),
        Some("127.0.0.1")
    );
    let trusted_http_params: Vec<(&str, &str)> = trusted_params
        .iter()
        .filter(|(k, _)| k.starts_with("HTTP_"))
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    assert_eq!(
        trusted_http_params,
        vec![
            ("HTTP_HOST", "app.example.test"),
            ("HTTP_X_APP_TRACE", "keep-me"),
            ("HTTP_X_REAL_IP", "127.0.0.1"),
        ]
    );
    assert!(trusted_params.keys().all(|k| !k.contains('.')));

    let trusted_xff_params = harness
        .send_and_capture(build_dotted_request(Some("203.0.113.88"))?, &trusted_ctx)
        .await?;
    assert_eq!(
        trusted_xff_params.get("REMOTE_ADDR").map(String::as_str),
        Some("203.0.113.88")
    );
    let trusted_xff_http_params: Vec<(&str, &str)> = trusted_xff_params
        .iter()
        .filter(|(k, _)| k.starts_with("HTTP_"))
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    assert_eq!(
        trusted_xff_http_params,
        vec![
            ("HTTP_HOST", "app.example.test"),
            ("HTTP_X_APP_TRACE", "keep-me"),
            ("HTTP_X_FORWARDED_FOR", "203.0.113.88"),
            ("HTTP_X_REAL_IP", "203.0.113.88"),
        ]
    );
    assert!(trusted_xff_params.keys().all(|k| !k.contains('.')));

    Ok(())
}

/// Checks write timeouts for the stalled and trickle readers and the bytes received by the SSE reader.
#[tokio::test]
async fn write_guarded_io_checks_stalled_writes_and_sse_bytes() -> TestResult {
    use std::time::Duration;
    use tokio::io::AsyncReadExt as _;

    // 1. Sleep 80 ms before each read of up to 64 bytes. Check that the guarded write times out.
    let (mut client_read, server_write) = tokio::io::duplex(256);
    let mut guarded =
        miraserve_http::WriteGuardedIo::new(server_write, Duration::from_millis(400), 4_096)
            .with_rate_grace(Duration::from_millis(120));

    let trickle_reader = tokio::spawn(async move {
        let mut buf = [0_u8; 64];
        loop {
            tokio::time::sleep(Duration::from_millis(80)).await;
            match client_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    });

    let big_chunk = vec![b'A'; 1_024];
    let started = std::time::Instant::now();
    let mut got_timeout = false;
    for _ in 0..64 {
        match guarded.write_all(&big_chunk).await {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::TimedOut => {
                got_timeout = true;
                break;
            }
            Err(err) => return Err(format!("unexpected write error: {err}").into()),
        }
    }
    assert!(
        got_timeout,
        "expected a write timeout with the trickle reader"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "guarded writes reached or exceeded two seconds: {:?}",
        started.elapsed()
    );
    trickle_reader.abort();

    // 2. Leave the reader idle and check the write timeout with a 150 ms write-idle setting.
    let (_dead_client, server_write2) = tokio::io::duplex(64);
    let mut guarded2 =
        miraserve_http::WriteGuardedIo::new(server_write2, Duration::from_millis(150), 0);
    let dead_started = std::time::Instant::now();
    let dead_res = guarded2.write_all(&[b'B'; 256]).await;
    assert!(
        matches!(dead_res, Err(ref e) if e.kind() == std::io::ErrorKind::TimedOut),
        "expected a write timeout with the idle reader, got {dead_res:?}"
    );
    assert!(dead_started.elapsed() < Duration::from_secs(2));

    // 3. Write four SSE messages, flushing each and sleeping 90 ms between loop iterations.
    let (mut sse_client, sse_server) = tokio::io::duplex(4_096);
    let mut guarded_sse =
        miraserve_http::WriteGuardedIo::new(sse_server, Duration::from_millis(120), 100_000)
            .with_rate_grace(Duration::from_millis(60));
    let sse_reader = tokio::spawn(async move {
        let mut buf = [0_u8; 256];
        let mut total = 0_usize;
        while let Ok(n) = sse_client.read(&mut buf).await {
            if n == 0 {
                break;
            }
            total = total.saturating_add(n);
        }
        total
    });
    for _ in 0..4 {
        guarded_sse.write_all(b"data: token\n\n").await?;
        guarded_sse.flush().await?;
        tokio::time::sleep(Duration::from_millis(90)).await;
    }
    drop(guarded_sse);
    let received = sse_reader.await?;
    assert_eq!(received, 4 * b"data: token\n\n".len());
    Ok(())
}
