//! Deterministic test-only certificate and private-key fixtures for `miraserve keyd` tests.

use std::fs;
use std::path::Path;

/// ECDSA P-256 leaf certificate (`default.example.test`, `localhost`), DER base64.
pub(crate) const SERVER_ECDSA_P256_CERT_DER_B64: &str = "MIIBnDCCAUGgAwIBAgIUcWvaGvFEKb2+IeJeHMFbDgEmwdUwCgYIKoZIzj0EAwIwHzEdMBsGA1UEAwwUZGVmYXVsdC5leGFtcGxlLnRlc3QwHhcNMjYxMTMwMDI0NjI5WhcNNDYxMTI1MDI0NjI5WjAfMR0wGwYDVQQDDBRkZWZhdWx0LmV4YW1wbGUudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABFKGtdtqGHMvmHvGwb+m1S5Yfz2u8qrKAYSHwQ7Usa0N9Ts3VBDdVkjpvsO/eMe2z3Qh+Sj3n7CPJUR/TeDb2LajWzBZMCoGA1UdEQQjMCGCFGRlZmF1bHQuZXhhbXBsZS50ZXN0gglsb2NhbGhvc3QwCQYDVR0TBAIwADALBgNVHQ8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEwCgYIKoZIzj0EAwIDSQAwRgIhAMxxfu8L9YiE6SxEbbND80A4b7FThUC0VSYsGRo8rQR6AiEA0RUvSYh1vlyB82xOCwf7Hk6h1miHdtUTOBdu4uFfhHA=";
/// ECDSA P-256 PKCS#8 private key matching [`SERVER_ECDSA_P256_CERT_DER_B64`], DER base64.
pub(crate) const SERVER_ECDSA_P256_KEY_DER_B64: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgvg5Twbxd/yxnmDITDWYhmpzFFWsw15AttvFph8Xmr32hRANCAARShrXbahhzL5h7xsG/ptUuWH89rvKqygGEh8EO1LGtDfU7N1QQ3VZI6b7Dv3jHts90Ifko95+wjyVEf03g29i2";

/// RSA-2048 leaf certificate (`legacy.example.test`), DER base64.
pub(crate) const SITE_RSA_TLS12_CERT_DER_B64: &str = "MIIDGTCCAgGgAwIBAgIUXLWmxAoWUmqKmP90Hl6pyJgql/gwDQYJKoZIhvcNAQELBQAwHjEcMBoGA1UEAwwTbGVnYWN5LmV4YW1wbGUudGVzdDAeFw0yNjExMzAwMjQ2MjlaFw00NjExMjUwMjQ2MjlaMB4xHDAaBgNVBAMME2xlZ2FjeS5leGFtcGxlLnRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCeDo0dxXxSXnsLsiS7UwgwyQOdB3Xuiivbz5X2A8mb5xulHpfQAo9vvF78Rjnb8+kBSM2314gWrdtWQokRWmiELW7jKW4KM18RPUW0MgeY0bC0Rl/1CSk9nSzrF3PQaPxRRQih5j372JZi/tCkWB9nJoAIFmYQFr5gh1144eNR80zgBifOPnzU9U67WpfDZ1n32tj9D/bUubUj0xDIz3lT1U+8hZfCwFiPRnx432zOaWZQvtIuhA0O8Ht/tMTwsghjqnp0/osd6gW+9dJHZj/PmAJtD7wxADSSBPfJSjltCdzFFoCQ4c+b2mbd05e2oqJGY574Zy95zl6GuCBECO3FAgMBAAGjTzBNMB4GA1UdEQQXMBWCE2xlZ2FjeS5leGFtcGxlLnRlc3QwCQYDVR0TBAIwADALBgNVHQ8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEwDQYJKoZIhvcNAQELBQADggEBAIRgdbY5bbP+TSRv5poVc/lZ3PQiAP9mWd2bk6BRJ51P6IBNn1xdslSmZADTVhnW+e7ryQfEY4YyS8CeBrvvjRkPwyatDm0hPFc1v+U/71mC3cLrc1eohCTrBY45/kP3KZkAE2NaxYwoco+NN+mZS+TfnKYTscB5Zq5GySCNilQX+G6M588GmSGATgGNsK7mrhtc0hgnoRPzy3jMp84NkUvX2M0aUDL64XxbEVGLKDKi5yrDJ9yUFlIoOo2PLUZc0bw2t6eKDjb0LROhY4NaPav9RtbpaIeyeUREOnYnnyrdziSdn///zKH8hLoZu1A9OHtLJ9GscrnE7L0tjBJHnV4=";
/// RSA-2048 PKCS#8 private key matching [`SITE_RSA_TLS12_CERT_DER_B64`], DER base64.
pub(crate) const SITE_RSA_TLS12_KEY_DER_B64: &str = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCeDo0dxXxSXnsLsiS7UwgwyQOdB3Xuiivbz5X2A8mb5xulHpfQAo9vvF78Rjnb8+kBSM2314gWrdtWQokRWmiELW7jKW4KM18RPUW0MgeY0bC0Rl/1CSk9nSzrF3PQaPxRRQih5j372JZi/tCkWB9nJoAIFmYQFr5gh1144eNR80zgBifOPnzU9U67WpfDZ1n32tj9D/bUubUj0xDIz3lT1U+8hZfCwFiPRnx432zOaWZQvtIuhA0O8Ht/tMTwsghjqnp0/osd6gW+9dJHZj/PmAJtD7wxADSSBPfJSjltCdzFFoCQ4c+b2mbd05e2oqJGY574Zy95zl6GuCBECO3FAgMBAAECggEACAJiwkR0pVPmVlRjqh5uBtLY3Qc4waq8yDm/tqTAfab7bqWbOc43aIkaIxyH6A53GzqOOiew3L1YpQlgGsIDE9edi+NYkSnDQoNhWd1DJ0pQ8wGx8R/SuC2TziH1G3WGe7PM2S9qqq1yCXgyKHHSvY5k5IQGDgCpCwkxAmQn+coPAiE5rRsNo2ocejtH4eTxAH7g/9uOtpCGvRgKrxTPqpTqtqLflDakms7dGvjUvhAsS68QRFbdjTpz1yIqzD8mGvICWRYBO1hjIXzjbmqcU1dVYNj6R+57KESZH4pYS/s5wCtBs81IRQuolyVCVPOrNewZj40mPftuizlHuGmFoQKBgQDaHMxpFOCvCflF/vF0ors3vXpitaF85X9pj5eSEIyVuoaalEzUEOZm+NxEYjMILbbrTtYECYpY8t90/8PnUE0n61JxUGsKPmHATmWu+2K+JxFPFr/yFIgFh+NspqNQ28iGFAkmOaAMOAiA+VIAczUuxNxUp7ggc1LwBV9ZwjMI+QKBgQC5gyZVoaUgn5rWhu6j2LA6KvgM7IFRdJER3xldBigBekY0nQmmFlp1chJZP3TWLrHWDl6YYo5oykdde9rTHG2jLhodGcHOoAsgECDBh4UvBtPibBlvPBe+SIMGsTk6j5ieqKY5CRf6P9OfOHavX/LzRIe3L7a0v5bBoTJQb7OqLQKBgQCeB9ejG1lf+Z3+tSVFGNMFI+gUtPz4fV+/oCZ10j/KDIeSYHj5/fSyDwWpFm1bM6QhAdHWwwLWR8LYBqhuZKRClCH7sASeO2yf5S2PhtyYYb4My7LvNykGuNpy0pnp8BRt8P5gD8iCkea3a+2aHd8er8vkGlEyUdx5w6q+YhKQIQKBgGzlJW2Cs3GQ/s0K665WFiwu6Oh9M/Pinv2EnljSsk0bv3ZG8FEEMhla2pZ0/1pykoV6beC5iarNglLHz025FEqDV2TZp8Bohd9OWEwCBxXxxhLVLaDz/2P9IJyfD17mx8nqaZh1VBPbv5dpB5IummheQ+QuJ+u1wwLqYqSAzVAJAoGAO+q2yUFR/hC8EhwBOrgzQ6mcl4W3ODDXmmiVqgvdX4m+2Qvx+2OGuNHLpRU+JP3Yi0y5il8c/BTZyr+4xLeHcztHWQuotFcc2IZQG0GnwlBiPuJSEWTxjaQglNIg2HZ+AYN8/KrdvKFNsdXmQ5X1hqmVGACbxp3d+mWhsym71MQ=";

/// Ed25519 leaf certificate (`modern.example.test`), DER base64.
pub(crate) const SITE_ED25519_CERT_DER_B64: &str = "MIIBTDCB/6ADAgECAhRvfxYPNDcwIc4aNJYUpb8SohfyOTAFBgMrZXAwHjEcMBoGA1UEAwwTbW9kZXJuLmV4YW1wbGUudGVzdDAeFw0yNjExMzAwMjQ2MjlaFw00NjExMjUwMjQ2MjlaMB4xHDAaBgNVBAMME21vZGVybi5leGFtcGxlLnRlc3QwKjAFBgMrZXADIQAwX/iUT82dpFLJJNzu3o48m7vPcSCg24J86+ZgTzjexKNPME0wHgYDVR0RBBcwFYITbW9kZXJuLmV4YW1wbGUudGVzdDAJBgNVHRMEAjAAMAsGA1UdDwQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAFBgMrZXADQQBU75XAPD0RNei/v1h9y8mRQEHkAu+9yeXDpM/QakKDWBa+FghcHM3eshNu4++5jSTSQavKHVEHH5hfjds9FigJ";
/// Ed25519 PKCS#8 private key matching [`SITE_ED25519_CERT_DER_B64`], DER base64.
pub(crate) const SITE_ED25519_KEY_DER_B64: &str =
    "MC4CAQAwBQYDK2VwBCIEIOTuO4aSeES1CQxKNWgoss6/2tQtYpL7h15so0k5owfT";

/// ECDSA P-256 leaf certificate (`cli.example.test`), DER base64.
#[cfg(unix)]
pub(crate) const CLI_ECDSA_P256_CERT_DER_B64: &str = "MIIBgzCCASqgAwIBAgIUD0Abs0WO+suBJ+ZmhPcjPW5PHmIwCgYIKoZIzj0EAwIwGzEZMBcGA1UEAwwQY2xpLmV4YW1wbGUudGVzdDAeFw0yNjExMzAwMjQ2MzBaFw00NjExMjUwMjQ2MzBaMBsxGTAXBgNVBAMMEGNsaS5leGFtcGxlLnRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATTO6r5r8H3thhKMqLC24v0S1tVPTILibXo7nzpEZpxj+RxOyIXuczHr896wLiLXpaTp+sDR18HTxeeOWdbvKrQo0wwSjAbBgNVHREEFDASghBjbGkuZXhhbXBsZS50ZXN0MAkGA1UdEwQCMAAwCwYDVR0PBAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMAoGCCqGSM49BAMCA0cAMEQCIDmvTkX4f8ilELKK+ld/a4v7Z0jHcJuLq39+H1JmW8Y9AiAYmMlT3Inl75JXWwCgJ5gisYQyjh0vmhCUMQVQG/7sQg==";
/// ECDSA P-256 PKCS#8 private key matching [`CLI_ECDSA_P256_CERT_DER_B64`], DER base64.
#[cfg(unix)]
pub(crate) const CLI_ECDSA_P256_KEY_DER_B64: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgSK+9M8sMbgsglfaRabp3DLBbiCGsP+wtjarMvemRt5mhRANCAATTO6r5r8H3thhKMqLC24v0S1tVPTILibXo7nzpEZpxj+RxOyIXuczHr896wLiLXpaTp+sDR18HTxeeOWdbvKrQ";

/// ECDSA P-384 leaf certificate (`p384.example.test`, `localhost`), DER base64.
#[cfg(unix)]
pub(crate) const SITE_ECDSA_P384_CERT_DER_B64: &str = "MIIBzjCCAVWgAwIBAgIUHz/rsIWdNGduxE6rffaKM+X0PB0wCgYIKoZIzj0EAwMwHDEaMBgGA1UEAwwRcDM4NC5leGFtcGxlLnRlc3QwHhcNMjYxMjA0MjMzOTM1WhcNNDYxMTI5MjMzOTM1WjAcMRowGAYDVQQDDBFwMzg0LmV4YW1wbGUudGVzdDB2MBAGByqGSM49AgEGBSuBBAAiA2IABFV+yfi+hz5GiUyQobaG8WTKPfVWRXLhbx34XgOOuV7rQXqvnTmk+KM9NX7+Dt/Ll++0Rc6BtSUtck9Mz16F8eBuhSmYtjL45VleeUIW26SyYkbpOLqc1SVRxiqkxJW13qNYMFYwJwYDVR0RBCAwHoIRcDM4NC5leGFtcGxlLnRlc3SCCWxvY2FsaG9zdDAJBgNVHRMEAjAAMAsGA1UdDwQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAKBggqhkjOPQQDAwNnADBkAjB0vZSEAg5WlQS321M20Se0+LfUZQtEsD58HX1nmtPRaXpn8bDAQGQfcAvdlplD9J0CMAOdBdwLK922hAtm5AKHLGBvDwpqLMADbOagLAP9U7yxvI0aQnErzqwKV0rqHRc/Rw==";
/// ECDSA P-384 PKCS#8 private key matching [`SITE_ECDSA_P384_CERT_DER_B64`], DER base64.
#[cfg(unix)]
pub(crate) const SITE_ECDSA_P384_KEY_DER_B64: &str = "MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDDwF+wfsh5HVMpCQKruEJomGJMmCYsmAgddxvjpKWw1afRyQNzMW2ut6/IeIT6UtpihZANiAARVfsn4voc+RolMkKG2hvFkyj31VkVy4W8d+F4Djrle60F6r505pPijPTV+/g7fy5fvtEXOgbUlLXJPTM9ehfHgboUpmLYy+OVZXnlCFtuksmJG6Ti6nNUlUcYqpMSVtd4=";

/// Wraps a base64 DER string into standard 64-column PEM text.
#[must_use]
pub(crate) fn wrap_pem(label: &str, der_b64: &str) -> String {
    let mut out = String::with_capacity(der_b64.len() + label.len() * 2 + 48);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    let bytes = der_b64.as_bytes();
    for chunk in bytes.chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// Writes a deterministic certificate and private-key PEM pair to disk.
pub(crate) fn write_pair(
    cert_path: &Path,
    key_path: &Path,
    cert_der_b64: &str,
    key_der_b64: &str,
) -> std::io::Result<()> {
    fs::write(cert_path, wrap_pem("CERTIFICATE", cert_der_b64))?;
    fs::write(key_path, wrap_pem("PRIVATE KEY", key_der_b64))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(cert_path, fs::Permissions::from_mode(0o644))?;
        fs::set_permissions(key_path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}
