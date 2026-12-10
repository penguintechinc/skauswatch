//! Dev-mode and gated `LicenseClient` builders for tests — the shared
//! implementation behind the `dev_license()`/`gated_license()` helpers that
//! were duplicated verbatim across every `services/codescan-backend/src/routes/*.rs`
//! test module (and, per `docs/v2-port/testing-pattern.md`, the pattern every
//! other service's route tests should follow too).

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use penguin_licensing::{LicenseClient, LicenseConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

/// All known skauswatch PostHog flags enabled in [`dev_license`] snapshots.
/// `penguin-licensing` >= 0.1.1 enforces that domain bypass satisfies
/// license/tier entitlements only — PostHog flags always resolve fail-closed
/// from the fetched `/decide/` snapshot, so test fixtures that exercise the
/// flag-on path seed a snapshot with these flags set to `true`.
const DEV_TEST_FLAGS: &[&str] = &[
    "skauswatch.vault",
    "skauswatch.codescan",
    "skauswatch.depgate",
    "skauswatch.s3-scan",
    "skauswatch.threat-intel",
    "skauswatch.siem",
    "skauswatch.alerts",
    "skauswatch.approvals",
    "skauswatch.asm",
    "skauswatch.endpoint",
    "skauswatch.research",
    "skauswatch.ai-review",
    "skauswatch.monitor",
    "skauswatch.log-ingest",
    "skauswatch.pki",
    "skauswatch.sshca",
    "skauswatch.scanner",
    "skauswatch.codescan.sentinel",
    "skauswatch.depgate.socket",
    "skauswatch.whitelabel",
    "skauswatch.google-sso",
    "skauswatch.saml-sso",
    "skauswatch.oidc-sso",
    "skauswatch.audit-compliance",
    "skauswatch.waddleai",
    "skauswatch.advanced-analytics",
    "skauswatch.openapi-docs",
];

/// Builds a `LicenseClient` with domain bypass active (`Enterprise` tier,
/// `check_feature` true) and an in-memory PostHog snapshot seeded with `flags`
/// all set to `true`. Runs the one-shot localhost `/decide/` refresh on a
/// short-lived helper thread so callers may invoke it synchronously from both
/// `#[test]` and `#[tokio::test]` without deadlocking an ambient runtime.
#[allow(clippy::panic)]
pub fn dev_license_with_flags(product: &str, flags: &[&str]) -> Arc<LicenseClient> {
    let product = product.to_owned();
    let mut flag_map = serde_json::Map::with_capacity(flags.len());
    for &flag in flags {
        flag_map.insert(flag.to_owned(), serde_json::Value::Bool(true));
    }
    let body = serde_json::json!({ "featureFlags": flag_map }).to_string();

    let handle = std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => panic!("skauswatch-testkit: build helper tokio runtime: {e}"),
        };
        rt.block_on(async move {
            let listener = match TcpListener::bind("127.0.0.1:0").await {
                Ok(l) => l,
                Err(e) => panic!("skauswatch-testkit: bind localhost PostHog stub: {e}"),
            };
            let addr = match listener.local_addr() {
                Ok(a) => a,
                Err(e) => panic!("skauswatch-testkit: stub local_addr: {e}"),
            };
            let server_task = tokio::spawn(async move {
                if let Ok((mut stream, _)) = listener.accept().await {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;
                }
            });

            let base_url = match Url::parse(&format!("http://{addr}")) {
                Ok(u) => u,
                Err(e) => panic!("skauswatch-testkit: parse stub url: {e}"),
            };
            let mut cfg = match LicenseConfig::new(product) {
                Ok(c) => c,
                Err(e) => panic!("skauswatch-testkit: license config: {e}"),
            }
            .with_deployment_domain("skauswatch.penguintech.cloud");
            cfg.server_url = base_url.clone();
            cfg.posthog_host = base_url;
            cfg.posthog_key = Some("phc_test".to_owned());
            // Keep the seeded snapshot fresh for the entire test binary lifetime
            // so `flag_enabled`/`validate` never schedule follow-up network I/O.
            cfg.cache_ttl = Duration::from_secs(86_400);

            let client = match LicenseClient::new(cfg) {
                Ok(c) => c,
                Err(e) => panic!("skauswatch-testkit: license client: {e}"),
            };
            if let Err(e) = client.refresh().await {
                panic!("skauswatch-testkit: seed PostHog flag snapshot: {e}");
            }
            let _ = server_task.await;
            client
        })
    });

    match handle.join() {
        Ok(client) => client,
        Err(payload) => panic!("skauswatch-testkit: dev_license thread panicked: {payload:?}"),
    }
}

/// A license client in dev/bypass posture (Enterprise via domain bypass +
/// all known skauswatch PostHog flags seeded ON) — for exercising the success
/// path behind a module's license/flag gate. Cached once per process for
/// `"skauswatch"`. Panics on construction failure (test-infra fault).
#[allow(clippy::panic)]
pub fn dev_license(product: &str) -> Arc<LicenseClient> {
    if product == "skauswatch" {
        static SHARED: OnceLock<Arc<LicenseClient>> = OnceLock::new();
        return Arc::clone(
            SHARED.get_or_init(|| dev_license_with_flags("skauswatch", DEV_TEST_FLAGS)),
        );
    }
    dev_license_with_flags(product, DEV_TEST_FLAGS)
}

/// A license client in fail-closed/gated posture (no bypass domain, empty flag
/// snapshot) — flags/features are denied unless explicitly entitled, for
/// exercising a module's 403 "license required" / "feature disabled" path.
/// Panics on construction failure (test-infra fault).
#[allow(clippy::panic)]
pub fn gated_license(product: &str) -> Arc<LicenseClient> {
    let cfg = match LicenseConfig::new(product) {
        Ok(c) => c,
        Err(e) => panic!("skauswatch-testkit: license config: {e}"),
    };
    match LicenseClient::new(cfg) {
        Ok(c) => c,
        Err(e) => panic!("skauswatch-testkit: license client: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dev_license_flags_are_enabled() {
        let client = dev_license("skauswatch");
        assert!(client.bypass_active());
        assert!(client.flag_enabled("skauswatch.codescan").await);
        assert!(client.flag_enabled("skauswatch.openapi-docs").await);
    }

    #[tokio::test]
    async fn gated_license_flags_are_denied() {
        let client = gated_license("skauswatch");
        assert!(!client.bypass_active());
        assert!(!client.flag_enabled("skauswatch.codescan").await);
        assert!(!client.flag_enabled("any.flag").await);
    }
}
