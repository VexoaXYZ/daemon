//! A deploy's secret settings, fetched from the workspace's OpenBao.
//!
//! The panel never reads these values. It asks OpenBao to wrap each secret
//! it would have read, which gives it a single-use token instead, and sends
//! the tokens with the deploy. Here each token is unwrapped once
//! (`POST /v1/sys/wrapping/unwrap`), the named keys are picked out, and the
//! values join the deploy's settings. That one route on the address the
//! panel named is the only thing this calls, and a redirect is never
//! followed: the token goes nowhere else.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use daemon_jobs::Failure;
use daemon_protocol::{SecretRefs, SecretWrap};
use serde_json::Value;

/// The values become the deploy's settings, so fetching them is part of
/// that phase.
const PHASE: &str = "env";

/// One unwrap answers with one small secret. The client's defaults (30
/// seconds, 256 MiB) are sized for downloads.
pub const TIMEOUT: Duration = Duration::from_secs(15);
pub const MAX_BODY: usize = 1024 * 1024;

/// How far this machine's clock and OpenBao's may be apart: a token turned
/// down sooner than this before its expiry was used by someone else, and
/// one is only taken to have run out without asking this long after it.
const CLOCK_MARGIN_SECS: i64 = 30;

/// What OpenBao answers (HTTP 400) for a wrapping token it no longer has,
/// whether it was used or ran out. Anything else turned down (a proxy's
/// 403 or 404, a revoked token) says nothing about who used it.
const NOT_VALID: &str = "wrapping token is not valid or does not exist";

/// The most of OpenBao's own words, or of a connection error, repeated in
/// a message.
const QUOTE_MAX: usize = 160;

/// The host (and port, when one is given) of an OpenBao address, or `None`
/// when it isn't a plain `https://host[:port]`: nothing else is called.
pub fn host(address: &str) -> Option<&str> {
    let rest = address.strip_prefix("https://")?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let plain = !rest.is_empty()
        && rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'));
    plain.then_some(rest)
}

/// The names of every setting the tokens fill, in order.
pub fn settings(refs: &SecretRefs) -> Vec<String> {
    let mut names: Vec<String> = refs
        .wraps
        .iter()
        .flat_map(|w| w.env.keys().cloned())
        .collect();
    names.sort();
    names.dedup();
    names
}

/// Why the settings couldn't be fetched: the deploy's failure, and the
/// settings whose token someone else unwrapped first, which is worth an
/// event of its own.
#[derive(Debug)]
pub struct Unresolved {
    pub failure: Failure,
    pub used: Vec<String>,
}

impl From<Failure> for Unresolved {
    fn from(failure: Failure) -> Self {
        Self {
            failure,
            used: Vec::new(),
        }
    }
}

/// Checks a deploy's `secrets` before anything is asked or written to
/// actions.log: a plain https address, a namespace and tokens that can't
/// carry anything into a request header, setting names a container takes,
/// no setting filled twice (by two secrets, or by a secret and `env`), and
/// no token that ran out while the deploy waited to start (allowing for
/// the clocks being apart). `now` is in Unix seconds.
pub fn check(refs: &SecretRefs, env: &BTreeMap<String, String>, now: i64) -> Result<(), Failure> {
    if host(&refs.address).is_none() {
        return Err(Failure::new(
            PHASE,
            "the address for this deploy's OpenBao secrets isn't a plain https address",
        ));
    }
    if !matches!(refs.kv, 1 | 2) {
        return Err(Failure::new(
            PHASE,
            format!("key-value version {} isn't one this daemon reads", refs.kv),
        ));
    }
    if refs
        .namespace
        .as_deref()
        .is_some_and(|n| !n.is_empty() && !valid_namespace(n))
    {
        return Err(Failure::new(
            PHASE,
            "the OpenBao namespace for this deploy's secrets has characters a namespace can't have",
        ));
    }

    let mut seen = BTreeSet::new();
    for wrap in &refs.wraps {
        for (setting, key) in &wrap.env {
            if !crate::container::valid_env_name(setting) {
                return Err(Failure::new(
                    PHASE,
                    format!(
                        "{} isn't a setting name: use letters, digits and underscores",
                        quote(setting)
                    ),
                ));
            }
            if !valid_key(key) {
                return Err(Failure::new(
                    PHASE,
                    format!(
                        "the key {setting} is read from in OpenBao isn't letters, digits, dots, dashes and underscores"
                    ),
                ));
            }
            if env.contains_key(setting) {
                return Err(Failure::new(
                    PHASE,
                    format!("{setting} is both a plain setting and one from OpenBao"),
                )
                .with_next_step("Keep one of the two, then deploy again."));
            }
            if !seen.insert(setting.as_str()) {
                return Err(Failure::new(
                    PHASE,
                    format!("{setting} is filled from more than one OpenBao secret"),
                ));
            }
        }
        if !valid_token(&wrap.token.0) {
            return Err(Failure::new(
                PHASE,
                format!(
                    "the one-time token for {} isn't one OpenBao gives out",
                    names(wrap)
                ),
            ));
        }
    }

    let late: Vec<&SecretWrap> = refs
        .wraps
        .iter()
        .filter(|w| w.expires_at.is_some_and(|t| now >= t + CLOCK_MARGIN_SECS))
        .collect();
    if !late.is_empty() {
        let names = late.iter().map(|w| names(w)).collect::<Vec<_>>().join(", ");
        return Err(ran_out(&names));
    }
    Ok(())
}

/// Unwraps the tokens one by one and returns the settings they fill.
/// Nothing is returned unless all of them resolve: values already fetched
/// are dropped when a later token fails. `now` gives the time in Unix
/// seconds, and is asked again for each answer, since a few slow calls
/// can outlast a token.
pub async fn resolve(
    refs: &SecretRefs,
    now: impl Fn() -> i64,
) -> Result<BTreeMap<String, String>, Unresolved> {
    resolve_with(daemon_http::Trust::WebPki, refs, now).await
}

/// [`resolve`] with the certificates to trust given, so it can be tried
/// against a local server. Only WebPki trust is ever used outside tests.
async fn resolve_with(
    trust: daemon_http::Trust,
    refs: &SecretRefs,
    now: impl Fn() -> i64,
) -> Result<BTreeMap<String, String>, Unresolved> {
    check(refs, &BTreeMap::new(), now())?;
    let host = host(&refs.address).unwrap_or_default();
    let client = daemon_http::Client::new(trust, "serverosd (secrets)")
        .with_timeout(TIMEOUT)
        .with_max_body(MAX_BODY);
    let url = format!("https://{host}/v1/sys/wrapping/unwrap");
    let namespace = refs.namespace.as_deref().filter(|n| !n.is_empty());

    let mut resolved = BTreeMap::new();
    for wrap in &refs.wraps {
        let mut headers = vec![("X-Vault-Token", wrap.token.0.as_str())];
        if let Some(namespace) = namespace {
            headers.push(("X-Vault-Namespace", namespace));
        }
        let response = client
            .post_json_with_headers(&url, &headers, &serde_json::json!({}))
            .await
            .map_err(|e| {
                Failure::new(
                    PHASE,
                    format!(
                        "OpenBao at {host} couldn't be asked for {}: {}",
                        names(wrap),
                        quote(&e.to_string())
                    ),
                )
                .with_next_step("Check this machine can reach it over https, then deploy again.")
            })?;
        resolved.extend(read(
            host,
            refs.kv,
            wrap,
            response.status,
            &response.body,
            now(),
        )?);
    }
    Ok(resolved)
}

/// What one unwrap answered, as the settings it fills. Messages name the
/// settings and keys, and at most a short, cleaned-up quote of OpenBao's
/// error, never anything from a secret.
pub fn read(
    host: &str,
    kv: u8,
    wrap: &SecretWrap,
    status: u16,
    body: &[u8],
    now: i64,
) -> Result<BTreeMap<String, String>, Unresolved> {
    let names = names(wrap);
    if (300..400).contains(&status) {
        return Err(Failure::new(
            PHASE,
            format!(
                "OpenBao at {host} answered {names} with a redirect (HTTP {status}), as a standby node of a cluster does. Redirects aren't followed, so the token wasn't sent anywhere else"
            ),
        )
        .with_next_step(
            "Give the panel the address of the active node, or of a load balancer that sends requests to it, then deploy again.",
        )
        .into());
    }
    if matches!(status, 400 | 403 | 404) {
        // OpenBao says the same for a token that was used, ran out or
        // never existed. The expiry the panel sent tells the first two
        // apart, but only when it is OpenBao saying it.
        let not_valid = status == 400
            && first_error(body).is_some_and(|e| e.to_ascii_lowercase().contains(NOT_VALID));
        return Err(match wrap.expires_at {
            Some(t) if not_valid && now + CLOCK_MARGIN_SECS < t => Unresolved {
                failure: Failure::new(
                    PHASE,
                    format!(
                        "OpenBao at {host} turned down the one-time token for {names} before it ran out: something else unwrapped it first"
                    ),
                )
                .with_next_step(
                    "Look in OpenBao's audit log for who unwrapped it, then deploy again.",
                ),
                used: wrap.env.keys().cloned().collect(),
            },
            Some(t) if not_valid && now >= t => ran_out(&names).into(),
            _ => Failure::new(
                PHASE,
                format!(
                    "OpenBao at {host} no longer has the one-time token for {names}: it was used already or it ran out"
                ),
            )
            .with_next_step(
                "Deploy again. If it happens every time, something else is using the token first.",
            )
            .into(),
        });
    }
    if !(200..300).contains(&status) {
        let said = said(body, &wrap.token.0)
            .map(|s| format!(": {s}"))
            .unwrap_or_default();
        return Err(Failure::new(
            PHASE,
            format!("OpenBao at {host} answered HTTP {status} for {names}{said}"),
        )
        .into());
    }
    let not_a_secret = || {
        Failure::new(
            PHASE,
            format!("OpenBao at {host} answered for {names}, but not with a secret"),
        )
    };
    let answer: Value = serde_json::from_slice(body).map_err(|_| not_a_secret())?;
    let data = match kv {
        2 => answer.get("data").and_then(|d| d.get("data")),
        _ => answer.get("data"),
    };
    let keys = data.and_then(Value::as_object).ok_or_else(not_a_secret)?;

    let mut out = BTreeMap::new();
    for (setting, key) in &wrap.env {
        let value = match keys.get(key) {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Number(n)) => n.to_string(),
            Some(Value::Bool(b)) => b.to_string(),
            Some(Value::Null) | None => {
                return Err(Failure::new(
                    PHASE,
                    format!("the secret for {setting} has no key {key}"),
                )
                .with_next_step("Add the key in OpenBao, or fix the setting's reference.")
                .into())
            }
            Some(_) => {
                return Err(Failure::new(
                    PHASE,
                    format!("{key} in the secret for {setting} isn't a single value"),
                )
                .into())
            }
        };
        out.insert(setting.clone(), value);
    }
    Ok(out)
}

fn ran_out(names: &str) -> Failure {
    Failure::new(
        PHASE,
        format!(
            "the one-time OpenBao token for {names} ran out before it could be used, so the deploy waited too long to start. Deploy again to get fresh ones"
        ),
    )
    .with_next_step("Deploy again. If it happens every time, the machine is busy for longer than the panel's token lasts.")
}

fn names(wrap: &SecretWrap) -> String {
    wrap.env.keys().cloned().collect::<Vec<_>>().join(", ")
}

/// What a token can be: OpenBao's tokens are letters, digits, dots,
/// dashes and underscores. Anything else (a line break above all) would
/// end up in a request header.
fn valid_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 1024
        && token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// A namespace is a path of names, like `team-a/apps`.
fn valid_namespace(namespace: &str) -> bool {
    namespace.len() <= 256
        && namespace
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'))
}

/// A key in a secret, as it's named in messages and actions.log. Keys
/// often have dashes and dots (`api-key`), so this is wider than a
/// setting's name, but still nothing that can break a line.
fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 128
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// The first of the `errors` OpenBao answered with, as it said it.
fn first_error(body: &[u8]) -> Option<String> {
    let answer: Value = serde_json::from_slice(body).ok()?;
    Some(
        answer
            .get("errors")?
            .as_array()?
            .first()?
            .as_str()?
            .to_string(),
    )
}

/// OpenBao's first error, when it gave one, as a short quote with the
/// token taken out.
fn said(body: &[u8], token: &str) -> Option<String> {
    let first = first_error(body)?;
    let first = if token.is_empty() {
        first.to_string()
    } else {
        first.replace(token, "[redacted]")
    };
    Some(quote(&first)).filter(|s| !s.is_empty())
}

/// Text from elsewhere, made safe to repeat: on one line, and cut short.
fn quote(text: &str) -> String {
    let flat: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let flat = flat.trim();
    match flat.char_indices().nth(QUOTE_MAX) {
        Some((cut, _)) => format!("{}…", &flat[..cut]),
        None => flat.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use daemon_protocol::WrapToken;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const NOW: i64 = 1_800_000_000;

    fn wrap(pairs: &[(&str, &str)]) -> SecretWrap {
        SecretWrap {
            token: WrapToken("hvs.wrapping-token".into()),
            expires_at: Some(NOW + 300),
            env: pairs
                .iter()
                .map(|(setting, key)| (setting.to_string(), key.to_string()))
                .collect(),
        }
    }

    fn refs(address: &str, wraps: Vec<SecretWrap>) -> SecretRefs {
        SecretRefs {
            address: address.into(),
            namespace: None,
            kv: 2,
            wraps,
        }
    }

    fn read_now(
        wrap: &SecretWrap,
        status: u16,
        body: &[u8],
    ) -> Result<BTreeMap<String, String>, Unresolved> {
        read("bao.example.com", 2, wrap, status, body, NOW)
    }

    #[test]
    fn only_a_plain_https_address_is_called() {
        assert_eq!(
            host("https://bao.example.com:8200"),
            Some("bao.example.com:8200")
        );
        assert_eq!(host("https://bao.example.com/"), Some("bao.example.com"));
        assert_eq!(host("https://10.0.0.7:8200"), Some("10.0.0.7:8200"));
        for bad in [
            "http://bao.example.com:8200",
            "https://",
            "https://bao.example.com/v1",
            "https://user:pw@bao.example.com",
            "https://bao.example.com?x=1",
            "https://bao.example.com#x",
            "bao.example.com",
        ] {
            assert_eq!(host(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_version_2_secret_fills_the_settings_by_key() {
        let body = br#"{"data":{"data":{"DB_PASSWORD":"s3cr3t-value","port":5432,"tls":true},"metadata":{"version":3}}}"#;
        let got = read_now(
            &wrap(&[
                ("DB_PASSWORD", "DB_PASSWORD"),
                ("DB_PORT", "port"),
                ("DB_TLS", "tls"),
            ]),
            200,
            body,
        )
        .unwrap();
        assert_eq!(got["DB_PASSWORD"], "s3cr3t-value");
        assert_eq!(got["DB_PORT"], "5432");
        assert_eq!(got["DB_TLS"], "true");
        assert_eq!(got.len(), 3);
    }

    #[test]
    fn a_version_1_secret_keeps_its_keys_one_level_up() {
        let body = br#"{"data":{"API_KEY":"k-123456"}}"#;
        let got = read(
            "bao.example.com",
            1,
            &wrap(&[("API_KEY", "API_KEY")]),
            200,
            body,
            NOW,
        )
        .unwrap();
        assert_eq!(got["API_KEY"], "k-123456");
        // Read as version 2, the same answer isn't a secret.
        assert!(read_now(&wrap(&[("API_KEY", "API_KEY")]), 200, body).is_err());
    }

    #[test]
    fn failures_name_settings_and_keys_but_never_a_value() {
        let body =
            br#"{"data":{"data":{"DB_PASSWORD":"s3cr3t-value","nested":{"a":"inner-value"}}}}"#;
        let missing = read_now(&wrap(&[("API_KEY", "stripe")]), 200, body)
            .unwrap_err()
            .failure;
        assert_eq!(missing.phase, "env");
        assert_eq!(missing.message, "the secret for API_KEY has no key stripe");

        let nested = read_now(&wrap(&[("X", "nested")]), 200, body)
            .unwrap_err()
            .failure;
        assert_eq!(
            nested.message,
            "nested in the secret for X isn't a single value"
        );

        let junk = read_now(&wrap(&[("X", "y")]), 200, b"<html>s3cr3t-value</html>")
            .unwrap_err()
            .failure;
        // An error that repeats the token has it taken out.
        let echoed = read_now(
            &wrap(&[("X", "y")]),
            500,
            br#"{"errors":["bad token hvs.wrapping-token near s3cr3t"]}"#,
        )
        .unwrap_err()
        .failure;
        assert_eq!(
            echoed.message,
            "OpenBao at bao.example.com answered HTTP 500 for X: bad token [redacted] near s3cr3t"
        );
        for failure in [&missing, &nested, &junk, &echoed] {
            let said = format!("{failure:?}");
            assert!(
                !said.contains("s3cr3t-value") && !said.contains("inner-value"),
                "{said}"
            );
            assert!(!said.contains("hvs.wrapping-token"), "{said}");
        }
    }

    #[test]
    fn a_used_token_is_told_apart_from_one_that_ran_out() {
        let body = br#"{"errors":["wrapping token is not valid or does not exist"]}"#;
        {
            let status = 400;
            // Turned down well before its expiry: someone else used it.
            let used = read_now(&wrap(&[("A", "a"), ("B", "b")]), status, body).unwrap_err();
            assert_eq!(used.used, ["A", "B"]);
            assert_eq!(used.failure.phase, "env");
            assert_eq!(
                used.failure.message,
                "OpenBao at bao.example.com turned down the one-time token for A, B before it ran out: something else unwrapped it first"
            );

            // Turned down after it: it ran out, and that is no event.
            let mut late = wrap(&[("A", "a")]);
            late.expires_at = Some(NOW - 1);
            let gone = read_now(&late, status, body).unwrap_err();
            assert!(gone.used.is_empty());
            assert!(gone
                .failure
                .message
                .contains("ran out before it could be used"));
            assert!(gone.failure.message.contains("Deploy again"));

            // Too close to call with clocks apart, or no expiry sent.
            let mut close = wrap(&[("A", "a")]);
            close.expires_at = Some(NOW + 5);
            let mut unknown = wrap(&[("A", "a")]);
            unknown.expires_at = None;
            for wrap in [close, unknown] {
                let either = read_now(&wrap, status, body).unwrap_err();
                assert!(either.used.is_empty());
                assert_eq!(
                    either.failure.message,
                    "OpenBao at bao.example.com no longer has the one-time token for A: it was used already or it ran out"
                );
            }
        }
    }

    #[test]
    fn only_openbao_s_own_refusal_counts_as_used() {
        // A proxy's 403 or 404, a revoked token, or a 400 for something
        // else, well before the expiry and after it: never an event, and
        // never a claim that someone else used the token.
        let not_valid = br#"{"errors":["wrapping token is not valid or does not exist"]}"#;
        let answers: [(u16, &[u8]); 5] = [
            (403, not_valid),
            (404, not_valid),
            (403, br#"{"errors":["permission denied"]}"#),
            (404, b"<html>Not Found</html>"),
            (400, br#"{"errors":["missing client token"]}"#),
        ];
        for (status, body) in answers {
            for expires_at in [Some(NOW + 300), Some(NOW - 1)] {
                let mut w = wrap(&[("A", "a")]);
                w.expires_at = expires_at;
                let refused = read_now(&w, status, body).unwrap_err();
                assert!(refused.used.is_empty(), "{status} {expires_at:?}");
                assert_eq!(
                    refused.failure.message,
                    "OpenBao at bao.example.com no longer has the one-time token for A: it was used already or it ran out",
                    "{status}"
                );
            }
        }
    }

    #[test]
    fn other_statuses_are_named_and_a_redirect_is_refused() {
        for status in [401, 405, 429, 500, 502, 503] {
            let failure = read_now(&wrap(&[("A", "a")]), status, b"{}")
                .unwrap_err()
                .failure;
            assert_eq!(
                failure.message,
                format!("OpenBao at bao.example.com answered HTTP {status} for A")
            );
        }
        let sealed = read_now(
            &wrap(&[("A", "a")]),
            503,
            format!(
                r#"{{"errors":["Vault is sealed\r\nX-Evil: 1 {}"]}}"#,
                "x".repeat(400)
            )
            .as_bytes(),
        )
        .unwrap_err()
        .failure;
        assert!(sealed.message.starts_with(
            "OpenBao at bao.example.com answered HTTP 503 for A: Vault is sealed  X-Evil: 1 xxx"
        ));
        assert!(!sealed.message.contains('\n') && !sealed.message.contains('\r'));
        assert!(sealed.message.ends_with('…'));
        assert!(sealed.message.len() < 300);

        for status in [301, 302, 307, 308] {
            let failure = read_now(&wrap(&[("A", "a")]), status, b"").unwrap_err();
            assert!(failure.used.is_empty());
            assert!(
                failure.failure.message.contains("standby node")
                    && failure
                        .failure
                        .message
                        .contains("Redirects aren't followed"),
                "{}",
                failure.failure.message
            );
        }
    }

    #[test]
    fn nothing_unsafe_or_doubled_gets_as_far_as_a_call() {
        let env = BTreeMap::from([("APP_ENV".to_string(), "production".to_string())]);
        let fine = refs(
            "https://bao.example.com",
            vec![wrap(&[("DB_PASSWORD", "password")])],
        );
        assert!(check(&fine, &env, NOW).is_ok());

        let refused = |r: &SecretRefs| check(r, &env, NOW).unwrap_err().message;

        // A token or namespace that would put a line into a header.
        for token in ["hvs.a\r\nX-Evil: 1", "hvs a", "", "hvs.a\n"] {
            let mut bad = wrap(&[("DB_PASSWORD", "password")]);
            bad.token = WrapToken(token.into());
            assert_eq!(
                refused(&refs("https://bao.example.com", vec![bad])),
                "the one-time token for DB_PASSWORD isn't one OpenBao gives out",
                "{token:?}"
            );
        }
        for namespace in ["team-a\r\nX-Evil: 1", "team a", "team-a\n"] {
            let mut bad = fine.clone();
            bad.namespace = Some(namespace.into());
            assert!(refused(&bad).contains("namespace"), "{namespace:?}");
        }
        let mut nested = fine.clone();
        nested.namespace = Some("team-a/apps_1.x".into());
        assert!(check(&nested, &env, NOW).is_ok());

        // Names that aren't settings, and keys with a line break.
        let bad_name = refs(
            "https://bao.example.com",
            vec![wrap(&[("DB-PASSWORD\nX", "password")])],
        );
        assert_eq!(
            refused(&bad_name),
            "DB-PASSWORD X isn't a setting name: use letters, digits and underscores"
        );
        let bad_key = refs(
            "https://bao.example.com",
            vec![wrap(&[("A", "pass\nword")])],
        );
        assert!(refused(&bad_key).starts_with("the key A is read from"));
        let dashed = refs(
            "https://bao.example.com",
            vec![wrap(&[("A", "api-key.v2")])],
        );
        assert!(check(&dashed, &env, NOW).is_ok());

        // A setting filled twice.
        let twice = refs(
            "https://bao.example.com",
            vec![wrap(&[("A", "a")]), wrap(&[("A", "b")])],
        );
        assert_eq!(
            refused(&twice),
            "A is filled from more than one OpenBao secret"
        );
        let clash = refs("https://bao.example.com", vec![wrap(&[("APP_ENV", "env")])]);
        assert_eq!(
            refused(&clash),
            "APP_ENV is both a plain setting and one from OpenBao"
        );

        // Not https, or a version it doesn't read.
        assert!(refused(&refs("http://bao.example.com", vec![])).contains("plain https"));
        let mut kv3 = fine.clone();
        kv3.kv = 3;
        assert!(refused(&kv3).contains("key-value version 3"));
    }

    #[test]
    fn a_job_that_waited_past_its_tokens_fails_in_env_and_says_to_deploy_again() {
        let mut late = wrap(&[("B", "b")]);
        late.expires_at = Some(NOW);
        let r = refs("https://bao.example.com", vec![wrap(&[("A", "a")]), late]);
        // Within the clocks' margin past it, OpenBao is left to decide.
        assert!(check(&r, &BTreeMap::new(), NOW + 29).is_ok());
        let failure = check(&r, &BTreeMap::new(), NOW + 30).unwrap_err();
        assert_eq!(failure.phase, "env");
        assert_eq!(
            failure.message,
            "the one-time OpenBao token for B ran out before it could be used, so the deploy waited too long to start. Deploy again to get fresh ones"
        );
    }

    #[test]
    fn settings_are_listed_once_in_order() {
        let r = refs(
            "https://bao.example.com",
            vec![wrap(&[("B", "b"), ("A", "a")]), wrap(&[("C", "c")])],
        );
        assert_eq!(settings(&r), ["A", "B", "C"]);
    }

    /// A local https server standing in for OpenBao: it answers each
    /// request with the next of `answers` (status, extra headers, body),
    /// and keeps every request it got.
    struct Bao {
        address: String,
        trust: daemon_http::Trust,
        requests: Arc<Mutex<Vec<String>>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for Bao {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl Bao {
        fn requests(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }
    }

    async fn bao(answers: Vec<(u16, String, Vec<u8>)>) -> Bao {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let server = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests: Arc<Mutex<Vec<String>>> = Arc::default();
        let kept = Arc::clone(&requests);

        let task = tokio::spawn(async move {
            let mut answers = answers.into_iter();
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    continue;
                };
                let mut raw = Vec::new();
                let mut chunk = [0u8; 16 * 1024];
                let head_end = loop {
                    match tls.read(&mut chunk).await {
                        Ok(0) | Err(_) => break None,
                        Ok(n) => raw.extend_from_slice(&chunk[..n]),
                    }
                    if let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break Some(i + 4);
                    }
                };
                let Some(head_end) = head_end else { continue };
                let head = String::from_utf8_lossy(&raw[..head_end]).to_string();
                let len: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("Content-Length: "))
                    .and_then(|l| l.trim().parse().ok())
                    .unwrap_or(0);
                while raw.len() < head_end + len {
                    match tls.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => raw.extend_from_slice(&chunk[..n]),
                    }
                }
                kept.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&raw).to_string());
                let (status, headers, body) =
                    answers
                        .next()
                        .unwrap_or((500, String::new(), b"{}".to_vec()));
                let mut response = format!(
                    "HTTP/1.1 {status} Answer\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n",
                    body.len()
                )
                .into_bytes();
                response.extend_from_slice(&body);
                let _ = tls.write_all(&response).await;
                let _ = tls.shutdown().await;
            }
        });

        Bao {
            address: format!("https://localhost:{port}"),
            trust: daemon_http::Trust::pinned_pem(cert.pem().as_bytes()).unwrap(),
            requests,
            task,
        }
    }

    fn secret(pairs: &[(&str, &str)]) -> Vec<u8> {
        let data: serde_json::Map<String, Value> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), Value::String(v.to_string())))
            .collect();
        serde_json::to_vec(&serde_json::json!({"data": {"data": data}})).unwrap()
    }

    fn token(wrap: SecretWrap, token: &str) -> SecretWrap {
        SecretWrap {
            token: WrapToken(token.into()),
            ..wrap
        }
    }

    #[tokio::test]
    async fn unwraps_each_token_once_on_the_one_route() {
        let server = bao(vec![
            (200, String::new(), secret(&[("password", "s3cr3t-db")])),
            (200, String::new(), secret(&[("stripe_key", "sk-live-123")])),
        ])
        .await;
        let mut r = refs(
            &server.address,
            vec![
                token(wrap(&[("DB_PASSWORD", "password")]), "hvs.one"),
                token(wrap(&[("API_KEY", "stripe_key")]), "hvs.two"),
            ],
        );
        r.namespace = Some("team-a".into());

        let got = resolve_with(server.trust.clone(), &r, || NOW)
            .await
            .unwrap();
        assert_eq!(got["DB_PASSWORD"], "s3cr3t-db");
        assert_eq!(got["API_KEY"], "sk-live-123");

        let requests = server.requests();
        assert_eq!(requests.len(), 2);
        for (request, token) in requests.iter().zip(["hvs.one", "hvs.two"]) {
            assert!(
                request.starts_with("POST /v1/sys/wrapping/unwrap HTTP/1.1\r\n"),
                "{request}"
            );
            assert!(request.contains(&format!("X-Vault-Token: {token}\r\n")));
            assert!(request.contains("X-Vault-Namespace: team-a\r\n"));
        }
    }

    #[tokio::test]
    async fn a_standby_s_redirect_is_not_followed() {
        let active = bao(vec![(200, String::new(), secret(&[("a", "s3cr3t-a")]))]).await;
        let standby = bao(vec![(
            307,
            format!("Location: {}/v1/sys/wrapping/unwrap\r\n", active.address),
            Vec::new(),
        )])
        .await;
        let r = refs(&standby.address, vec![wrap(&[("A", "a")])]);

        let failure = resolve_with(standby.trust.clone(), &r, || NOW)
            .await
            .unwrap_err()
            .failure;
        assert_eq!(failure.phase, "env");
        assert!(failure.message.contains("HTTP 307"), "{}", failure.message);
        assert!(
            failure.message.contains("standby node"),
            "{}",
            failure.message
        );
        assert_eq!(standby.requests().len(), 1);
        assert!(
            active.requests().is_empty(),
            "the token went to the redirect"
        );
    }

    #[tokio::test]
    async fn a_400_is_used_before_the_expiry_and_ran_out_after_it() {
        let refused = br#"{"errors":["wrapping token is not valid or does not exist"]}"#.to_vec();
        let server = bao(vec![(400, String::new(), refused.clone())]).await;
        let r = refs(&server.address, vec![wrap(&[("A", "a")])]);
        let used = resolve_with(server.trust.clone(), &r, || NOW)
            .await
            .unwrap_err();
        assert_eq!(used.used, ["A"]);
        assert!(used
            .failure
            .message
            .contains("something else unwrapped it first"));

        // Past the expiry before the deploy even started: OpenBao isn't
        // asked at all.
        let server = bao(vec![(400, String::new(), refused)]).await;
        let mut late = wrap(&[("A", "a")]);
        late.expires_at = Some(NOW - 60);
        let r = refs(&server.address, vec![late]);
        let gone = resolve_with(server.trust.clone(), &r, || NOW)
            .await
            .unwrap_err();
        assert!(gone.used.is_empty());
        assert_eq!(gone.failure.phase, "env");
        assert!(gone.failure.message.contains("Deploy again"));
        assert!(server.requests().is_empty());
    }

    #[tokio::test]
    async fn the_clock_is_read_again_for_each_answer() {
        // Both tokens run out at NOW + 300. The first answer comes quickly;
        // by the time the second does, the clock has passed that, so its
        // refusal means it ran out, not that someone else used it.
        let not_valid = br#"{"errors":["wrapping token is not valid or does not exist"]}"#.to_vec();
        let server = bao(vec![
            (200, String::new(), secret(&[("a", "s3cr3t-a")])),
            (400, String::new(), not_valid),
        ])
        .await;
        let r = refs(
            &server.address,
            vec![wrap(&[("A", "a")]), token(wrap(&[("B", "b")]), "hvs.two")],
        );
        let times = Mutex::new(std::collections::VecDeque::from([NOW, NOW + 10, NOW + 400]));
        let clock = || {
            times
                .lock()
                .unwrap()
                .pop_front()
                .expect("asked the time too often")
        };

        let gone = resolve_with(server.trust.clone(), &r, clock)
            .await
            .unwrap_err();
        assert!(
            gone.used.is_empty(),
            "labelled used: {}",
            gone.failure.message
        );
        assert!(gone
            .failure
            .message
            .contains("the one-time OpenBao token for B ran out"));
        assert!(
            times.lock().unwrap().is_empty(),
            "the clock was read once per answer"
        );
        assert_eq!(server.requests().len(), 2);
    }

    #[tokio::test]
    async fn nothing_is_returned_when_one_token_fails() {
        let server = bao(vec![
            (200, String::new(), secret(&[("a", "s3cr3t-first")])),
            (
                503,
                String::new(),
                br#"{"errors":["Vault is sealed"]}"#.to_vec(),
            ),
        ])
        .await;
        let r = refs(
            &server.address,
            vec![wrap(&[("A", "a")]), token(wrap(&[("B", "b")]), "hvs.two")],
        );
        let failure = resolve_with(server.trust.clone(), &r, || NOW)
            .await
            .unwrap_err()
            .failure;
        assert_eq!(
            failure.message,
            format!(
                "OpenBao at {} answered HTTP 503 for B: Vault is sealed",
                server.address.trim_start_matches("https://")
            )
        );
        assert!(!format!("{failure:?}").contains("s3cr3t-first"));
        assert_eq!(server.requests().len(), 2);
    }

    #[tokio::test]
    async fn a_big_answer_is_cut_off() {
        let huge = format!(
            r#"{{"data":{{"data":{{"a":"{}"}}}}}}"#,
            "x".repeat(2 * MAX_BODY)
        );
        let server = bao(vec![(200, String::new(), huge.into_bytes())]).await;
        let r = refs(&server.address, vec![wrap(&[("A", "a")])]);
        let failure = resolve_with(server.trust.clone(), &r, || NOW)
            .await
            .unwrap_err()
            .failure;
        assert!(
            failure.message.contains("couldn't be asked for A"),
            "{}",
            failure.message
        );
        assert!(
            failure.message.contains("exceeded 1048576 bytes"),
            "{}",
            failure.message
        );
    }
}
