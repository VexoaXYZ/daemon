//! A deploy's secret settings, fetched from the workspace's OpenBao.
//!
//! The panel never reads these values. It asks OpenBao to wrap each secret
//! it would have read, which gives it a single-use token instead, and sends
//! the tokens with the deploy, each with the path it was made for. OpenBao
//! is asked first where each token was made (`POST /v1/sys/wrapping/lookup`,
//! which doesn't use the token up), and a token made anywhere else, or one
//! OpenBao doesn't say that of, is refused. Then each token is unwrapped
//! once (`POST /v1/sys/wrapping/unwrap`), the named keys are picked out,
//! and the values join the deploy's settings. Those two routes on the
//! address the panel named are the only things this calls, and a redirect
//! is never followed: the token goes nowhere else.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use daemon_jobs::Failure;
use daemon_protocol::{SecretRefs, SecretWrap};
use serde_json::Value;

/// The values become the deploy's settings, so fetching them is part of
/// that phase.
const PHASE: &str = "env";

/// One unwrap answers with one small secret. The client's defaults (30
/// seconds, 256 MiB) are sized for downloads. The cap is on the body once
/// its framing is taken off.
pub const TIMEOUT: Duration = Duration::from_secs(15);
pub const MAX_BODY: usize = 1024 * 1024;

/// How far this machine's clock and OpenBao's may be apart: a token turned
/// down sooner than this before its expiry was used by someone else, and
/// one this long past it by this machine's clock is looked up before it is
/// unwrapped, so OpenBao's clock settles it. Clocks further apart than
/// this, by the `Date` OpenBao answered with, are named in the message.
const CLOCK_MARGIN_SECS: i64 = 30;

/// How to check this machine's clock, for messages that may be down to it.
const CHECK_CLOCK: &str =
    "check it with `timedatectl status`, which should say \"System clock synchronized: yes\"";

/// What OpenBao answers (HTTP 400) for a wrapping token it no longer has,
/// whether it was used or ran out. Anything else turned down (a proxy's
/// 403 or 404, a revoked token) says nothing about who used it.
const NOT_VALID: &str = "wrapping token is not valid or does not exist";

/// The most of OpenBao's own words, or of a connection error, repeated in
/// a message.
const QUOTE_MAX: usize = 160;

/// Where a token made by `sys/wrapping/wrap` says it was made. That route
/// wraps whatever it is given, so such a token holds what its maker chose,
/// not a secret OpenBao read.
const WRAP_ROUTE: &str = "sys/wrapping/wrap";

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
/// actions.log: a plain https address, at least one token and each filling
/// a setting, a namespace and tokens that can't
/// carry anything into a request header, the path each token was made for,
/// setting names a container takes, and no setting filled twice (by two
/// secrets, or by a secret and `env`). A token that looks run out isn't refused here: this machine's clock may
/// be ahead, so [`resolve`] asks OpenBao.
pub fn check(refs: &SecretRefs, env: &BTreeMap<String, String>) -> Result<(), Failure> {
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
    // The panel leaves `secrets` out when a deploy has none, and gives each
    // token at least one setting: anything else is a message gone wrong.
    if refs.wraps.is_empty() || refs.wraps.iter().any(|w| w.env.is_empty()) {
        return Err(Failure::new(
            PHASE,
            "this deploy's OpenBao secrets include no one-time token, or a token that fills no setting",
        )
        .with_next_step("Update the panel, then deploy again."));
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
                    "the one-time token for {} can't be sent: this daemon only sends tokens of up to 1024 letters, digits, dots, dashes and underscores",
                    names(wrap)
                ),
            ));
        }
        let Some(path) = &wrap.path else {
            return Err(Failure::new(
                PHASE,
                format!(
                    "the panel didn't say which OpenBao path the one-time token for {} was made for, so it isn't unwrapped",
                    names(wrap)
                ),
            )
            .with_next_step("Update the panel, then deploy again."));
        };
        if !valid_path(path) {
            return Err(Failure::new(
                PHASE,
                format!(
                    "the path the one-time token for {} was made for isn't an OpenBao API path",
                    names(wrap)
                ),
            ));
        }
        if wrap_route(path) {
            return Err(Failure::new(
                PHASE,
                format!(
                    "the one-time token for {} is said to be made with {WRAP_ROUTE}, which wraps whatever it is given: only a token made by reading a secret is unwrapped",
                    names(wrap)
                ),
            ));
        }
    }
    Ok(())
}

/// Whether a token looks run out by this machine's clock, allowing for the
/// clocks being apart. Such a token is looked up first, which doesn't use
/// it up, and OpenBao's answer and `Date` settle it.
fn looks_run_out(wrap: &SecretWrap, now: i64) -> bool {
    // `expires_at` is the panel's number, so it may be anything.
    wrap.expires_at
        .is_some_and(|t| now >= t.saturating_add(CLOCK_MARGIN_SECS))
}

/// Checks where each token was made, then unwraps the tokens one by one
/// and returns the settings they fill. Every token is looked up before any
/// is unwrapped, so one made elsewhere or run out stops the deploy with
/// none of them used up. Nothing is returned unless all of
/// them resolve: values already fetched are dropped when a later token
/// fails. `now` gives the time in Unix seconds, and is asked again for
/// each answer, since a few slow calls can outlast a token.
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
    check(refs, &BTreeMap::new())?;
    let started = now();
    let host = host(&refs.address).unwrap_or_default();
    let client = daemon_http::Client::new(trust, "serverosd (secrets)")
        .with_timeout(TIMEOUT)
        .with_max_body(MAX_BODY);
    let url = format!("https://{host}/v1/sys/wrapping/unwrap");
    let lookup_url = format!("https://{host}/v1/sys/wrapping/lookup");
    let namespace = refs.namespace.as_deref().filter(|n| !n.is_empty());

    // An OpenBao Proxy with `require_request_header` turns down requests
    // without `X-Vault-Request`. The token goes in the lookup's body:
    // looking it up needs no sign-in, and doesn't use it up.
    let mut lookup_headers = vec![("X-Vault-Request", "true")];
    if let Some(namespace) = namespace {
        lookup_headers.push(("X-Vault-Namespace", namespace));
    }
    for wrap in &refs.wraps {
        // This machine's clock may be ahead, so a token that looks run out
        // by it is asked about rather than refused.
        let late = looks_run_out(wrap, started);
        let response = match client
            .post_json_with_headers(
                &lookup_url,
                &lookup_headers,
                &serde_json::json!({ "token": wrap.token.0 }),
            )
            .await
        {
            Ok(response) => response,
            Err(e) if late => {
                return Err(unsettled(host, wrap, &quote(&e.to_string())).into());
            }
            Err(e) => {
                return Err(Failure::new(
                    PHASE,
                    format!(
                        "OpenBao at {host} couldn't be asked where the one-time token for {} was made: {}",
                        names(wrap),
                        quote(&e.to_string())
                    ),
                )
                .with_next_step("Check this machine can reach it over https, then deploy again.")
                .into());
            }
        };
        let clocks = Clocks {
            machine: now(),
            openbao: response.date.as_deref().and_then(http_date),
        };
        looked_up(host, wrap, late, response.status, &response.body, clocks)?;
    }

    let mut resolved = BTreeMap::new();
    for wrap in &refs.wraps {
        let mut headers = vec![
            ("X-Vault-Token", wrap.token.0.as_str()),
            ("X-Vault-Request", "true"),
        ];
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
        let clocks = Clocks {
            machine: now(),
            openbao: response.date.as_deref().and_then(http_date),
        };
        resolved.extend(read(
            host,
            refs.kv,
            wrap,
            response.status,
            &response.body,
            clocks,
        )?);
    }
    Ok(resolved)
}

/// When an answer came, in Unix seconds: by this machine's clock, and by
/// OpenBao's when it sent a `Date` with the answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Clocks {
    pub machine: i64,
    pub openbao: Option<i64>,
}

impl Clocks {
    /// The time to hold `expires_at` against. The panel made that from
    /// OpenBao's clock, so OpenBao's `Date` is the one to go by when it
    /// sent one, whatever this machine's clock says.
    fn now(&self) -> i64 {
        self.openbao.unwrap_or(self.machine)
    }

    /// How many seconds this machine's clock is ahead of OpenBao's
    /// (behind, when negative), when they are further apart than the
    /// margin.
    fn skew(&self) -> Option<i64> {
        let skew = self.machine - self.openbao?;
        (skew.abs() > CLOCK_MARGIN_SECS).then_some(skew)
    }

    /// A sentence naming the clocks being apart, to end a message with,
    /// or nothing when they aren't.
    fn note(&self) -> String {
        match self.skew() {
            Some(skew) => format!(
                ". This machine's clock is {} seconds {} OpenBao's: {CHECK_CLOCK}",
                skew.abs(),
                if skew > 0 { "ahead of" } else { "behind" }
            ),
            None => String::new(),
        }
    }
}

/// An HTTP `Date` (`Tue, 08 Dec 2026 10:00:00 GMT`) in Unix seconds, or
/// `None` for anything else.
fn http_date(value: &str) -> Option<i64> {
    let format = time::macros::format_description!(
        "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
    );
    time::PrimitiveDateTime::parse(value.trim(), &format)
        .ok()
        .map(|t| t.assume_utc().unix_timestamp())
}

/// What a lookup answered: nothing when it is a 2xx whose
/// `data.creation_path` is exactly the token's `path`, and the reason to
/// stop otherwise. A token OpenBao doesn't say that of, or one made by
/// `sys/wrapping/wrap`, isn't unwrapped. `late` is a token that looks run
/// out by this machine's clock: one OpenBao couldn't settle is refused.
pub fn looked_up(
    host: &str,
    wrap: &SecretWrap,
    late: bool,
    status: u16,
    body: &[u8],
    clocks: Clocks,
) -> Result<(), Unresolved> {
    // Looking up needs no sign-in, so a 403 or 404 isn't OpenBao turning
    // the token down (a proxy that only lets unwrap through, say): it is
    // named as it is.
    if !matches!(status, 403 | 404) {
        if let Some(refused) = refused(host, wrap, status, body, clocks) {
            return Err(refused);
        }
    }
    let names = names(wrap);
    if !(200..300).contains(&status) {
        let said = said(body, &wrap.token.0)
            .map(|s| format!(": {s}"))
            .unwrap_or_default();
        if late {
            return Err(unsettled(host, wrap, &format!("it answered HTTP {status}{said}")).into());
        }
        return Err(Failure::new(
            PHASE,
            format!(
                "OpenBao at {host} answered HTTP {status} when asked where the one-time token for {names} was made{said}{}",
                clocks.note()
            ),
        )
        .into());
    }
    let made_at = serde_json::from_slice::<Value>(body).ok().and_then(|a| {
        a.get("data")?
            .get("creation_path")?
            .as_str()
            .map(str::to_string)
    });
    let Some(made_at) = made_at.filter(|p| !p.is_empty()) else {
        return Err(Failure::new(
            PHASE,
            format!(
                "OpenBao at {host} didn't say where the one-time token for {names} was made, so it wasn't unwrapped"
            ),
        )
        .into());
    };
    let made_elsewhere = |why: String| -> Unresolved {
        Failure::new(PHASE, why)
            .with_next_step(
                "Look in OpenBao's audit log for who made the token, then deploy again.",
            )
            .into()
    };
    if wrap_route(&made_at) {
        return Err(made_elsewhere(format!(
            "the one-time token for {names} was made with {WRAP_ROUTE}, which wraps whatever it is given, not by reading a secret, so it wasn't unwrapped"
        )));
    }
    // `check` refused a token without one before anything was called.
    let path = wrap.path.as_deref().unwrap_or_default();
    if made_at != path {
        return Err(made_elsewhere(format!(
            "the one-time token for {names} was made for {}, not {}, so it wasn't unwrapped",
            shown(&made_at),
            shown(path)
        )));
    }
    Ok(())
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
    clocks: Clocks,
) -> Result<BTreeMap<String, String>, Unresolved> {
    if let Some(refused) = refused(host, wrap, status, body, clocks) {
        return Err(refused);
    }
    let names = names(wrap);
    if !(200..300).contains(&status) {
        let said = said(body, &wrap.token.0)
            .map(|s| format!(": {s}"))
            .unwrap_or_default();
        return Err(Failure::new(
            PHASE,
            format!(
                "OpenBao at {host} answered HTTP {status} for {names}{said}{}",
                clocks.note()
            ),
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

/// The answers that say nothing about where a token was made or what it
/// holds, to a lookup or an unwrap alike: a redirect, which isn't
/// followed, and a token OpenBao says it doesn't have, as used or run out
/// when that can be told. `None` for any other answer, which the caller
/// names with OpenBao's own words.
fn refused(
    host: &str,
    wrap: &SecretWrap,
    status: u16,
    body: &[u8],
    clocks: Clocks,
) -> Option<Unresolved> {
    let names = names(wrap);
    if (300..400).contains(&status) {
        return Some(Failure::new(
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
    // Only OpenBao's "not valid" means the token is gone. Anything else (a
    // proxy's 403, a token an older OpenBao reads differently) is named by
    // the caller with what was said.
    if matches!(status, 400 | 403 | 404)
        && first_error(body).is_some_and(|e| e.to_ascii_lowercase().contains(NOT_VALID))
    {
        // OpenBao says the same for a token that was used, ran out or
        // never existed. The expiry the panel sent tells the first two
        // apart, but only when it is OpenBao saying it.
        let not_valid = status == 400;
        let now = clocks.now();
        let note = clocks.note();
        return Some(match wrap.expires_at {
            // By OpenBao's own clock, it hadn't run out.
            Some(t) if not_valid && now + CLOCK_MARGIN_SECS < t && clocks.openbao.is_some() => {
                Unresolved {
                    failure: Failure::new(
                        PHASE,
                        format!(
                            "OpenBao at {host} turned down the one-time token for {names} before it ran out: something else unwrapped it first{note}"
                        ),
                    )
                    .with_next_step(
                        "Look in OpenBao's audit log for who unwrapped it, then deploy again.",
                    ),
                    used: wrap.env.keys().cloned().collect(),
                }
            }
            // By this machine's clock only, which may be behind. Still an
            // event: a token used by someone else mustn't go unreported.
            Some(t) if not_valid && now + CLOCK_MARGIN_SECS < t => Unresolved {
                failure: Failure::new(
                    PHASE,
                    format!(
                        "OpenBao at {host} turned down the one-time token for {names} before it ran out by this machine's clock: something else unwrapped it first, or this machine's clock is behind"
                    ),
                )
                .with_next_step(format!(
                    "Look in OpenBao's audit log for who unwrapped it. If nothing did, the clock is the cause: {CHECK_CLOCK}. Then deploy again."
                )),
                used: wrap.env.keys().cloned().collect(),
            },
            Some(t) if not_valid && now >= t => ran_out(&names, clocks).into(),
            _ => Failure::new(
                PHASE,
                format!(
                    "OpenBao at {host} no longer has the one-time token for {names}: it was used already or it ran out{note}"
                ),
            )
            .with_next_step(
                "Deploy again. If it happens every time, something else is using the token first.",
            )
            .into(),
        });
    }
    None
}

/// A token that ran out: by OpenBao's clock when an answer came with its
/// `Date`, or by this machine's, which may be ahead.
fn ran_out(names: &str, clocks: Clocks) -> Failure {
    match clocks.openbao {
        Some(_) => Failure::new(
            PHASE,
            format!(
                "the one-time OpenBao token for {names} ran out before it could be used, by OpenBao's own clock, so the deploy waited too long to start{}",
                clocks.note()
            ),
        )
        .with_next_step("Deploy again to get fresh ones. If it happens every time, the machine is busy for longer than the panel's token lasts."),
        None => Failure::new(
            PHASE,
            format!(
                "the one-time OpenBao token for {names} ran out before it could be used: the deploy waited too long to start, or this machine's clock is ahead"
            ),
        )
        .with_next_step(format!(
            "Deploy again to get fresh ones. If it happens every time, this machine's clock may be off: {CHECK_CLOCK}."
        )),
    }
}

/// A token that looks run out by this machine's clock, which OpenBao
/// couldn't be asked about: it is refused, and `why` says what went wrong.
fn unsettled(host: &str, wrap: &SecretWrap, why: &str) -> Failure {
    Failure::new(
        PHASE,
        format!(
            "the one-time OpenBao token for {} looks run out by this machine's clock, and OpenBao at {host} couldn't be asked to settle it: {why}",
            names(wrap)
        ),
    )
    .with_next_step(format!(
        "Check this machine can reach OpenBao over https, then deploy again. If the deploy didn't wait long, this machine's clock may be ahead: {CHECK_CLOCK}."
    ))
}

fn names(wrap: &SecretWrap) -> String {
    wrap.env.keys().cloned().collect::<Vec<_>>().join(", ")
}

/// What this daemon sends as a token: a local limit on what goes into a
/// request header (a line break above all), not OpenBao's token format,
/// which is opaque. Nothing is trusted for passing it.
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

/// The API path a token was made for, as OpenBao gives it in
/// `creation_path`: decoded, relative to the namespace, and without `/v1/`,
/// a leading slash or the query, like `secret/data/apps/web`. It is only
/// compared and named in messages, so anything on one line will do: an
/// ordinary space, but no other whitespace or control character.
fn valid_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 512
        && !path.starts_with('/')
        && !path
            .chars()
            .any(|c| c.is_control() || (c.is_whitespace() && c != ' '))
}

/// A path as a message names it: as it is when it is plain, and quoted
/// with anything odd escaped otherwise, so a space or a line break in it
/// can be seen and can't break the line.
fn shown(path: &str) -> String {
    let cut: String = path.chars().take(QUOTE_MAX).collect();
    let more = if cut.len() < path.len() { "…" } else { "" };
    if !cut.is_empty() && cut.chars().all(|c| c.is_ascii_graphic()) {
        format!("{cut}{more}")
    } else {
        format!("{cut:?}{more}")
    }
}

/// Whether a path is `sys/wrapping/wrap`, in a namespace or not.
fn wrap_route(path: &str) -> bool {
    let path = path.trim_matches('/').to_ascii_lowercase();
    path == WRAP_ROUTE || path.ends_with(&format!("/{WRAP_ROUTE}"))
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

/// How long a piece of a token has to be to be taken out of a quote.
const TOKEN_PIECE: usize = 20;

/// OpenBao's first error, when it gave one, as a short quote with the
/// token taken out, and any piece of it 20 characters or longer.
fn said(body: &[u8], token: &str) -> Option<String> {
    let mut first = first_error(body)?;
    if !token.is_empty() {
        first = first.replace(token, "[redacted]");
    }
    // Tokens are ASCII (see `valid_token`), so any byte is a char boundary.
    if token.is_ascii() && token.len() >= TOKEN_PIECE {
        for start in 0..=token.len() - TOKEN_PIECE {
            first = first.replace(&token[start..start + TOKEN_PIECE], "[redacted]");
        }
    }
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
    const WEB: &str = "secret/data/apps/web";

    fn wrap(pairs: &[(&str, &str)]) -> SecretWrap {
        SecretWrap {
            token: WrapToken("fake-wrapping-token".into()),
            expires_at: Some(NOW + 300),
            path: Some(WEB.into()),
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
        read("bao.example.com", 2, wrap, status, body, by_machine(NOW))
    }

    /// The time by this machine's clock only, as with no `Date` answered.
    fn by_machine(machine: i64) -> Clocks {
        Clocks {
            machine,
            openbao: None,
        }
    }

    /// A `Date` header saying `at`.
    fn date_header(at: i64) -> String {
        let format = time::macros::format_description!(
            "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
        );
        let date = time::OffsetDateTime::from_unix_timestamp(at)
            .unwrap()
            .format(&format)
            .unwrap();
        format!("Date: {date}\r\n")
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
            by_machine(NOW),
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
            br#"{"errors":["bad token fake-wrapping-token near s3cr3t"]}"#,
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
            assert!(!said.contains("fake-wrapping-token"), "{said}");
        }
    }

    #[test]
    fn a_used_token_is_told_apart_from_one_that_ran_out() {
        let body = br#"{"errors":["wrapping token is not valid or does not exist"]}"#;
        {
            let status = 400;
            // Turned down well before its expiry: someone else used it,
            // or this machine's clock is behind, with no `Date` to tell.
            let used = read_now(&wrap(&[("A", "a"), ("B", "b")]), status, body).unwrap_err();
            assert_eq!(used.used, ["A", "B"]);
            assert_eq!(used.failure.phase, "env");
            assert_eq!(
                used.failure.message,
                "OpenBao at bao.example.com turned down the one-time token for A, B before it ran out by this machine's clock: something else unwrapped it first, or this machine's clock is behind"
            );
            assert_eq!(
                used.failure.next_step.as_deref(),
                Some("Look in OpenBao's audit log for who unwrapped it. If nothing did, the clock is the cause: check it with `timedatectl status`, which should say \"System clock synchronized: yes\". Then deploy again.")
            );

            // Turned down after it: it ran out, and that is no event.
            let mut late = wrap(&[("A", "a")]);
            late.expires_at = Some(NOW - 1);
            let gone = read_now(&late, status, body).unwrap_err();
            assert!(gone.used.is_empty());
            assert_eq!(
                gone.failure.message,
                "the one-time OpenBao token for A ran out before it could be used: the deploy waited too long to start, or this machine's clock is ahead"
            );
            assert!(gone
                .failure
                .next_step
                .as_deref()
                .is_some_and(|s| s.starts_with("Deploy again")));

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
        let answers: [(u16, &[u8], &str); 5] = [
            (403, not_valid, "OpenBao at bao.example.com no longer has the one-time token for A: it was used already or it ran out"),
            (404, not_valid, "OpenBao at bao.example.com no longer has the one-time token for A: it was used already or it ran out"),
            // Anything else keeps what was said.
            (403, br#"{"errors":["permission denied"]}"#, "OpenBao at bao.example.com answered HTTP 403 for A: permission denied"),
            (404, b"<html>Not Found</html>", "OpenBao at bao.example.com answered HTTP 404 for A"),
            (400, br#"{"errors":["missing client token"]}"#, "OpenBao at bao.example.com answered HTTP 400 for A: missing client token"),
        ];
        for (status, body, message) in answers {
            for expires_at in [Some(NOW + 300), Some(NOW - 1)] {
                let mut w = wrap(&[("A", "a")]);
                w.expires_at = expires_at;
                let refused = read_now(&w, status, body).unwrap_err();
                assert!(refused.used.is_empty(), "{status} {expires_at:?}");
                assert_eq!(refused.failure.message, message, "{status}");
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
        assert!(check(&fine, &env).is_ok());

        let refused = |r: &SecretRefs| check(r, &env).unwrap_err().message;

        // A token or namespace that would put a line into a header.
        for token in ["fake.a\r\nX-Evil: 1", "fake a", "", "fake.a\n"] {
            let mut bad = wrap(&[("DB_PASSWORD", "password")]);
            bad.token = WrapToken(token.into());
            assert_eq!(
                refused(&refs("https://bao.example.com", vec![bad])),
                "the one-time token for DB_PASSWORD can't be sent: this daemon only sends tokens of up to 1024 letters, digits, dots, dashes and underscores",
                "{token:?}"
            );
        }
        // No token, or a token that fills no setting: a deploy without
        // secrets leaves `secrets` out.
        let mut none = fine.clone();
        none.wraps.clear();
        let mut unmapped = fine.clone();
        unmapped.wraps[0].env.clear();
        for odd in [none, unmapped] {
            assert_eq!(
                refused(&odd),
                "this deploy's OpenBao secrets include no one-time token, or a token that fills no setting"
            );
        }
        // A token without the path it was made for, from a panel that
        // doesn't send one yet.
        let mut no_path = fine.clone();
        no_path.wraps[0].path = None;
        let missing = check(&no_path, &env).unwrap_err();
        assert_eq!(
            missing.message,
            "the panel didn't say which OpenBao path the one-time token for DB_PASSWORD was made for, so it isn't unwrapped"
        );
        assert_eq!(
            missing.next_step.as_deref(),
            Some("Update the panel, then deploy again.")
        );
        for namespace in ["team-a\r\nX-Evil: 1", "team a", "team-a\n"] {
            let mut bad = fine.clone();
            bad.namespace = Some(namespace.into());
            assert!(refused(&bad).contains("namespace"), "{namespace:?}");
        }
        let mut nested = fine.clone();
        nested.namespace = Some("team-a/apps_1.x".into());
        assert!(check(&nested, &env).is_ok());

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
        assert!(check(&dashed, &env).is_ok());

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
    fn a_token_that_looks_run_out_is_asked_about_not_refused() {
        let mut late = wrap(&[("B", "b")]);
        late.expires_at = Some(NOW);
        let r = refs("https://bao.example.com", vec![wrap(&[("A", "a")]), late]);
        // This machine's clock may be ahead, so it isn't refused up front.
        assert!(check(&r, &BTreeMap::new()).is_ok());
        // Within the clocks' margin past it, the unwrap is left to decide;
        // past that, it is looked up first.
        assert!(!looks_run_out(&r.wraps[1], NOW + 29));
        assert!(looks_run_out(&r.wraps[1], NOW + 30));
        assert!(!looks_run_out(&r.wraps[0], NOW + 30));
        // The panel's number may be anything: no overflow.
        let mut far = wrap(&[("C", "c")]);
        far.expires_at = Some(i64::MAX);
        assert!(!looks_run_out(&far, i64::MAX - 1));
        assert!(looks_run_out(&far, i64::MAX));
        far.expires_at = Some(i64::MIN);
        assert!(looks_run_out(&far, NOW));

        // OpenBao answered, without a Date: by this machine's clock it ran
        // out, and the message names both causes.
        let late_look = |status, body: &[u8], clocks| {
            looked_up("bao.example.com", &r.wraps[1], true, status, body, clocks)
        };
        let not_valid = br#"{"errors":["wrapping token is not valid or does not exist"]}"#;
        let gone = late_look(400, not_valid, by_machine(NOW + 30)).unwrap_err();
        assert!(gone.used.is_empty());
        assert_eq!(gone.failure.phase, "env");
        assert_eq!(
            gone.failure.message,
            "the one-time OpenBao token for B ran out before it could be used: the deploy waited too long to start, or this machine's clock is ahead"
        );
        assert_eq!(
            gone.failure.next_step.as_deref(),
            Some("Deploy again to get fresh ones. If it happens every time, this machine's clock may be off: check it with `timedatectl status`, which should say \"System clock synchronized: yes\".")
        );

        // OpenBao still has it: on to the unwrap.
        let alive = lookup_answer("secret/data/apps/web");
        let fast = Clocks {
            machine: NOW + 400,
            openbao: Some(NOW),
        };
        assert!(late_look(200, &alive, fast).is_ok());

        // Anything that doesn't settle it refuses the token, and says why.
        for (status, body) in [
            (403, br#"{"errors":["permission denied"]}"#.as_slice()),
            (503, br#"{"errors":["Vault is sealed"]}"#),
        ] {
            let unsettled = late_look(status, body, by_machine(NOW + 30)).unwrap_err();
            assert!(unsettled.used.is_empty());
            assert!(
                unsettled.failure.message.starts_with(&format!(
                    "the one-time OpenBao token for B looks run out by this machine's clock, and OpenBao at bao.example.com couldn't be asked to settle it: it answered HTTP {status}: "
                )),
                "{}",
                unsettled.failure.message
            );
            assert!(unsettled
                .failure
                .next_step
                .as_deref()
                .is_some_and(|s| s.contains("timedatectl status")));
        }
        assert!(!format!("{gone:?}").contains('\u{2014}'));
    }

    #[test]
    fn openbao_s_date_decides_and_a_clock_that_is_off_is_named() {
        let body = br#"{"errors":["wrapping token is not valid or does not exist"]}"#;
        let w = wrap(&[("A", "a")]); // runs out at NOW + 300
        let clocks = |machine: i64, openbao: i64| Clocks {
            machine,
            openbao: Some(openbao),
        };

        // This machine's clock is 400 seconds behind: by it the token had
        // 300 seconds left, but by OpenBao's it ran out. No event.
        let slow = read("bao.example.com", 2, &w, 400, body, clocks(NOW, NOW + 400)).unwrap_err();
        assert!(slow.used.is_empty(), "{}", slow.failure.message);
        assert_eq!(
            slow.failure.message,
            "the one-time OpenBao token for A ran out before it could be used, by OpenBao's own clock, so the deploy waited too long to start. This machine's clock is 400 seconds behind OpenBao's: check it with `timedatectl status`, which should say \"System clock synchronized: yes\""
        );

        // This machine's clock is 250 seconds ahead: by OpenBao's the
        // token had time left, so someone else did use it.
        let fast = read("bao.example.com", 2, &w, 400, body, clocks(NOW + 250, NOW)).unwrap_err();
        assert_eq!(fast.used, ["A"]);
        assert_eq!(
            fast.failure.message,
            "OpenBao at bao.example.com turned down the one-time token for A before it ran out: something else unwrapped it first. This machine's clock is 250 seconds ahead of OpenBao's: check it with `timedatectl status`, which should say \"System clock synchronized: yes\""
        );
        assert_eq!(
            fast.failure.next_step.as_deref(),
            Some("Look in OpenBao's audit log for who unwrapped it, then deploy again.")
        );

        // Clocks within the margin aren't mentioned.
        let close = read("bao.example.com", 2, &w, 400, body, clocks(NOW + 20, NOW)).unwrap_err();
        assert_eq!(
            close.failure.message,
            "OpenBao at bao.example.com turned down the one-time token for A before it ran out: something else unwrapped it first"
        );
        let gone = read(
            "bao.example.com",
            2,
            &w,
            400,
            body,
            clocks(NOW + 330, NOW + 310),
        )
        .unwrap_err();
        assert!(gone.used.is_empty());
        assert_eq!(
            gone.failure.message,
            "the one-time OpenBao token for A ran out before it could be used, by OpenBao's own clock, so the deploy waited too long to start"
        );

        // Any other refusal names the clocks too, and is still no event.
        let other = read(
            "bao.example.com",
            2,
            &w,
            403,
            br#"{"errors":["permission denied"]}"#,
            clocks(NOW - 90, NOW),
        )
        .unwrap_err();
        assert!(other.used.is_empty());
        assert_eq!(
            other.failure.message,
            "OpenBao at bao.example.com answered HTTP 403 for A: permission denied. This machine's clock is 90 seconds behind OpenBao's: check it with `timedatectl status`, which should say \"System clock synchronized: yes\""
        );
        for said in [&slow, &fast, &close, &gone, &other] {
            assert!(!said.failure.message.contains('\u{2014}'));
        }
    }

    #[test]
    fn only_a_well_formed_http_date_is_read() {
        assert_eq!(http_date("Fri, 15 Jan 2027 08:00:00 GMT"), Some(NOW));
        assert_eq!(
            http_date(date_header(NOW + 61).trim_start_matches("Date: ").trim()),
            Some(NOW + 61)
        );
        for bad in [
            "",
            "yesterday",
            "Fri, 15 Jan 2027 08:00:00 +0100",
            "Friday, 15-Jan-27 08:00:00 GMT",
            "Fri, 15 Jan 2027 25:00:00 GMT",
        ] {
            assert_eq!(http_date(bad), None, "{bad}");
        }
    }

    fn at_path(wrap: SecretWrap, path: &str) -> SecretWrap {
        SecretWrap {
            path: Some(path.into()),
            ..wrap
        }
    }

    fn lookup_answer(creation_path: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "data": {
                "creation_path": creation_path,
                "creation_time": "2027-01-15T08:00:00Z",
                "creation_ttl": 300,
            }
        }))
        .unwrap()
    }

    fn look_up(wrap: &SecretWrap, status: u16, body: &[u8]) -> Result<(), Unresolved> {
        looked_up(
            "bao.example.com",
            wrap,
            false,
            status,
            body,
            by_machine(NOW),
        )
    }

    #[test]
    fn a_token_is_unwrapped_only_when_it_was_made_for_its_path() {
        let w = at_path(wrap(&[("A", "a"), ("B", "b")]), "secret/data/apps/web");
        assert!(look_up(&w, 200, &lookup_answer("secret/data/apps/web")).is_ok());

        let elsewhere = look_up(&w, 200, &lookup_answer("secret/data/apps/billing")).unwrap_err();
        assert!(elsewhere.used.is_empty());
        assert_eq!(elsewhere.failure.phase, "env");
        assert_eq!(
            elsewhere.failure.message,
            "the one-time token for A, B was made for secret/data/apps/billing, not secret/data/apps/web, so it wasn't unwrapped"
        );
        assert_eq!(
            elsewhere.failure.next_step.as_deref(),
            Some("Look in OpenBao's audit log for who made the token, then deploy again.")
        );
        // Close isn't the same.
        for near in [
            "secret/data/apps/web/",
            "/secret/data/apps/web",
            "Secret/data/apps/web",
            "secret/data/apps/we",
        ] {
            assert!(look_up(&w, 200, &lookup_answer(near)).is_err(), "{near}");
        }

        // Made by sys/wrapping/wrap, which wraps whatever it is given.
        for made in [
            "sys/wrapping/wrap",
            "team-a/sys/wrapping/wrap",
            "SYS/wrapping/wrap/",
        ] {
            let wrapped = look_up(&w, 200, &lookup_answer(made)).unwrap_err();
            assert_eq!(
                wrapped.failure.message,
                "the one-time token for A, B was made with sys/wrapping/wrap, which wraps whatever it is given, not by reading a secret, so it wasn't unwrapped",
                "{made}"
            );
        }

        // No creation_path, an empty one, or not an answer at all.
        for body in [
            br#"{"data":{"creation_ttl":300}}"#.as_slice(),
            br#"{"data":{"creation_path":""}}"#,
            br#"{"data":{"creation_path":7}}"#,
            br#"{}"#,
            b"<html>ok</html>",
        ] {
            let silent = look_up(&w, 200, body).unwrap_err();
            assert_eq!(
                silent.failure.message,
                "OpenBao at bao.example.com didn't say where the one-time token for A, B was made, so it wasn't unwrapped",
                "{}",
                String::from_utf8_lossy(body)
            );
        }

        // What OpenBao names is quoted on one line.
        let odd = look_up(&w, 200, &lookup_answer("secret/data/x\r\nX-Evil: 1")).unwrap_err();
        assert!(!odd.failure.message.contains('\n') && !odd.failure.message.contains('\r'));
        assert!(odd
            .failure
            .message
            .contains(r#""secret/data/x\r\nX-Evil: 1""#));

        // A key with an ordinary space: OpenBao's `creation_path` is the
        // decoded path, so the space is compared as it is, and quoted when
        // named.
        let spaced = at_path(wrap(&[("A", "a")]), "kv/my app");
        assert!(look_up(&spaced, 200, &lookup_answer("kv/my app")).is_ok());
        assert_eq!(
            look_up(&spaced, 200, &lookup_answer("kv/my%20app"))
                .unwrap_err()
                .failure
                .message,
            r#"the one-time token for A was made for kv/my%20app, not "kv/my app", so it wasn't unwrapped"#
        );
    }

    #[test]
    fn a_lookup_that_fails_stops_the_deploy() {
        let w = at_path(wrap(&[("A", "a")]), "secret/data/apps/web");

        // Gone before it could be unwrapped: told apart as an unwrap is.
        let not_valid = br#"{"errors":["wrapping token is not valid or does not exist"]}"#;
        let used = look_up(&w, 400, not_valid).unwrap_err();
        assert_eq!(used.used, ["A"]);
        assert!(used
            .failure
            .message
            .contains("something else unwrapped it first"));

        // Looking up needs no sign-in, so a 403 or 404 is named as it is,
        // never taken as the token being used.
        for status in [403, 404] {
            let blocked = look_up(&w, status, not_valid).unwrap_err();
            assert!(blocked.used.is_empty());
            assert_eq!(
                blocked.failure.message,
                format!("OpenBao at bao.example.com answered HTTP {status} when asked where the one-time token for A was made: wrapping token is not valid or does not exist")
            );
        }
        let sealed = look_up(
            &w,
            503,
            br#"{"errors":["Vault is sealed, token fake-wrapping-token"]}"#,
        )
        .unwrap_err();
        assert_eq!(
            sealed.failure.message,
            "OpenBao at bao.example.com answered HTTP 503 when asked where the one-time token for A was made: Vault is sealed, token [redacted]"
        );
        let moved = look_up(&w, 307, b"").unwrap_err();
        assert!(moved.failure.message.contains("Redirects aren't followed"));

        // A 400 for anything but "not valid" (a token an older OpenBao
        // reads differently, say) keeps OpenBao's words, cut short and
        // without the token, and is no claim the token was used.
        let older = look_up(
            &w,
            400,
            format!(
                r#"{{"errors":["error looking up wrapping token fake-wrapping-token: unsupported token format {}"]}}"#,
                "x".repeat(400)
            )
            .as_bytes(),
        )
        .unwrap_err();
        assert!(older.used.is_empty());
        assert!(
            older.failure.message.starts_with(
                "OpenBao at bao.example.com answered HTTP 400 when asked where the one-time token for A was made: error looking up wrapping token [redacted]: unsupported token format xxx"
            ),
            "{}",
            older.failure.message
        );
        assert!(older.failure.message.ends_with('…'));
        assert!(older.failure.message.len() < 300);
        assert!(!older.failure.message.contains("used already"));
        assert!(!format!("{older:?}").contains("fake-wrapping-token"));
    }

    #[test]
    fn a_long_piece_of_the_token_is_taken_out_too() {
        let token = "test-token-ABCDEFGHIJKLMNOPQRSTUVWXYZ-0123";
        let body = format!(
            r#"{{"errors":["bad token {token}, prefix {} and suffix {}, short {}"]}}"#,
            &token[..25],
            &token[8..],
            &token[..19]
        );
        let quoted = said(body.as_bytes(), token).unwrap();
        // No 20 characters of the token are left in a row.
        for start in 0..=token.len() - TOKEN_PIECE {
            let piece = &token[start..start + TOKEN_PIECE];
            assert!(!quoted.contains(piece), "{piece} in {quoted}");
        }
        assert!(quoted.starts_with("bad token [redacted], prefix [redacted]"));
        // Shorter pieces are left alone: they say too little to matter.
        assert!(
            quoted.ends_with(&format!("short {}", &token[..19])),
            "{quoted}"
        );
    }

    #[test]
    fn a_namespace_is_not_part_of_the_creation_path() {
        // OpenBao 2.7.3, asked with `X-Vault-Namespace: team-a` or at
        // `/v1/team-a/...`, gives `creation_path` relative to the
        // namespace, both when the token is made and when it is looked up.
        // So `path` is too, and the match stays exact.
        let w = at_path(wrap(&[("A", "a")]), "secret/data/shop");
        assert!(look_up(&w, 200, &lookup_answer("secret/data/shop")).is_ok());
        // A path with the namespace in front isn't the same path.
        assert!(look_up(&w, 200, &lookup_answer("team-a/secret/data/shop")).is_err());
        let prefixed = at_path(wrap(&[("A", "a")]), "team-a/secret/data/shop");
        assert!(look_up(&prefixed, 200, &lookup_answer("secret/data/shop")).is_err());
    }

    #[test]
    fn a_path_is_checked_before_any_call() {
        let env = BTreeMap::new();
        let with = |path: &str| {
            refs(
                "https://bao.example.com",
                vec![at_path(wrap(&[("A", "a")]), path)],
            )
        };
        for fine in ["secret/data/apps/web", "kv/my app@v2", "kv/my-app@v2:x"] {
            assert!(check(&with(fine), &env).is_ok(), "{fine}");
        }
        for bad in [
            "",
            "/secret/data/web",
            "secret/data/web\nX",
            "secret/\tdata",
            "secret/\u{a0}data",
            &"a/".repeat(300),
        ] {
            assert_eq!(
                check(&with(bad), &env).unwrap_err().message,
                "the path the one-time token for A was made for isn't an OpenBao API path",
                "{bad:?}"
            );
        }
        for wrap_route in ["sys/wrapping/wrap", "team-a/sys/wrapping/wrap"] {
            assert!(check(&with(wrap_route), &env)
                .unwrap_err()
                .message
                .contains("only a token made by reading a secret is unwrapped"));
        }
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

        // Past the expiry before the deploy even started: OpenBao is asked
        // with a lookup, which doesn't use it up, and nothing is unwrapped.
        let server = bao(vec![(400, String::new(), refused)]).await;
        let mut late = wrap(&[("A", "a")]);
        late.expires_at = Some(NOW - 60);
        let r = refs(&server.address, vec![late]);
        let gone = resolve_with(server.trust.clone(), &r, || NOW)
            .await
            .unwrap_err();
        assert!(gone.used.is_empty());
        assert_eq!(gone.failure.phase, "env");
        assert!(gone
            .failure
            .message
            .contains("this machine's clock is ahead"));
        assert!(gone
            .failure
            .next_step
            .as_deref()
            .is_some_and(|s| s.starts_with("Deploy again")));
        let requests = server.requests();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].starts_with("POST /v1/sys/wrapping/lookup "));
    }

    #[tokio::test]
    async fn a_fast_clock_asks_openbao_instead_of_refusing() {
        // This machine's clock is 400 seconds ahead: by it, the token ran
        // out 100 seconds ago. OpenBao's lookup says it still has it, so
        // it is unwrapped.
        let fast = || NOW + 400;
        let ask = |address: &str, trust: daemon_http::Trust| {
            let r = refs(address, vec![wrap(&[("A", "a")])]);
            async move { resolve_with(trust, &r, fast).await }
        };
        let server = bao(vec![
            (200, date_header(NOW), lookup_answer("secret/data/apps/web")),
            (200, date_header(NOW), secret(&[("a", "s3cr3t-a")])),
        ])
        .await;
        let got = ask(&server.address, server.trust.clone()).await.unwrap();
        assert_eq!(got["A"], "s3cr3t-a");
        let requests = server.requests();
        assert_eq!(requests.len(), 2);
        assert!(requests[0].starts_with("POST /v1/sys/wrapping/lookup "));
        assert!(requests[0].ends_with(r#"{"token":"fake-wrapping-token"}"#));
        assert!(requests[1].starts_with("POST /v1/sys/wrapping/unwrap "));

        // OpenBao says it doesn't have it, and by its Date the token had
        // time left: something else used it, and the clock is named.
        let not_valid = br#"{"errors":["wrapping token is not valid or does not exist"]}"#.to_vec();
        let server = bao(vec![(400, date_header(NOW), not_valid.clone())]).await;
        let used = ask(&server.address, server.trust.clone())
            .await
            .unwrap_err();
        assert_eq!(used.used, ["A"]);
        assert!(
            used.failure
                .message
                .ends_with("something else unwrapped it first. This machine's clock is 400 seconds ahead of OpenBao's: check it with `timedatectl status`, which should say \"System clock synchronized: yes\""),
            "{}",
            used.failure.message
        );
        assert_eq!(server.requests().len(), 1);

        // By OpenBao's Date it really ran out: no event, and the clock is
        // still named.
        let server = bao(vec![(400, date_header(NOW + 330), not_valid)]).await;
        let gone = ask(&server.address, server.trust.clone())
            .await
            .unwrap_err();
        assert!(gone.used.is_empty());
        assert!(
            gone.failure.message.starts_with(
                "the one-time OpenBao token for A ran out before it could be used, by OpenBao's own clock"
            ) && gone.failure.message.contains("70 seconds ahead of OpenBao's"),
            "{}",
            gone.failure.message
        );

        // OpenBao can't be reached: refused, saying why and naming the clock.
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("https://localhost:{}", closed.local_addr().unwrap().port());
        drop(closed);
        let unreachable = ask(&address, server.trust.clone()).await.unwrap_err();
        assert!(unreachable.used.is_empty());
        assert!(
            unreachable.failure.message.starts_with(
                "the one-time OpenBao token for A looks run out by this machine's clock, and OpenBao at localhost:"
            ) && unreachable.failure.message.contains("couldn't be asked to settle it: "),
            "{}",
            unreachable.failure.message
        );
        assert!(unreachable
            .failure
            .next_step
            .as_deref()
            .is_some_and(|s| s.contains("clock may be ahead")));
        assert!(!format!("{unreachable:?}").contains("fake-wrapping-token"));
    }

    #[tokio::test]
    async fn a_slow_clock_is_caught_by_the_date_openbao_answers_with() {
        // This machine's clock is 400 seconds behind. By it, the token has
        // 300 seconds left; by the Date OpenBao answers with, it ran out.
        let not_valid = br#"{"errors":["wrapping token is not valid or does not exist"]}"#.to_vec();
        let server = bao(vec![(400, date_header(NOW + 400), not_valid)]).await;
        let r = refs(&server.address, vec![wrap(&[("A", "a")])]);
        let gone = resolve_with(server.trust.clone(), &r, || NOW)
            .await
            .unwrap_err();
        assert!(gone.used.is_empty(), "{}", gone.failure.message);
        assert!(
            gone.failure
                .message
                .contains("by OpenBao's own clock, so the deploy waited too long to start. This machine's clock is 400 seconds behind OpenBao's"),
            "{}",
            gone.failure.message
        );

        // A Date that isn't one is left out, and this machine's clock is
        // all there is.
        let not_valid = br#"{"errors":["wrapping token is not valid or does not exist"]}"#.to_vec();
        let server = bao(vec![(400, "Date: soon\r\n".into(), not_valid)]).await;
        let r = refs(&server.address, vec![wrap(&[("A", "a")])]);
        let used = resolve_with(server.trust.clone(), &r, || NOW)
            .await
            .unwrap_err();
        assert_eq!(used.used, ["A"]);
        assert!(used
            .failure
            .message
            .ends_with("or this machine's clock is behind"));
    }

    #[tokio::test]
    async fn the_clock_is_read_again_for_each_answer() {
        // Both tokens run out at NOW + 300. The first answers come quickly;
        // by the time the last does, the clock has passed that, so its
        // refusal means it ran out, not that someone else used it.
        let not_valid = br#"{"errors":["wrapping token is not valid or does not exist"]}"#.to_vec();
        let server = bao(vec![
            (200, String::new(), lookup_answer(WEB)),
            (200, String::new(), lookup_answer(WEB)),
            (200, String::new(), secret(&[("a", "s3cr3t-a")])),
            (400, String::new(), not_valid),
        ])
        .await;
        let r = refs(
            &server.address,
            vec![
                wrap(&[("A", "a")]),
                token(wrap(&[("B", "b")]), "fake-wrap-two"),
            ],
        );
        let times = Mutex::new(std::collections::VecDeque::from([
            NOW,
            NOW,
            NOW,
            NOW + 10,
            NOW + 400,
        ]));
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
        assert_eq!(server.requests().len(), 4);
    }

    #[tokio::test]
    async fn nothing_is_returned_when_one_token_fails() {
        let server = bao(vec![
            (200, String::new(), lookup_answer(WEB)),
            (200, String::new(), lookup_answer(WEB)),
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
            vec![
                wrap(&[("A", "a")]),
                token(wrap(&[("B", "b")]), "fake-wrap-two"),
            ],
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
        assert_eq!(server.requests().len(), 4);
    }

    /// The `token` in a request's JSON body, if it has one.
    fn body_token(request: &str) -> Option<String> {
        let body = request.split("\r\n\r\n").nth(1)?;
        let json: Value = serde_json::from_str(body).ok()?;
        Some(json.get("token")?.as_str()?.to_string())
    }

    #[tokio::test]
    async fn every_token_is_looked_up_before_any_is_unwrapped() {
        let server = bao(vec![
            (200, String::new(), lookup_answer(WEB)),
            (200, String::new(), lookup_answer("secret/data/apps/pay")),
            (200, String::new(), secret(&[("password", "s3cr3t-db")])),
            (200, String::new(), secret(&[("stripe_key", "sk-fake-123")])),
        ])
        .await;
        let mut r = refs(
            &server.address,
            vec![
                token(wrap(&[("DB_PASSWORD", "password")]), "fake-wrap-one"),
                token(
                    at_path(wrap(&[("API_KEY", "stripe_key")]), "secret/data/apps/pay"),
                    "fake-wrap-two",
                ),
            ],
        );
        r.namespace = Some("team-a".into());

        let got = resolve_with(server.trust.clone(), &r, || NOW)
            .await
            .unwrap();
        assert_eq!(got["DB_PASSWORD"], "s3cr3t-db");
        assert_eq!(got["API_KEY"], "sk-fake-123");

        let requests = server.requests();
        assert_eq!(requests.len(), 4);
        let tokens = ["fake-wrap-one", "fake-wrap-two"];
        for (lookup, token) in requests[..2].iter().zip(tokens) {
            assert!(
                lookup.starts_with("POST /v1/sys/wrapping/lookup HTTP/1.1\r\n"),
                "{lookup}"
            );
            // The token is in the body, not signed in with.
            assert_eq!(body_token(lookup).as_deref(), Some(token));
            assert!(!lookup.contains("X-Vault-Token"), "{lookup}");
        }
        for (unwrap, token) in requests[2..].iter().zip(tokens) {
            assert!(
                unwrap.starts_with("POST /v1/sys/wrapping/unwrap HTTP/1.1\r\n"),
                "{unwrap}"
            );
            assert!(unwrap.contains(&format!("X-Vault-Token: {token}\r\n")));
        }
        // An OpenBao Proxy with `require_request_header` lets both through.
        for request in &requests {
            assert!(request.contains("X-Vault-Request: true\r\n"), "{request}");
            assert!(request.contains("X-Vault-Namespace: team-a\r\n"));
        }
    }

    #[tokio::test]
    async fn a_token_made_elsewhere_stops_the_deploy_before_any_is_unwrapped() {
        let server = bao(vec![
            (200, String::new(), lookup_answer("secret/data/apps/web")),
            (200, String::new(), lookup_answer("sys/wrapping/wrap")),
            (200, String::new(), secret(&[("a", "s3cr3t-a")])),
        ])
        .await;
        let r = refs(
            &server.address,
            vec![
                token(
                    at_path(wrap(&[("A", "a")]), "secret/data/apps/web"),
                    "fake-wrap-one",
                ),
                token(
                    at_path(wrap(&[("B", "b")]), "secret/data/apps/billing"),
                    "fake-wrap-two",
                ),
            ],
        );
        let refused = resolve_with(server.trust.clone(), &r, || NOW)
            .await
            .unwrap_err();
        assert!(refused.used.is_empty());
        assert_eq!(
            refused.failure.message,
            "the one-time token for B was made with sys/wrapping/wrap, which wraps whatever it is given, not by reading a secret, so it wasn't unwrapped"
        );
        let requests = server.requests();
        assert_eq!(requests.len(), 2, "only the two lookups");
        assert!(requests
            .iter()
            .all(|r| r.starts_with("POST /v1/sys/wrapping/lookup ")));

        // A plain mismatch.
        let server = bao(vec![(
            200,
            String::new(),
            lookup_answer("secret/data/apps/billing"),
        )])
        .await;
        let r = refs(
            &server.address,
            vec![at_path(wrap(&[("A", "a")]), "secret/data/apps/web")],
        );
        let refused = resolve_with(server.trust.clone(), &r, || NOW)
            .await
            .unwrap_err();
        assert_eq!(
            refused.failure.message,
            "the one-time token for A was made for secret/data/apps/billing, not secret/data/apps/web, so it wasn't unwrapped"
        );
        assert_eq!(server.requests().len(), 1);
    }

    #[tokio::test]
    async fn a_failed_lookup_unwraps_nothing() {
        // OpenBao sealed.
        let server = bao(vec![(
            503,
            String::new(),
            br#"{"errors":["Vault is sealed"]}"#.to_vec(),
        )])
        .await;
        let r = refs(
            &server.address,
            vec![at_path(wrap(&[("A", "a")]), "secret/data/apps/web")],
        );
        let failure = resolve_with(server.trust.clone(), &r, || NOW)
            .await
            .unwrap_err()
            .failure;
        assert_eq!(
            failure.message,
            format!(
                "OpenBao at {} answered HTTP 503 when asked where the one-time token for A was made: Vault is sealed",
                server.address.trim_start_matches("https://")
            )
        );
        assert_eq!(server.requests().len(), 1);

        // A redirect isn't followed for a lookup either.
        let active = bao(vec![(
            200,
            String::new(),
            lookup_answer("secret/data/apps/web"),
        )])
        .await;
        let standby = bao(vec![(
            307,
            format!("Location: {}/v1/sys/wrapping/lookup\r\n", active.address),
            Vec::new(),
        )])
        .await;
        let r = refs(
            &standby.address,
            vec![at_path(wrap(&[("A", "a")]), "secret/data/apps/web")],
        );
        let failure = resolve_with(standby.trust.clone(), &r, || NOW)
            .await
            .unwrap_err()
            .failure;
        assert!(
            failure.message.contains("standby node"),
            "{}",
            failure.message
        );
        assert_eq!(standby.requests().len(), 1);
        assert!(active.requests().is_empty());

        // An answer over 1 MiB is cut off.
        let huge = format!(
            r#"{{"data":{{"creation_path":"{}"}}}}"#,
            "x".repeat(2 * MAX_BODY)
        );
        let server = bao(vec![(200, String::new(), huge.into_bytes())]).await;
        let r = refs(
            &server.address,
            vec![at_path(wrap(&[("A", "a")]), "secret/data/apps/web")],
        );
        let failure = resolve_with(server.trust.clone(), &r, || NOW)
            .await
            .unwrap_err()
            .failure;
        assert!(
            failure
                .message
                .contains("couldn't be asked where the one-time token for A was made")
                && failure.message.contains("exceeded 1048576 bytes"),
            "{}",
            failure.message
        );
        assert_eq!(server.requests().len(), 1);
        assert!(!format!("{failure:?}").contains("fake-wrapping-token"));
    }

    #[tokio::test]
    async fn a_body_over_1_mib_is_cut_off_even_when_its_framing_fits() {
        // An unwrap's body of exactly `size` bytes.
        let answer = |size: usize| {
            let pad = size - br#"{"data":{"data":{"a":""}}}"#.len();
            format!(r#"{{"data":{{"data":{{"a":"{}"}}}}}}"#, "x".repeat(pad)).into_bytes()
        };
        let r = |address: &str| refs(address, vec![wrap(&[("A", "a")])]);

        let server = bao(vec![
            (200, String::new(), lookup_answer(WEB)),
            (200, String::new(), answer(MAX_BODY)),
        ])
        .await;
        let got = resolve_with(server.trust.clone(), &r(&server.address), || NOW).await;
        assert!(got.unwrap()["A"].starts_with("xxx"));

        let server = bao(vec![
            (200, String::new(), lookup_answer(WEB)),
            (200, String::new(), answer(MAX_BODY + 1)),
        ])
        .await;
        let failure = resolve_with(server.trust.clone(), &r(&server.address), || NOW)
            .await
            .unwrap_err()
            .failure;
        assert!(
            failure.message.contains("couldn't be asked for A")
                && failure.message.contains("exceeded 1048576 bytes"),
            "{}",
            failure.message
        );
        assert_eq!(server.requests().len(), 2);
    }
}
