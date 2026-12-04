//! POP3 session client (docs/architecture/pop3.md).
//!
//! A small hand-written client over the byte stream `net::connect` opens, like
//! `smtp`: the account route, the no-fallback rule, certificate verification
//! and the rustls-to-platform TLS fallback stay in `net`. A password travels
//! only inside TLS or on a server the user explicitly left unencrypted, never
//! after a failed or missing STLS. Nothing here logs: server text reaches the
//! caller sanitized and truncated. A session that lost its place in the
//! stream is dropped without `QUIT`, so the server discards every pending
//! `DELE` (RFC 1939 section 5); that is the safe direction.

// Nothing wires this client up until the upstream Phase 4 sync worker lands
// (docs/architecture/pop3.md), so the crate-private API would otherwise be
// dead code under `-D warnings`. Remove this once a caller exists.
#![allow(dead_code)]

#[cfg(test)]
pub(crate) mod fake_server;
mod reply;
#[cfg(test)]
mod tests;

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::time::timeout;

use crate::accounts::types::TlsMode;
use crate::net::{self, BoxedStream, CertificatePin, NetError, NetRoute};
use crate::secrets::SecretValue;
use reply::{Indicator, IoFail, MAX_LINE_BYTES, MAX_LISTING_BYTES, Status};

/// RFC 2449 section 4: a command line is at most 255 octets, CRLF included.
const MAX_COMMAND_BYTES: usize = 255;

/// Whether `line` with its CRLF fits one command line.
fn fits_command(line: &str) -> bool {
    line.len() + 2 <= MAX_COMMAND_BYTES
}

/// Server and credentials for one POP3 login.
#[derive(Clone, Debug)]
pub(crate) struct Pop3Login {
    pub host: String,
    pub port: u16,
    pub tls: TlsMode,
    pub username: String,
    pub password: SecretValue,
    /// The one certificate the user trusted for this endpoint, if any.
    pub trusted_certificate: Option<CertificatePin>,
}

/// Where TLS handshakes get their trust decisions. Production always verifies
/// against the operating system through `net::upgrade_tls_on`; tests
/// substitute a trust store for their throwaway CA. There is no variant that
/// skips verification.
#[derive(Clone)]
pub(crate) enum TlsSource {
    Platform,
    #[cfg(test)]
    Test(std::sync::Arc<rustls::ClientConfig>),
}

/// Per-step budgets.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Timeouts {
    /// From the connection (or the STLS reply) to the greeting.
    pub greeting: Duration,
    /// Any command to its status line, including every authentication step.
    pub command: Duration,
    /// Longest a multi-line response may go between two bytes. It restarts
    /// on every byte and is not a total cap.
    pub data: Duration,
    /// Best-effort `QUIT` when the session is not kept.
    pub quit: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            greeting: Duration::from_secs(60),
            command: Duration::from_secs(120),
            data: Duration::from_secs(60),
            quit: Duration::from_secs(5),
        }
    }
}

#[cfg(test)]
impl Timeouts {
    pub(crate) fn for_tests(each: Duration) -> Self {
        Self {
            greeting: each,
            command: each,
            data: each,
            quit: each,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FailureReason {
    Connect,
    Proxy,
    Timeout,
    /// Connection lost or end of stream.
    Network,
    /// A `-ERR` status; see `retryable` for `[SYS/PERM]`.
    Server,
    /// `-ERR [LOGIN-DELAY]`; the delay itself is in `Capabilities::login_delay`.
    LoginDelay,
    /// The maildrop is open elsewhere.
    Locked,
    /// Unparsable or unexpected server behaviour, or a broken session.
    Protocol,
    /// The TLS handshake or certificate verification failed.
    TlsVerification,
    /// The system refused the server certificate; the failure carries it so
    /// the user can decide whether to trust it.
    Certificate,
    /// STARTTLS mode, but the server does not offer STLS.
    TlsUnavailable,
    /// The server offers no authentication method MailX supports.
    AuthUnavailable,
    AuthRejected,
    /// The user name or password cannot be sent as a POP3 argument.
    InvalidLogin,
    /// The server refused `UIDL` / `TOP` it never advertised.
    Unsupported,
    /// A response exceeded the caller's limit.
    TooLarge,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Failure {
    pub reason: FailureReason,
    /// Whether retrying the same operation later can succeed.
    pub retryable: bool,
    /// Sanitized server text, at most `reply::MAX_TEXT_CHARS` characters.
    pub text: Option<String>,
    /// The refused server certificate, for `FailureReason::Certificate`.
    pub certificate: Option<Box<net::CertificateDetails>>,
}

impl Failure {
    pub(crate) fn is_retryable(&self) -> bool {
        self.retryable
    }

    fn transient(reason: FailureReason) -> Self {
        Self {
            reason,
            retryable: true,
            text: None,
            certificate: None,
        }
    }

    fn permanent(reason: FailureReason) -> Self {
        Self {
            reason,
            retryable: false,
            text: None,
            certificate: None,
        }
    }
}

/// What the server's `CAPA` said. `known == false` means the server answered
/// `-ERR`: only USER/PASS can be assumed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Capabilities {
    pub known: bool,
    pub stls: bool,
    pub user: bool,
    pub top: bool,
    pub uidl: bool,
    pub resp_codes: bool,
    pub pipelining: bool,
    /// Upper-case SASL mechanism names.
    pub sasl: Vec<String>,
    pub login_delay: Option<u32>,
    /// `EXPIRE <n>` in days; `NEVER` or absent is `None`, `Some(0)` deletes
    /// on download.
    pub expire: Option<u32>,
    pub implementation: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Maildrop {
    pub messages: u32,
    pub octets: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Listing {
    pub number: u32,
    pub octets: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Uidl {
    pub number: u32,
    pub uidl: String,
}

/// One authenticated POP3 session. Dropping it closes the connection without
/// `QUIT`, which also cancels the session: pending `DELE`s are discarded.
pub(crate) struct Pop3Client {
    conn: Conn,
    login: Pop3Login,
    caps: Capabilities,
    timeouts: Timeouts,
}

/// One connection at line granularity. `broken` means the stream can no
/// longer be trusted to be at a line boundary: nothing more is written to it.
struct Conn {
    reader: BufReader<BoxedStream>,
    broken: bool,
}

impl Conn {
    fn new(stream: BoxedStream) -> Self {
        Self {
            reader: BufReader::new(stream),
            broken: false,
        }
    }

    async fn write(&mut self, line: &str, budget: Duration) -> Result<(), IoFail> {
        let stream = self.reader.get_mut();
        let write = async {
            stream
                .write_all(line.as_bytes())
                .await
                .map_err(|_| IoFail::Io)?;
            stream.write_all(b"\r\n").await.map_err(|_| IoFail::Io)?;
            stream.flush().await.map_err(|_| IoFail::Io)
        };
        timeout(budget, write).await.map_err(|_| IoFail::Timeout)?
    }

    async fn status(&mut self, budget: Duration) -> Result<Status, IoFail> {
        let line = reply::read_line(&mut self.reader, MAX_LINE_BYTES, budget).await?;
        reply::parse_status(&line)
    }
}

impl TlsSource {
    async fn upgrade(
        &self,
        stream: BoxedStream,
        login: &Pop3Login,
        stack: net::TlsStack,
    ) -> Result<BoxedStream, NetError> {
        let host = login.host.as_str();
        match self {
            Self::Platform => {
                net::upgrade_tls_on(stream, host, stack, login.trusted_certificate.clone()).await
            }
            // The platform library cannot trust the test CA; tests stand in
            // for it with the same rustls configuration.
            #[cfg(test)]
            Self::Test(config) => net::upgrade_tls_with(stream, host, config.clone()).await,
        }
    }
}

/// Which `-ERR` lines are authentication verdicts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Greeting,
    Auth,
    Transaction,
}

fn protocol() -> Failure {
    Failure::permanent(FailureReason::Protocol)
}

/// Marks the session unusable and returns the failure to report.
fn broken(conn: &mut Conn, reason: FailureReason) -> Failure {
    conn.broken = true;
    Failure::permanent(reason)
}

fn io_outcome(error: IoFail) -> Failure {
    match error {
        IoFail::Timeout => Failure::transient(FailureReason::Timeout),
        IoFail::Eof | IoFail::Io => Failure::transient(FailureReason::Network),
        IoFail::Malformed => protocol(),
    }
}

fn net_outcome(error: NetError) -> Failure {
    match error {
        NetError::Connect(_) => Failure::transient(FailureReason::Connect),
        NetError::Proxy(_) => Failure::transient(FailureReason::Proxy),
        NetError::Timeout => Failure::transient(FailureReason::Timeout),
        NetError::Tls(_) => Failure::permanent(FailureReason::TlsVerification),
        NetError::Certificate(details) => Failure {
            certificate: Some(details),
            ..Failure::permanent(FailureReason::Certificate)
        },
    }
}

/// A connection setup failure, remembering whether the TLS handshake found
/// no parameters in common with the server (the only case that retries on
/// the platform TLS stack).
struct SetupFailure {
    failure: Failure,
    tls_incompatible: bool,
}

impl From<Failure> for SetupFailure {
    fn from(failure: Failure) -> Self {
        Self {
            failure,
            tls_incompatible: false,
        }
    }
}

fn tls_setup_failure(error: NetError) -> SetupFailure {
    SetupFailure {
        tls_incompatible: error.is_tls_incompatible(),
        failure: net_outcome(error),
    }
}

/// The failure behind one complete `-ERR` status line.
fn err_status(status: &Status, login: &Pop3Login, stage: Stage) -> Failure {
    let (code, text) = reply::split_response_code(&status.text);
    let text = reply::sanitize(text, &login.username, login.password.expose_secret());
    let text = (!text.is_empty()).then_some(text);
    // Detail under the first two segments (`[SYS/PERM/whatever]`) is ignored.
    let code = code.map(|code| code.split('/').take(2).collect::<Vec<_>>().join("/"));
    let locked_by_text = code.is_none() && reply::looks_locked(&status.text);
    let mut failure = match code.as_deref() {
        Some("IN-USE") => Failure::transient(FailureReason::Locked),
        Some("LOGIN-DELAY") => Failure::transient(FailureReason::LoginDelay),
        Some("AUTH") if stage == Stage::Auth => Failure::permanent(FailureReason::AuthRejected),
        Some("SYS/PERM") => Failure::permanent(FailureReason::Server),
        Some("SYS/TEMP") => Failure::transient(FailureReason::Server),
        _ if locked_by_text => Failure::transient(FailureReason::Locked),
        _ if stage == Stage::Auth => Failure::permanent(FailureReason::AuthRejected),
        _ => Failure::transient(FailureReason::Server),
    };
    failure.text = text;
    failure
}

/// POP3 arguments are printable and single, and a command line is at most 255
/// octets (RFC 2449 section 4); anything else would split, inject or exceed.
/// Checked before a single byte is sent. SASL response lines that follow an
/// empty challenge are not command lines and carry no such limit.
fn validate(login: &Pop3Login) -> Result<(), Failure> {
    let password = login.password.expose_secret();
    let username_ok = !login.username.is_empty()
        && !login
            .username
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
        && fits_command(&format!("USER {}", login.username));
    let password_ok = !password.is_empty()
        && !password.chars().any(char::is_control)
        && fits_command(&format!("PASS {password}"));
    if username_ok && password_ok {
        return Ok(());
    }
    Err(Failure::permanent(FailureReason::InvalidLogin))
}

/// Writes one command and reads its status line. Any I/O failure leaves the
/// stream at an unknown position, so the session is marked broken.
async fn exchange(conn: &mut Conn, line: &str, budget: Duration) -> Result<Status, Failure> {
    if conn.broken {
        return Err(protocol());
    }
    let result = async {
        conn.write(line, budget).await?;
        conn.status(budget).await
    }
    .await;
    match result {
        Ok(status) => Ok(status),
        Err(error) => {
            conn.broken = true;
            Err(io_outcome(error))
        }
    }
}

/// Reads the lines after a `+OK` up to the terminator, unstuffing them. The
/// terminator is tested before unstuffing: a line that is exactly `.` ends the
/// response; `..` is a stuffed `.`. A line over `max_line_bytes` is a protocol
/// error; a body over `max_bytes` is the caller's limit.
async fn multiline_body(
    conn: &mut Conn,
    max_line_bytes: u64,
    max_bytes: u64,
    data_budget: Duration,
) -> Result<Vec<u8>, Failure> {
    let mut body = Vec::new();
    loop {
        // Always leave room for the terminator itself.
        let remaining = max_bytes.saturating_sub(body.len() as u64).max(3);
        // When the line limit is not below what is left of the total, a line
        // over the cap has hit the total, not the line limit.
        let total_limited = max_line_bytes >= remaining;
        let cap = max_line_bytes.min(remaining);
        let line = match reply::read_line(&mut conn.reader, cap, data_budget).await {
            Ok(line) => line,
            Err(IoFail::Malformed) if total_limited => {
                return Err(broken(conn, FailureReason::TooLarge));
            }
            Err(IoFail::Malformed) => return Err(broken(conn, FailureReason::Protocol)),
            Err(error) => {
                conn.broken = true;
                return Err(io_outcome(error));
            }
        };
        if matches!(line.as_slice(), [b'.', b'\r', b'\n'] | [b'.', b'\n']) {
            return Ok(body);
        }
        match line.strip_prefix(b".") {
            Some(stuffed) => body.extend_from_slice(stuffed),
            None => body.extend_from_slice(&line),
        }
        if body.len() as u64 > max_bytes {
            return Err(broken(conn, FailureReason::TooLarge));
        }
    }
}

/// The non-empty lines of a listing, without their line ends.
fn lines(body: &[u8]) -> Result<Vec<&str>, Failure> {
    let text = std::str::from_utf8(body).map_err(|_| protocol())?;
    Ok(text
        .split('\n')
        .map(|line| line.trim_end_matches('\r').trim())
        .filter(|line| !line.is_empty())
        .collect())
}

fn parse_capa(body: &[u8]) -> Capabilities {
    let mut caps = Capabilities {
        known: true,
        ..Capabilities::default()
    };
    // A CAPA body that is not UTF-8 leaves every capability unknown.
    let Ok(lines) = lines(body) else {
        return caps;
    };
    for line in lines {
        let mut words = line.split_whitespace();
        let Some(keyword) = words.next() else {
            continue;
        };
        match keyword.to_ascii_uppercase().as_str() {
            "STLS" => caps.stls = true,
            "USER" => caps.user = true,
            "TOP" => caps.top = true,
            "UIDL" => caps.uidl = true,
            "RESP-CODES" => caps.resp_codes = true,
            "PIPELINING" => caps.pipelining = true,
            "SASL" => caps.sasl = words.map(|name| name.to_ascii_uppercase()).collect(),
            "LOGIN-DELAY" => caps.login_delay = words.next().and_then(|w| w.parse().ok()),
            "EXPIRE" => caps.expire = words.next().and_then(|w| w.parse().ok()),
            "IMPLEMENTATION" => caps.implementation = Some(words.collect::<Vec<_>>().join(" ")),
            _ => {}
        }
    }
    caps
}

/// Splits `<number> <rest>` at the first space.
fn pair(line: &str) -> Result<(u32, &str), Failure> {
    let (number, rest) = line.split_once(' ').ok_or_else(protocol)?;
    let number = number.parse().map_err(|_| protocol())?;
    Ok((number, rest))
}

fn parse_stat(text: &str) -> Result<Maildrop, Failure> {
    let mut words = text.split_whitespace();
    let messages = words
        .next()
        .and_then(|word| word.parse().ok())
        .ok_or_else(protocol)?;
    let octets = words
        .next()
        .and_then(|word| word.parse().ok())
        .ok_or_else(protocol)?;
    Ok(Maildrop { messages, octets })
}

fn parse_listing(body: &[u8]) -> Result<Vec<Listing>, Failure> {
    lines(body)?
        .iter()
        .map(|line| {
            let (number, octets) = pair(line)?;
            let octets = octets.parse().map_err(|_| protocol())?;
            Ok(Listing { number, octets })
        })
        .collect()
}

fn parse_uidl(body: &[u8]) -> Result<Vec<Uidl>, Failure> {
    lines(body)?
        .iter()
        .map(|line| {
            let (number, uidl) = pair(line)?;
            // RFC 1939 section 7: 1-70 characters from 0x21 to 0x7E.
            let valid = (1..=70).contains(&uidl.len())
                && uidl.bytes().all(|byte| (0x21..=0x7e).contains(&byte));
            if !valid {
                return Err(protocol());
            }
            Ok(Uidl {
                number,
                uidl: uidl.to_owned(),
            })
        })
        .collect()
}

async fn capa(
    conn: &mut Conn,
    command_budget: Duration,
    data_budget: Duration,
) -> Result<Capabilities, Failure> {
    let status = exchange(conn, "CAPA", command_budget).await?;
    match status.indicator {
        Indicator::Ok => {}
        // RFC 2449 section 3: a server without extensions answers -ERR.
        Indicator::Err => return Ok(Capabilities::default()),
        Indicator::Continue => return Err(broken(conn, FailureReason::Protocol)),
    }
    let body = multiline_body(conn, MAX_LINE_BYTES, MAX_LISTING_BYTES, data_budget).await?;
    Ok(parse_capa(&body))
}

async fn connect_and_capa(
    route: &NetRoute,
    login: &Pop3Login,
    timeouts: &Timeouts,
    tls: &TlsSource,
    stack: net::TlsStack,
) -> Result<(Conn, Capabilities), SetupFailure> {
    let stream = net::connect(route, &login.host, login.port)
        .await
        .map_err(net_outcome)?;
    let stream = match login.tls {
        TlsMode::Implicit => tls
            .upgrade(stream, login, stack)
            .await
            .map_err(tls_setup_failure)?,
        // STLS upgrades below; an unencrypted server was chosen explicitly.
        TlsMode::StartTls | TlsMode::Plaintext => stream,
    };
    let mut conn = Conn::new(stream);

    let greeting = conn.status(timeouts.greeting).await.map_err(io_outcome)?;
    match greeting.indicator {
        Indicator::Ok => {}
        Indicator::Err => {
            return Err(err_status(&greeting, login, Stage::Greeting).into());
        }
        Indicator::Continue => return Err(protocol().into()),
    }
    let mut caps = capa(&mut conn, timeouts.command, timeouts.data).await?;

    if login.tls == TlsMode::StartTls {
        if !caps.stls {
            let _ = conn.write("QUIT", timeouts.quit).await;
            return Err(Failure::permanent(FailureReason::TlsUnavailable).into());
        }
        let reply = exchange(&mut conn, "STLS", timeouts.command).await?;
        match reply.indicator {
            Indicator::Ok => {}
            Indicator::Err => return Err(err_status(&reply, login, Stage::Transaction).into()),
            Indicator::Continue => return Err(broken(&mut conn, FailureReason::Protocol).into()),
        }
        // Nothing may follow the +OK until our handshake (RFC 2595 section
        // 4): bytes already buffered were sent in the clear by whoever
        // controls the stream and must not be replayed after the upgrade.
        // Refuse instead of discarding.
        if !conn.reader.buffer().is_empty() {
            return Err(protocol().into());
        }
        let plain = conn.reader.into_inner();
        let secured = tls
            .upgrade(plain, login, stack)
            .await
            .map_err(tls_setup_failure)?;
        conn = Conn::new(secured);
        // Capabilities learned before TLS are discarded, not trusted.
        caps = capa(&mut conn, timeouts.command, timeouts.data).await?;
    }

    Ok((conn, caps))
}

/// Picks one mechanism from `caps` and authenticates. A `-ERR` is a verdict
/// on the credentials, so no second mechanism is tried.
async fn authenticate(
    conn: &mut Conn,
    login: &Pop3Login,
    caps: &Capabilities,
    timeouts: &Timeouts,
) -> Result<(), Failure> {
    let budget = timeouts.command;
    let password = login.password.expose_secret();
    let has = |mechanism: &str| caps.sasl.iter().any(|name| name == mechanism);
    let verdict = |status: &Status| err_status(status, login, Stage::Auth);

    if has("PLAIN") {
        let token = STANDARD.encode(format!("\0{}\0{password}", login.username));
        // RFC 5034 section 4: the command line is bounded, the response line
        // that follows an empty challenge is not.
        let status = if fits_command(&format!("AUTH PLAIN {token}")) {
            exchange(conn, &format!("AUTH PLAIN {token}"), budget).await?
        } else {
            // RFC 5034 section 4: an initial response that would exceed the
            // command length follows an empty challenge instead.
            let first = exchange(conn, "AUTH PLAIN", budget).await?;
            match first.indicator {
                Indicator::Ok => return Ok(()),
                Indicator::Err => return Err(verdict(&first)),
                Indicator::Continue => {}
            }
            exchange(conn, &token, budget).await?
        };
        return match status.indicator {
            Indicator::Ok => Ok(()),
            Indicator::Err => Err(verdict(&status)),
            // The server asked for more after a complete exchange: a
            // violation. Abort it (`*`, RFC 5034 section 4) and fail; no
            // second mechanism is tried.
            Indicator::Continue => {
                let _ = conn.write("*", budget).await;
                Err(broken(conn, FailureReason::Protocol))
            }
        };
    }
    if has("LOGIN") {
        let encoded_user = STANDARD.encode(&login.username);
        let encoded_password = STANDARD.encode(password);
        let first = exchange(conn, "AUTH LOGIN", budget).await?;
        match first.indicator {
            Indicator::Ok => return Ok(()),
            Indicator::Err => return Err(verdict(&first)),
            Indicator::Continue => {}
        }
        let second = exchange(conn, &encoded_user, budget).await?;
        match second.indicator {
            Indicator::Ok => return Ok(()),
            Indicator::Err => return Err(verdict(&second)),
            Indicator::Continue => {}
        }
        let third = exchange(conn, &encoded_password, budget).await?;
        return match third.indicator {
            Indicator::Ok => Ok(()),
            Indicator::Err => Err(verdict(&third)),
            Indicator::Continue => {
                let _ = conn.write("*", budget).await;
                Err(broken(conn, FailureReason::Protocol))
            }
        };
    }
    if caps.user || !caps.known {
        let first = exchange(conn, &format!("USER {}", login.username), budget).await?;
        match first.indicator {
            Indicator::Ok => {}
            Indicator::Err => return Err(verdict(&first)),
            Indicator::Continue => return Err(broken(conn, FailureReason::Protocol)),
        }
        let second = exchange(conn, &format!("PASS {password}"), budget).await?;
        return match second.indicator {
            Indicator::Ok => Ok(()),
            Indicator::Err => Err(verdict(&second)),
            Indicator::Continue => Err(broken(conn, FailureReason::Protocol)),
        };
    }
    Err(Failure::permanent(FailureReason::AuthUnavailable))
}

impl Pop3Client {
    /// Connects, secures, reads the greeting and `CAPA`, then authenticates.
    /// On failure no connection stays open.
    pub(crate) async fn connect(
        route: &NetRoute,
        login: &Pop3Login,
        timeouts: &Timeouts,
        tls: &TlsSource,
    ) -> Result<Self, Failure> {
        validate(login)?;
        let (mut conn, caps) = net::with_tls_fallback(
            &login.host,
            login.port,
            |stack| connect_and_capa(route, login, timeouts, tls, stack),
            |failure: &SetupFailure| failure.tls_incompatible,
        )
        .await
        .map_err(|setup| setup.failure)?;
        // Authentication stays outside the fallback: a credential error must
        // not discard a TLS stack that worked.
        authenticate(&mut conn, login, &caps, timeouts).await?;
        Ok(Self {
            conn,
            login: login.clone(),
            caps,
            timeouts: *timeouts,
        })
    }

    pub(crate) fn capabilities(&self) -> &Capabilities {
        &self.caps
    }

    /// Asks `CAPA` again; after authentication the server may know a more
    /// precise `LOGIN-DELAY` (RFC 2449 section 6.5).
    pub(crate) async fn capa(&mut self) -> Result<(), Failure> {
        let caps = capa(&mut self.conn, self.timeouts.command, self.timeouts.data).await?;
        self.caps = caps;
        Ok(())
    }

    /// Runs a command whose only payload is its status line.
    async fn acknowledge(&mut self, line: &str) -> Result<Status, Failure> {
        let status = exchange(&mut self.conn, line, self.timeouts.command).await?;
        match status.indicator {
            Indicator::Ok => Ok(status),
            Indicator::Err => Err(err_status(&status, &self.login, Stage::Transaction)),
            Indicator::Continue => Err(broken(&mut self.conn, FailureReason::Protocol)),
        }
    }

    /// Runs a command with a multi-line response and returns the unstuffed
    /// body, within `max_bytes`.
    async fn collect(&mut self, line: &str, max_bytes: u64) -> Result<Vec<u8>, Failure> {
        let status = exchange(&mut self.conn, line, self.timeouts.command).await?;
        match status.indicator {
            Indicator::Ok => {}
            Indicator::Err => return Err(err_status(&status, &self.login, Stage::Transaction)),
            Indicator::Continue => return Err(broken(&mut self.conn, FailureReason::Protocol)),
        }
        multiline_body(&mut self.conn, max_bytes, max_bytes, self.timeouts.data).await
    }

    /// Like [`Self::collect`], but an `-ERR` to a capability the server never
    /// advertised means the command is unsupported, not that the server
    /// failed.
    async fn collect_capability(
        &mut self,
        line: &str,
        advertised: bool,
        max_bytes: u64,
    ) -> Result<Vec<u8>, Failure> {
        match self.collect(line, max_bytes).await {
            Err(failure) if failure.reason == FailureReason::Server && !advertised => {
                Err(Failure::permanent(FailureReason::Unsupported))
            }
            other => other,
        }
    }

    /// Like [`Self::collect`], for a listing whose entry lines are bounded by
    /// the status-line limit.
    async fn collect_listing(&mut self, line: &str) -> Result<Vec<u8>, Failure> {
        let status = exchange(&mut self.conn, line, self.timeouts.command).await?;
        match status.indicator {
            Indicator::Ok => {}
            Indicator::Err => return Err(err_status(&status, &self.login, Stage::Transaction)),
            Indicator::Continue => return Err(broken(&mut self.conn, FailureReason::Protocol)),
        }
        multiline_body(
            &mut self.conn,
            MAX_LINE_BYTES,
            MAX_LISTING_BYTES,
            self.timeouts.data,
        )
        .await
    }

    pub(crate) async fn stat(&mut self) -> Result<Maildrop, Failure> {
        let status = self.acknowledge("STAT").await?;
        parse_stat(&status.text)
    }

    pub(crate) async fn list(&mut self) -> Result<Vec<Listing>, Failure> {
        let body = self.collect_listing("LIST").await?;
        parse_listing(&body)
    }

    pub(crate) async fn uidl(&mut self) -> Result<Vec<Uidl>, Failure> {
        let advertised = self.caps.uidl;
        let body = match self.collect_listing("UIDL").await {
            Err(failure) if failure.reason == FailureReason::Server && !advertised => {
                return Err(Failure::permanent(FailureReason::Unsupported));
            }
            other => other?,
        };
        parse_uidl(&body)
    }

    /// The unstuffed raw message, at most `max_bytes`. Check `LIST` first;
    /// a message over the limit leaves the session broken.
    pub(crate) async fn retr(&mut self, number: u32, max_bytes: u64) -> Result<Vec<u8>, Failure> {
        self.collect(&format!("RETR {number}"), max_bytes).await
    }

    /// The headers, a blank line and the first `lines` body lines.
    pub(crate) async fn top(
        &mut self,
        number: u32,
        lines: u32,
        max_bytes: u64,
    ) -> Result<Vec<u8>, Failure> {
        let advertised = self.caps.top;
        self.collect_capability(&format!("TOP {number} {lines}"), advertised, max_bytes)
            .await
    }

    /// Marks a message; it is removed when the session ends with `+OK` to
    /// `QUIT`.
    pub(crate) async fn dele(&mut self, number: u32) -> Result<(), Failure> {
        self.acknowledge(&format!("DELE {number}"))
            .await
            .map(|_| ())
    }

    /// Unmarks every `DELE` of this session.
    pub(crate) async fn rset(&mut self) -> Result<(), Failure> {
        self.acknowledge("RSET").await.map(|_| ())
    }

    pub(crate) async fn noop(&mut self) -> Result<(), Failure> {
        self.acknowledge("NOOP").await.map(|_| ())
    }

    /// Ends the session, committing pending `DELE`s. A `-ERR` leaves whether
    /// they were applied unknown to the caller.
    pub(crate) async fn quit(mut self) -> Result<(), Failure> {
        let status = exchange(&mut self.conn, "QUIT", self.timeouts.quit).await?;
        match status.indicator {
            Indicator::Ok => Ok(()),
            Indicator::Err => Err(err_status(&status, &self.login, Stage::Transaction)),
            Indicator::Continue => Err(broken(&mut self.conn, FailureReason::Protocol)),
        }
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn capa_lines_map_to_capabilities() {
        let body = b"STLS\r\nUSER\r\nTOP\r\nUIDL\r\nRESP-CODES\r\nPIPELINING\r\nSASL PLAIN LOGIN\r\nLOGIN-DELAY 900 USER\r\nEXPIRE 60\r\nIMPLEMENTATION fake\r\nEXPIRE-UNKNOWN\r\n.\r\n";
        // The terminator is consumed by the reader, not the parser.
        let body = &body[..body.len() - 3];
        let caps = parse_capa(body);
        assert!(caps.known);
        assert!(
            caps.stls && caps.user && caps.top && caps.uidl && caps.resp_codes && caps.pipelining
        );
        assert_eq!(caps.sasl, ["PLAIN", "LOGIN"]);
        assert_eq!(caps.login_delay, Some(900));
        assert_eq!(caps.expire, Some(60));
        assert_eq!(caps.implementation.as_deref(), Some("fake"));
    }

    #[test]
    fn capa_variants() {
        let never = parse_capa(b"EXPIRE NEVER\nlogin-delay 30\n");
        assert_eq!(never.expire, None);
        assert_eq!(never.login_delay, Some(30));
        let unknown = parse_capa(b"TOP\r\nIMPLEMENTATION Dovecot ready.\r\n");
        assert!(unknown.top);
        assert!(!unknown.uidl);
        assert_eq!(unknown.implementation.as_deref(), Some("Dovecot ready."));
        let binary = parse_capa(b"\xff\xfe");
        assert!(binary.known);
        assert!(!binary.uidl);
    }

    #[test]
    fn listing_and_uidl_lines_are_parsed_strictly() {
        let listing = parse_listing(b"1 120\r\n2 200\r\n").unwrap();
        assert_eq!(
            listing,
            [
                Listing {
                    number: 1,
                    octets: 120,
                },
                Listing {
                    number: 2,
                    octets: 200,
                },
            ]
        );
        assert!(parse_listing(b"1\r\n").is_err());
        assert!(parse_listing(b"one 2\r\n").is_err());
        assert!(parse_listing(b"1 -5\r\n").is_err());
        assert!(parse_listing(b"\xff").is_err());
        // An empty maildrop: no lines at all.
        assert!(parse_listing(b"").unwrap().is_empty());

        let uidl = parse_uidl(b"1 whqtswO00LwVM18zfFE0Mw1yQjs\r\n2 Zm9v\r\n").unwrap();
        assert_eq!(uidl[0].uidl, "whqtswO00LwVM18zfFE0Mw1yQjs");
        assert_eq!(uidl[1].number, 2);
        assert!(parse_uidl(b"1 has space\r\n").is_err());
        assert!(parse_uidl(b"1 \r\n").is_err());
        assert!(parse_uidl(format!("1 {}\r\n", "a".repeat(71)).as_bytes()).is_err());
        assert_eq!(
            parse_uidl(format!("1 {}\r\n", "a".repeat(70)).as_bytes())
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn stat_needs_two_numbers() {
        assert_eq!(
            parse_stat("2 320").unwrap(),
            Maildrop {
                messages: 2,
                octets: 320,
            }
        );
        assert_eq!(
            parse_stat("0 0").unwrap(),
            Maildrop {
                messages: 0,
                octets: 0,
            }
        );
        assert!(parse_stat("2").is_err());
        assert!(parse_stat("").is_err());
        assert!(parse_stat("a b").is_err());
    }

    #[test]
    fn login_arguments_must_be_printable_single_and_short() {
        let ok = Pop3Login {
            host: "localhost".into(),
            port: 110,
            tls: TlsMode::Plaintext,
            username: "zhang".into(),
            password: SecretValue::new("pass word".into()),
            trusted_certificate: None,
        };
        assert_eq!(validate(&ok), Ok(()));
        // The longest USER and PASS lines that still fit.
        let fits = Pop3Login {
            username: "u".repeat(MAX_COMMAND_BYTES - "USER ".len() - 2),
            password: SecretValue::new("x".repeat(MAX_COMMAND_BYTES - "PASS ".len() - 2)),
            ..ok.clone()
        };
        assert_eq!(validate(&fits), Ok(()));
        for (username, password) in [
            ("", "pw"),
            ("a b", "pw"),
            ("a\u{a0}b", "pw"),
            ("a\r\nPASS x", "pw"),
            ("a\u{7f}", "pw"),
            ("a", ""),
            ("a", "p\nw"),
            ("a", "p\u{0}w"),
        ] {
            let bad = Pop3Login {
                username: username.into(),
                password: SecretValue::new(password.into()),
                ..ok.clone()
            };
            assert_eq!(
                validate(&bad).unwrap_err().reason,
                FailureReason::InvalidLogin,
                "{username:?} / {password:?}"
            );
        }
        for (username, password) in [
            ("u".repeat(249), "pw".to_owned()),
            ("zhang".to_owned(), "x".repeat(249)),
        ] {
            let bad = Pop3Login {
                username,
                password: SecretValue::new(password),
                ..ok.clone()
            };
            assert_eq!(
                validate(&bad).unwrap_err().reason,
                FailureReason::InvalidLogin
            );
        }
    }

    #[test]
    fn errors_sort_into_retryable_and_final() {
        let login = Pop3Login {
            host: String::new(),
            port: 0,
            tls: TlsMode::Plaintext,
            username: "zhang".into(),
            password: SecretValue::new("hunter2".into()),
            trusted_certificate: None,
        };
        let status =
            |text: &str| reply::parse_status(format!("-ERR {text}\r\n").as_bytes()).unwrap();
        let greeting = |text: &str| err_status(&status(text), &login, Stage::Greeting);
        let auth = |text: &str| err_status(&status(text), &login, Stage::Auth);
        let transaction = |text: &str| err_status(&status(text), &login, Stage::Transaction);

        let locked = greeting("[IN-USE] mailbox locked");
        assert_eq!(
            (locked.reason, locked.retryable),
            (FailureReason::Locked, true)
        );
        assert_eq!(locked.text.as_deref(), Some("mailbox locked"));

        let delay = auth("[LOGIN-DELAY] wait");
        assert_eq!(
            (delay.reason, delay.retryable),
            (FailureReason::LoginDelay, true)
        );

        let rejected = auth("[AUTH] invalid credentials");
        assert_eq!(
            (rejected.reason, rejected.retryable),
            (FailureReason::AuthRejected, false)
        );
        let rejected = auth("invalid credentials");
        assert_eq!(rejected.reason, FailureReason::AuthRejected);

        let permanent = transaction("[SYS/PERM] not allowed");
        assert_eq!(
            (permanent.reason, permanent.retryable),
            (FailureReason::Server, false)
        );
        let temporary = transaction("[SYS/TEMP] try later");
        assert_eq!(
            (temporary.reason, temporary.retryable),
            (FailureReason::Server, true)
        );
        // A temporary server problem during authentication is not a verdict.
        let temporary = auth("[SYS/TEMP] try later");
        assert_eq!(
            (temporary.reason, temporary.retryable),
            (FailureReason::Server, true)
        );
        let detail = transaction("[sys/perm/whatever] no");
        assert!(!detail.retryable);
        let plain = transaction("no such message");
        assert_eq!(
            (plain.reason, plain.retryable),
            (FailureReason::Server, true)
        );

        let by_text = greeting("Mailbox is locked");
        assert_eq!(by_text.reason, FailureReason::Locked);
        let code_wins = greeting("[SYS/TEMP] mailbox locked");
        assert_eq!(code_wins.reason, FailureReason::Server);

        let echoed = auth("[AUTH] bad hunter2 aHVudGVyMg==");
        assert_eq!(echoed.text.as_deref(), Some("bad [redacted] [redacted]"));
    }
}
