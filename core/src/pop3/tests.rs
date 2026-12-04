use std::sync::atomic::Ordering;
use std::time::Duration;

use super::fake_server::{self, Message, Mode, Script, Seen, Stage, commands, saw};
use super::*;
use crate::accounts::types::ProxyKind;
use crate::net::test_support::{TestTls, dead_port, fake_socks5, proxy_route};
use crate::secrets::SecretValue;

const PASSWORD: &str = "hunter2";
/// Long enough that `AUTH PLAIN <base64>` exceeds the 255-octet command limit.
const LONG_USER: &str = "uuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuuu";

fn login(port: u16, tls: TlsMode) -> Pop3Login {
    Pop3Login {
        host: "localhost".into(),
        port,
        tls,
        username: "zhang".into(),
        password: SecretValue::new(PASSWORD.into()),
        trusted_certificate: None,
    }
}

fn fast() -> Timeouts {
    Timeouts::for_tests(Duration::from_millis(400))
}

fn tls_for(config: &TestTls) -> TlsSource {
    TlsSource::Test(config.client.clone())
}

fn message(uidl: &str, subject: &str) -> Message {
    let body = format!(
        "From: a@example.test\r\nTo: zhang@example.test\r\nSubject: {subject}\r\n\
         Date: Sat, 06 Dec 2026 01:02:03 +0000\r\nMessage-ID: <{uidl}@example.test>\r\n\
         \r\n.line one\r\nline two\r\n"
    );
    Message {
        uidl: uidl.to_owned(),
        octets: body.len() as u64,
        body: body.into_bytes(),
    }
}

fn three_messages() -> Vec<Message> {
    vec![
        message("uidl-1", "first"),
        message("uidl-2", "second"),
        message("uidl-3", "third"),
    ]
}

struct Run {
    route: NetRoute,
    login: Pop3Login,
    timeouts: Timeouts,
    tls: TlsSource,
}

impl Run {
    fn new(port: u16, tls: TlsMode) -> Self {
        Self {
            route: NetRoute::default(),
            login: login(port, tls),
            timeouts: fast(),
            tls: TlsSource::Platform,
        }
    }

    async fn connect(&self) -> Result<Pop3Client, Failure> {
        Pop3Client::connect(&self.route, &self.login, &self.timeouts, &self.tls).await
    }
}

fn reason_of(failure: Failure) -> (FailureReason, bool) {
    (failure.reason, failure.retryable)
}

/// Waits for the server to have logged `count` entries, for the few commands
/// the client sends without waiting for an answer.
async fn wait_for_log(seen: &fake_server::Seen, count: usize) {
    for _ in 0..200 {
        if seen.lock().unwrap().log.len() >= count {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

const MEBIBYTE: u64 = 1024 * 1024;

// Sessions

#[tokio::test]
async fn a_plain_session_runs_the_maildrop_commands() {
    let (port, seen) = fake_server::start(Script::new(Mode::Plain)).await;
    let mut client = Run::new(port, TlsMode::Plaintext).connect().await.unwrap();
    let caps = client.capabilities();
    assert!(caps.known && caps.user && caps.top && caps.uidl && caps.resp_codes);
    assert_eq!(caps.sasl, ["PLAIN", "LOGIN"]);
    assert!(!caps.stls);
    assert_eq!(
        client.stat().await.unwrap(),
        Maildrop {
            messages: 0,
            octets: 0,
        }
    );
    // An empty maildrop is an empty listing, not an error.
    assert!(client.list().await.unwrap().is_empty());
    assert!(client.uidl().await.unwrap().is_empty());
    client.quit().await.unwrap();
    let log = commands(&seen);
    assert_eq!(
        log,
        [
            "CAPA",
            "AUTH PLAIN",
            "AUTHOK",
            "STAT",
            "LIST",
            "UIDL",
            "QUIT"
        ]
    );
    assert_never_logged(&log);
}

async fn round_trip(mode: Mode, tls_mode: TlsMode, tls: &TestTls) -> Seen {
    let (port, seen) = fake_server::start(Script::new(mode).messages(three_messages())).await;
    let mut run = Run::new(port, tls_mode);
    run.tls = tls_for(tls);
    let mut client = run.connect().await.unwrap();
    let caps = client.capabilities();
    assert!(caps.known && caps.uidl && caps.top, "{tls_mode:?}");
    // Whatever was offered before STLS is not what the session runs with.
    assert!(!caps.stls, "{tls_mode:?}");
    let total: u64 = three_messages().iter().map(|m| m.octets).sum();
    assert_eq!(
        client.stat().await.unwrap(),
        Maildrop {
            messages: 3,
            octets: total,
        }
    );
    let listing = client.list().await.unwrap();
    assert_eq!(
        listing,
        [
            Listing {
                number: 1,
                octets: message("uidl-1", "first").octets
            },
            Listing {
                number: 2,
                octets: message("uidl-2", "second").octets
            },
            Listing {
                number: 3,
                octets: message("uidl-3", "third").octets
            }
        ]
    );
    let uidls = client.uidl().await.unwrap();
    assert_eq!(
        uidls.iter().map(|u| u.uidl.as_str()).collect::<Vec<_>>(),
        ["uidl-1", "uidl-2", "uidl-3"]
    );
    // Dot-stuffed `..` comes back as the `.line one` the sender wrote.
    assert_eq!(
        client.retr(1, MEBIBYTE).await.unwrap(),
        message("uidl-1", "first").body
    );
    let headers = client.top(2, 1, MEBIBYTE).await.unwrap();
    assert!(headers.starts_with(b"From: a@example.test\r\n"));
    assert!(headers.ends_with(b"\r\n\r\n.line one\r\n"), "{headers:?}");
    assert!(
        !headers
            .windows(8)
            .any(|window| window == b"line two".as_slice())
    );
    client.dele(2).await.unwrap();
    client.rset().await.unwrap();
    client.dele(3).await.unwrap();
    client.noop().await.unwrap();
    client.quit().await.unwrap();
    seen
}

#[tokio::test]
async fn a_starttls_session_upgrades_before_any_credential() {
    let tls = TestTls::for_names(&["localhost"]);
    let seen = round_trip(Mode::StartTls(tls.server.clone()), TlsMode::StartTls, &tls).await;
    let state = seen.lock().unwrap();
    assert_eq!(
        state.log,
        [
            "CAPA",
            "STLS",
            "CAPA",
            "AUTH PLAIN",
            "AUTHOK",
            "STAT",
            "LIST",
            "UIDL",
            "RETR 1",
            "TOP 2 1",
            "DELE 2",
            "RSET",
            "DELE 3",
            "NOOP",
            "QUIT",
        ]
    );
    // RSET unmarked 2; only 3 was committed by the +OK to QUIT.
    assert_eq!(state.deleted, [3]);
    assert_never_logged(&state.log);
}

#[tokio::test]
async fn an_implicit_tls_session_skips_stls() {
    let tls = TestTls::for_names(&["localhost"]);
    let seen = round_trip(Mode::Implicit(tls.server.clone()), TlsMode::Implicit, &tls).await;
    let state = seen.lock().unwrap();
    assert_eq!(
        state.log,
        [
            "CAPA",
            "AUTH PLAIN",
            "AUTHOK",
            "STAT",
            "LIST",
            "UIDL",
            "RETR 1",
            "TOP 2 1",
            "DELE 2",
            "RSET",
            "DELE 3",
            "NOOP",
            "QUIT",
        ]
    );
    assert_eq!(state.deleted, [3]);
    assert_never_logged(&state.log);
}

fn assert_never_logged(log: &[String]) {
    let plain = STANDARD.encode(PASSWORD);
    let token = STANDARD.encode(format!("\0zhang\0{PASSWORD}"));
    for entry in log {
        assert!(!entry.contains(PASSWORD), "{entry}");
        assert!(!entry.contains(&plain), "{entry}");
        assert!(!entry.contains(&token), "{entry}");
    }
}

#[tokio::test]
async fn starttls_without_stls_quits_before_any_credential() {
    let tls = TestTls::for_names(&["localhost"]);
    let mut script = Script::new(Mode::StartTls(tls.server.clone()));
    script.offer_stls = false;
    let (port, seen) = fake_server::start(script).await;
    let mut run = Run::new(port, TlsMode::StartTls);
    run.tls = tls_for(&tls);
    let failure = run.connect().await.err().unwrap();
    assert_eq!(reason_of(failure), (FailureReason::TlsUnavailable, false));
    // The QUIT is fire-and-forget; wait for the server to record it.
    wait_for_log(&seen, 2).await;
    assert_eq!(commands(&seen), ["CAPA", "QUIT"]);
}

#[tokio::test]
async fn bytes_after_the_stls_ok_are_refused_as_injection() {
    let tls = TestTls::for_names(&["localhost"]);
    let mut script = Script::new(Mode::StartTls(tls.server.clone()));
    script.inject_after_stls = b"+OK injected\r\n".to_vec();
    let (port, seen) = fake_server::start(script).await;
    let mut run = Run::new(port, TlsMode::StartTls);
    run.tls = tls_for(&tls);
    let failure = run.connect().await.err().unwrap();
    assert_eq!(reason_of(failure), (FailureReason::Protocol, false));
    assert_eq!(commands(&seen), ["CAPA", "STLS"]);
}

#[tokio::test]
async fn a_stls_refusal_after_advertising_it_is_a_server_error() {
    let tls = TestTls::for_names(&["localhost"]);
    let script = Script::new(Mode::StartTls(tls.server.clone()))
        .reply(Stage::Stls, "-ERR [SYS/TEMP] try later");
    let (port, seen) = fake_server::start(script).await;
    let mut run = Run::new(port, TlsMode::StartTls);
    run.tls = tls_for(&tls);
    let failure = run.connect().await.err().unwrap();
    assert_eq!(reason_of(failure.clone()), (FailureReason::Server, true));
    assert_eq!(failure.text.as_deref(), Some("try later"));
    assert_eq!(commands(&seen), ["CAPA", "STLS"]);
}

// TLS stack and route

#[tokio::test]
async fn a_tls_incompatible_server_is_retried_once_on_the_platform_stack() {
    let tls = TestTls::for_names(&["pop.example.test"]);
    for (starttls, port) in [(false, 2995u16), (true, 2110u16)] {
        let mode = if starttls {
            Mode::StartTls(tls.server.clone())
        } else {
            Mode::Implicit(tls.server.clone())
        };
        let script = Script::new(mode);
        let refusals = script.refuse_handshakes.clone();
        // The first handshake is refused, as by a server sharing no suite.
        refusals.store(1, Ordering::SeqCst);
        let (upstream, seen) = fake_server::start(script).await;
        let (proxy, targets) = fake_socks5(upstream).await;
        let tls_mode = if starttls {
            TlsMode::StartTls
        } else {
            TlsMode::Implicit
        };
        let mut run = Run::new(port, tls_mode);
        // `with_tls_fallback` remembers the stack per (host, port) for the
        // whole process; a port no other test uses keeps it apart.
        run.login.host = "pop.example.test".into();
        run.route = proxy_route(ProxyKind::Socks5, proxy);
        run.tls = tls_for(&tls);
        let client = run.connect().await.unwrap();
        client.quit().await.unwrap();
        let state = seen.lock().unwrap();
        assert_eq!(state.connections, 2, "starttls={starttls}");
        assert_eq!(state.tls_handshakes_refused, 1, "starttls={starttls}");
        drop(state);
        let targets = targets.lock().unwrap().clone();
        assert_eq!(targets.len(), 2, "starttls={starttls}: {targets:?}");
        assert!(
            targets
                .iter()
                .all(|target| target.contains("pop.example.test")),
            "{targets:?}"
        );
    }
}

#[tokio::test]
async fn certificate_failures_never_fall_back() {
    let tls = TestTls::for_names(&["localhost"]);
    let other = TestTls::for_names(&["localhost"]);
    let (port, seen) = fake_server::start(Script::new(Mode::Implicit(tls.server.clone()))).await;
    let mut run = Run::new(port, TlsMode::Implicit);
    // Trusts a different CA: the handshake fails verification, not negotiation.
    run.tls = tls_for(&other);
    let failure = run.connect().await.err().unwrap();
    assert_eq!(reason_of(failure), (FailureReason::TlsVerification, false));
    assert_eq!(seen.lock().unwrap().connections, 1);
}

#[tokio::test]
async fn a_server_that_worked_with_rustls_is_never_downgraded() {
    let tls = TestTls::for_names(&["localhost"]);
    let script = Script::new(Mode::Implicit(tls.server.clone()));
    let refusals = script.refuse_handshakes.clone();
    let (port, seen) = fake_server::start(script).await;
    let mut run = Run::new(port, TlsMode::Implicit);
    run.tls = tls_for(&tls);
    run.connect().await.unwrap().quit().await.unwrap();
    // A forged alert after a rustls success is reported, not retried.
    refusals.store(1, Ordering::SeqCst);
    let failure = run.connect().await.err().unwrap();
    assert_eq!(reason_of(failure), (FailureReason::TlsVerification, false));
    let state = seen.lock().unwrap();
    assert_eq!((state.connections, state.tls_handshakes_refused), (2, 1));
}

#[tokio::test]
async fn authentication_failures_keep_the_working_tls_stack() {
    let tls = TestTls::for_names(&["localhost"]);
    let script = Script::new(Mode::Implicit(tls.server.clone()))
        .reply(Stage::Auth, "-ERR [AUTH] bad credentials hunter2");
    let refusals = script.refuse_handshakes.clone();
    let (port, seen) = fake_server::start(script).await;
    let mut run = Run::new(port, TlsMode::Implicit);
    run.tls = tls_for(&tls);
    let failure = run.connect().await.err().unwrap();
    assert_eq!(
        reason_of(failure.clone()),
        (FailureReason::AuthRejected, false)
    );
    assert_eq!(failure.text.as_deref(), Some("bad credentials [redacted]"));
    // A failed login sends no QUIT: there is nothing to commit.
    assert!(!saw(&seen, "QUIT"));
    // rustls succeeded on TLS, greeting and CAPA, so the endpoint keeps its stack.
    refusals.store(1, Ordering::SeqCst);
    let failure = run.connect().await.err().unwrap();
    assert_eq!(reason_of(failure), (FailureReason::TlsVerification, false));
    let state = seen.lock().unwrap();
    assert_eq!((state.connections, state.tls_handshakes_refused), (2, 1));
}

#[tokio::test]
async fn proxy_failures_never_fall_back_to_a_direct_connection() {
    let (port, seen) = fake_server::start(Script::new(Mode::Plain)).await;
    let mut run = Run::new(port, TlsMode::Plaintext);
    run.route = proxy_route(ProxyKind::Socks5, dead_port().await);
    let failure = run.connect().await.err().unwrap();
    assert_eq!(reason_of(failure), (FailureReason::Proxy, true));
    assert_eq!(seen.lock().unwrap().connections, 0);
}

// Authentication

#[tokio::test]
async fn login_and_user_pass_paths_authenticate() {
    let (port, seen) = fake_server::start(Script::new(Mode::Plain).capabilities(vec![
        "USER",
        "UIDL",
        "SASL LOGIN",
    ]))
    .await;
    let client = Run::new(port, TlsMode::Plaintext).connect().await.unwrap();
    client.quit().await.unwrap();
    let log = commands(&seen);
    assert_eq!(
        log,
        [
            "CAPA",
            "AUTH LOGIN",
            "AUTH-LINE",
            "AUTH-LINE",
            "AUTHOK",
            "QUIT"
        ]
    );
    assert_never_logged(&log);

    let (port, seen) =
        fake_server::start(Script::new(Mode::Plain).capabilities(vec!["UIDL", "USER"])).await;
    let client = Run::new(port, TlsMode::Plaintext).connect().await.unwrap();
    client.quit().await.unwrap();
    let log = commands(&seen);
    assert_eq!(log, ["CAPA", "USER zhang", "PASS", "AUTHOK", "QUIT"]);
    assert_never_logged(&log);
}

#[tokio::test]
async fn an_unsupported_mechanism_list_sends_nothing() {
    let (port, seen) = fake_server::start(
        Script::new(Mode::Plain).capabilities(vec!["UIDL", "SASL GSSAPI CRAM-MD5"]),
    )
    .await;
    let failure = Run::new(port, TlsMode::Plaintext)
        .connect()
        .await
        .err()
        .unwrap();
    assert_eq!(reason_of(failure), (FailureReason::AuthUnavailable, false));
    assert_eq!(commands(&seen), ["CAPA"]);
}

#[tokio::test]
async fn a_long_plain_initial_response_follows_an_empty_challenge() {
    let mut script = Script::new(Mode::Plain);
    script.username = LONG_USER;
    let (port, seen) = fake_server::start(script).await;
    let mut run = Run::new(port, TlsMode::Plaintext);
    run.login.username = LONG_USER.into();
    let token = STANDARD.encode(format!("\0{LONG_USER}\0{PASSWORD}"));
    assert!("AUTH PLAIN ".len() + token.len() + 2 > 255);
    let client = run.connect().await.unwrap();
    client.quit().await.unwrap();
    assert_eq!(
        commands(&seen),
        ["CAPA", "AUTH PLAIN", "AUTH-LINE", "AUTHOK", "QUIT"]
    );
}

#[tokio::test]
async fn a_continuation_after_a_complete_exchange_is_aborted() {
    let script = Script::new(Mode::Plain).reply(Stage::Auth, "+ ");
    let (port, seen) = fake_server::start(script).await;
    let failure = Run::new(port, TlsMode::Plaintext)
        .connect()
        .await
        .err()
        .unwrap();
    assert_eq!(reason_of(failure), (FailureReason::Protocol, false));
    // `*` aborts the exchange; no second mechanism is tried, no QUIT.
    wait_for_log(&seen, 3).await;
    assert_eq!(commands(&seen), ["CAPA", "AUTH PLAIN", "*"]);
}

#[tokio::test]
async fn server_errors_are_classified_by_response_code() {
    async fn pass_refusal(reply: &str) -> Failure {
        let script = Script::new(Mode::Plain)
            .capabilities(vec!["USER"])
            .reply(Stage::Pass, reply);
        let (port, _) = fake_server::start(script).await;
        Run::new(port, TlsMode::Plaintext)
            .connect()
            .await
            .err()
            .unwrap()
    }
    let failure = pass_refusal("-ERR [AUTH] invalid credentials").await;
    assert_eq!(
        reason_of(failure.clone()),
        (FailureReason::AuthRejected, false)
    );
    assert_eq!(failure.text.as_deref(), Some("invalid credentials"));

    let failure = pass_refusal("-ERR [SYS/PERM] not allowed").await;
    assert_eq!(reason_of(failure.clone()), (FailureReason::Server, false));
    assert_eq!(failure.text.as_deref(), Some("not allowed"));

    let failure = pass_refusal("-ERR [SYS/TEMP] try later").await;
    assert_eq!(reason_of(failure.clone()), (FailureReason::Server, true));
    assert_eq!(failure.text.as_deref(), Some("try later"));

    let failure = pass_refusal("-ERR [IN-USE] mailbox locked").await;
    assert_eq!(reason_of(failure.clone()), (FailureReason::Locked, true));
    assert_eq!(failure.text.as_deref(), Some("mailbox locked"));

    // The response code carries no delay; the seconds come from CAPA.
    let failure = pass_refusal("-ERR [LOGIN-DELAY] too soon").await;
    assert_eq!(
        reason_of(failure.clone()),
        (FailureReason::LoginDelay, true)
    );
    assert_eq!(failure.text.as_deref(), Some("too soon"));

    // Without a response code, the text decides.
    let failure = pass_refusal("-ERR mailbox is LOCKED").await;
    assert_eq!(reason_of(failure.clone()), (FailureReason::Locked, true));
    assert_eq!(failure.text.as_deref(), Some("mailbox is LOCKED"));
}

#[tokio::test]
async fn greeting_errors_are_reported_before_any_command() {
    let script = Script::new(Mode::Plain).reply(Stage::Greeting, "-ERR [SYS/TEMP] starting up");
    let (port, seen) = fake_server::start(script).await;
    let failure = Run::new(port, TlsMode::Plaintext)
        .connect()
        .await
        .err()
        .unwrap();
    assert_eq!(reason_of(failure.clone()), (FailureReason::Server, true));
    assert_eq!(failure.text.as_deref(), Some("starting up"));
    assert!(commands(&seen).is_empty());
}

#[tokio::test]
async fn a_login_that_cannot_be_sent_is_refused_locally() {
    let (port, seen) = fake_server::start(Script::new(Mode::Plain)).await;
    for (username, password) in [("a b", PASSWORD), ("a\r\nPASS x", PASSWORD), ("zhang", "")] {
        let mut run = Run::new(port, TlsMode::Plaintext);
        run.login.username = username.into();
        run.login.password = SecretValue::new(password.into());
        let failure = run.connect().await.err().unwrap();
        assert_eq!(
            reason_of(failure),
            (FailureReason::InvalidLogin, false),
            "{username:?}"
        );
    }
    assert_eq!(seen.lock().unwrap().connections, 0);
}

// Responses

#[tokio::test]
async fn multiline_bodies_are_unstuffed_and_line_ends_kept() {
    let long = format!("X-Long: {}\r\n", "a".repeat(5000));
    let mut body = b"Subject: s\r\n\r\n..dot\r\n.single\r\n...triple\r\n.\r\n".to_vec();
    body.extend_from_slice(long.as_bytes());
    body.extend_from_slice(b"last line\n");
    let message = Message {
        uidl: "uidl-1".into(),
        octets: body.len() as u64,
        body: body.clone(),
    };
    let (port, _) = fake_server::start(Script::new(Mode::Plain).messages(vec![message])).await;
    let mut client = Run::new(port, TlsMode::Plaintext).connect().await.unwrap();
    // `.` alone ends the response; `..`, `...` and a 5000-octet header line
    // are data, and the bare LF of the last line survives.
    assert_eq!(client.retr(1, MEBIBYTE).await.unwrap(), body);
    client.quit().await.unwrap();
}

#[tokio::test]
async fn an_over_long_status_line_is_a_protocol_error() {
    let script = Script::new(Mode::Plain).reply(Stage::Stat, format!("+OK {}", "x".repeat(3000)));
    let (port, _) = fake_server::start(script).await;
    let mut client = Run::new(port, TlsMode::Plaintext).connect().await.unwrap();
    let failure = client.stat().await.err().unwrap();
    assert_eq!(reason_of(failure), (FailureReason::Protocol, false));
    assert_eq!(
        reason_of(client.stat().await.err().unwrap()).0,
        FailureReason::Protocol
    );
}

#[tokio::test]
async fn a_response_cut_off_before_its_terminator_is_a_network_error() {
    let mut script = Script::new(Mode::Plain).messages(three_messages());
    script.drop_before_terminator = Some(Stage::Retr);
    let (port, seen) = fake_server::start(script).await;
    let mut client = Run::new(port, TlsMode::Plaintext).connect().await.unwrap();
    let failure = client.retr(1, MEBIBYTE).await.err().unwrap();
    assert_eq!(reason_of(failure), (FailureReason::Network, true));
    // The session is broken: nothing more is written, not even QUIT.
    assert_eq!(
        reason_of(client.stat().await.err().unwrap()).0,
        FailureReason::Protocol
    );
    drop(client);
    assert!(!saw(&seen, "QUIT"));
}

#[tokio::test]
async fn a_message_over_the_limit_leaves_the_session_broken() {
    // The server under-reports the size, so RETR is attempted.
    let big = Message {
        uidl: "big".into(),
        octets: 10,
        body: vec![b'x'; 5000],
    };
    let (port, seen) = fake_server::start(Script::new(Mode::Plain).messages(vec![big])).await;
    let mut client = Run::new(port, TlsMode::Plaintext).connect().await.unwrap();
    assert_eq!(client.list().await.unwrap()[0].octets, 10);
    let failure = client.retr(1, 1000).await.err().unwrap();
    assert_eq!(reason_of(failure), (FailureReason::TooLarge, false));
    assert_eq!(
        reason_of(client.stat().await.err().unwrap()).0,
        FailureReason::Protocol
    );
    drop(client);
    let log = commands(&seen);
    assert_eq!(log, ["CAPA", "AUTH PLAIN", "AUTHOK", "LIST", "RETR 1"]);
}

#[tokio::test]
async fn a_server_without_capa_still_takes_user_pass() {
    let mut script = Script::new(Mode::Plain);
    script.capabilities = None;
    let (port, seen) = fake_server::start(script).await;
    let client = Run::new(port, TlsMode::Plaintext).connect().await.unwrap();
    assert_eq!(client.capabilities(), &Capabilities::default());
    client.quit().await.unwrap();
    assert_eq!(
        commands(&seen),
        ["CAPA", "USER zhang", "PASS", "AUTHOK", "QUIT"]
    );
}

#[tokio::test]
async fn uidl_refused_by_a_server_that_never_advertised_it_is_unsupported() {
    let script = Script::new(Mode::Plain)
        .capabilities(vec!["USER"])
        .reply(Stage::Uidl, "-ERR no uidl here");
    let (port, _) = fake_server::start(script).await;
    let mut client = Run::new(port, TlsMode::Plaintext).connect().await.unwrap();
    assert_eq!(
        reason_of(client.uidl().await.err().unwrap()),
        (FailureReason::Unsupported, false)
    );
}

#[tokio::test]
async fn uidl_refused_by_a_server_that_advertised_it_is_a_server_error() {
    let script = Script::new(Mode::Plain).reply(Stage::Uidl, "-ERR [SYS/TEMP] later");
    let (port, _) = fake_server::start(script).await;
    let mut client = Run::new(port, TlsMode::Plaintext).connect().await.unwrap();
    let failure = client.uidl().await.err().unwrap();
    assert_eq!(reason_of(failure), (FailureReason::Server, true));
    // The session itself is still usable.
    assert_eq!(
        client.stat().await.unwrap(),
        Maildrop {
            messages: 0,
            octets: 0
        }
    );
    client.quit().await.unwrap();
}

#[tokio::test]
async fn top_refused_by_a_server_that_never_advertised_it_is_unsupported() {
    let script = Script::new(Mode::Plain)
        .capabilities(vec!["USER", "UIDL"])
        .reply(Stage::Top, "-ERR no top");
    let (port, _) = fake_server::start(script).await;
    let mut client = Run::new(port, TlsMode::Plaintext).connect().await.unwrap();
    assert_eq!(
        reason_of(client.top(1, 0, MEBIBYTE).await.err().unwrap()),
        (FailureReason::Unsupported, false)
    );
}

#[tokio::test]
async fn a_listing_line_over_the_status_line_limit_is_a_protocol_error() {
    let huge = Message {
        uidl: "u".repeat(3000),
        octets: 1,
        body: b"Subject: s\r\n\r\n".to_vec(),
    };
    let (port, _) = fake_server::start(Script::new(Mode::Plain).messages(vec![huge])).await;
    let mut client = Run::new(port, TlsMode::Plaintext).connect().await.unwrap();
    // LIST lines are short; the UIDL line is not.
    assert_eq!(client.list().await.unwrap().len(), 1);
    let failure = client.uidl().await.err().unwrap();
    assert_eq!(reason_of(failure), (FailureReason::Protocol, false));
}

#[tokio::test]
async fn a_body_cut_off_midway_is_a_network_error() {
    let mut script = Script::new(Mode::Plain).messages(three_messages());
    script.drop_body_after = Some(40);
    let (port, seen) = fake_server::start(script).await;
    let mut client = Run::new(port, TlsMode::Plaintext).connect().await.unwrap();
    let failure = client.retr(1, MEBIBYTE).await.err().unwrap();
    assert_eq!(reason_of(failure), (FailureReason::Network, true));
    assert_eq!(
        reason_of(client.stat().await.err().unwrap()).0,
        FailureReason::Protocol
    );
    drop(client);
    assert!(!saw(&seen, "QUIT"));
}

#[tokio::test]
async fn a_deleted_message_is_no_longer_there_for_retr() {
    let (port, seen) =
        fake_server::start(Script::new(Mode::Plain).messages(three_messages())).await;
    let mut client = Run::new(port, TlsMode::Plaintext).connect().await.unwrap();
    client.dele(1).await.unwrap();
    let failure = client.retr(1, MEBIBYTE).await.err().unwrap();
    assert_eq!(reason_of(failure), (FailureReason::Server, true));
    // A refusal is not a broken session.
    assert_eq!(client.stat().await.unwrap().messages, 2);
    client.quit().await.unwrap();
    assert_eq!(seen.lock().unwrap().deleted, [1]);
}

#[tokio::test]
async fn login_delay_is_read_from_capa() {
    let script = Script::new(Mode::Plain).capabilities(vec!["USER", "UIDL", "LOGIN-DELAY 30"]);
    let (port, _) = fake_server::start(script).await;
    let client = Run::new(port, TlsMode::Plaintext).connect().await.unwrap();
    assert_eq!(client.capabilities().login_delay, Some(30));
    client.quit().await.unwrap();
}

#[tokio::test]
async fn a_refused_quit_is_a_retryable_server_error() {
    let script = Script::new(Mode::Plain)
        .messages(three_messages())
        .reply(Stage::Quit, "-ERR [SYS/TEMP] could not lock maildrop");
    let (port, seen) = fake_server::start(script).await;
    let mut client = Run::new(port, TlsMode::Plaintext).connect().await.unwrap();
    client.dele(1).await.unwrap();
    let failure = client.quit().await.err().unwrap();
    assert_eq!(reason_of(failure), (FailureReason::Server, true));
    assert!(seen.lock().unwrap().deleted.is_empty());
}

// Timeouts and sanitizing

#[tokio::test]
async fn a_stalled_greeting_times_out() {
    let mut script = Script::new(Mode::Plain);
    script.stall = Some(Stage::Greeting);
    let (port, _) = fake_server::start(script).await;
    let failure = Run::new(port, TlsMode::Plaintext)
        .connect()
        .await
        .err()
        .unwrap();
    assert_eq!(reason_of(failure), (FailureReason::Timeout, true));
}

#[tokio::test]
async fn a_body_that_stalls_times_out_and_breaks_the_session() {
    let mut script = Script::new(Mode::Plain).messages(three_messages());
    script.stall_body_after = Some(40);
    let (port, seen) = fake_server::start(script).await;
    let mut client = Run::new(port, TlsMode::Plaintext).connect().await.unwrap();
    let failure = client.retr(1, MEBIBYTE).await.err().unwrap();
    assert_eq!(reason_of(failure), (FailureReason::Timeout, true));
    assert_eq!(
        reason_of(client.stat().await.err().unwrap()).0,
        FailureReason::Protocol
    );
    drop(client);
    assert!(!saw(&seen, "QUIT"));
}

#[tokio::test]
async fn echoed_credentials_never_reach_the_failure_text() {
    for sasl in [true, false] {
        let mut script = Script::new(Mode::Plain);
        script.echo_credentials = true;
        if !sasl {
            script.capabilities = Some(vec!["USER"]);
        }
        let (port, _) = fake_server::start(script).await;
        let mut run = Run::new(port, TlsMode::Plaintext);
        run.login.password = SecretValue::new("wrong password".into());
        let failure = run.connect().await.err().unwrap();
        assert_eq!(reason_of(failure.clone()).0, FailureReason::AuthRejected);
        assert_eq!(
            failure.text.as_deref(),
            Some("invalid credentials [redacted] [redacted]"),
            "sasl={sasl}"
        );
    }
}
