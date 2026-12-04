//! A scriptable in-process POP3 server for tests. It listens on 127.0.0.1
//! only and records what it saw in order. Passwords and AUTH arguments never
//! enter the log.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Stage {
    Greeting,
    Capa,
    Stls,
    /// Every point at which the server gives its verdict on credentials.
    Auth,
    User,
    Pass,
    Stat,
    List,
    Uidl,
    Retr,
    Top,
    Dele,
    Rset,
    Noop,
    Quit,
}

impl Stage {
    fn of(keyword: &str) -> Option<Self> {
        Some(match keyword {
            "CAPA" => Self::Capa,
            "STLS" => Self::Stls,
            "AUTH" => Self::Auth,
            "USER" => Self::User,
            "PASS" => Self::Pass,
            "STAT" => Self::Stat,
            "LIST" => Self::List,
            "UIDL" => Self::Uidl,
            "RETR" => Self::Retr,
            "TOP" => Self::Top,
            "DELE" => Self::Dele,
            "RSET" => Self::Rset,
            "NOOP" => Self::Noop,
            "QUIT" => Self::Quit,
            _ => return None,
        })
    }
}

#[derive(Clone)]
pub(crate) enum Mode {
    Plain,
    /// Offers STLS and upgrades with this config.
    StartTls(Arc<rustls::ServerConfig>),
    /// TLS from the first byte.
    Implicit(Arc<rustls::ServerConfig>),
}

/// One message in the maildrop.
#[derive(Clone)]
pub(crate) struct Message {
    pub uidl: String,
    /// The size LIST reports; the body may be larger, as a server that
    /// under-reports would have it.
    pub octets: u64,
    /// Raw RFC 5322 bytes with CRLF line ends, not yet dot-stuffed.
    pub body: Vec<u8>,
}

#[derive(Clone)]
pub(crate) struct Script {
    pub mode: Mode,
    pub offer_stls: bool,
    /// CAPA lines other than STLS; `None` answers CAPA with -ERR.
    pub capabilities: Option<Vec<&'static str>>,
    pub username: &'static str,
    pub password: &'static str,
    /// Repeat the password in rejection texts, to test sanitizing.
    pub echo_credentials: bool,
    pub maildrop: Vec<Message>,
    /// Canned status lines replacing the normal answer at a stage. For
    /// `Auth` the line replaces the verdict, so `+` there asks for more.
    pub replies: HashMap<Stage, String>,
    /// Never answer at this stage.
    pub stall: Option<Stage>,
    /// RETR: send this many bytes of the response, then never finish.
    pub stall_body_after: Option<usize>,
    /// RETR: send this many bytes of the response, then close the connection.
    pub drop_body_after: Option<usize>,
    /// Send everything but the terminator of this stage's response, then
    /// close.
    pub drop_before_terminator: Option<Stage>,
    /// Bytes written in the same segment as the +OK to STLS.
    pub inject_after_stls: Vec<u8>,
    /// The next this-many TLS handshakes (shared across connections) answer
    /// the ClientHello with a `handshake_failure` alert, as a server sharing
    /// no cipher suite with the client does.
    pub refuse_handshakes: Arc<AtomicUsize>,
}

impl Script {
    pub(crate) fn new(mode: Mode) -> Self {
        Self {
            mode,
            offer_stls: true,
            capabilities: Some(vec![
                "USER",
                "TOP",
                "UIDL",
                "RESP-CODES",
                "SASL PLAIN LOGIN",
            ]),
            username: "zhang",
            password: "hunter2",
            echo_credentials: false,
            maildrop: Vec::new(),
            replies: HashMap::new(),
            stall: None,
            stall_body_after: None,
            drop_body_after: None,
            drop_before_terminator: None,
            inject_after_stls: Vec::new(),
            refuse_handshakes: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub(crate) fn reply(mut self, stage: Stage, line: impl Into<String>) -> Self {
        self.replies.insert(stage, line.into());
        self
    }

    pub(crate) fn capabilities(mut self, lines: Vec<&'static str>) -> Self {
        self.capabilities = Some(lines);
        self
    }

    pub(crate) fn messages(mut self, messages: Vec<Message>) -> Self {
        self.maildrop = messages;
        self
    }
}

#[derive(Default, Debug)]
pub(crate) struct SeenInner {
    /// Commands and markers in arrival order. `PASS` and `AUTH <mechanism>`
    /// are logged without arguments; AUTH continuation lines as `AUTH-LINE`.
    pub log: Vec<String>,
    pub auth_username: Option<String>,
    pub connections: usize,
    pub tls_handshakes_failed: usize,
    pub tls_handshakes_refused: usize,
    /// Messages whose deletion a `+OK` to QUIT committed, across connections.
    pub deleted: Vec<u32>,
}

pub(crate) type Seen = Arc<Mutex<SeenInner>>;

pub(crate) fn saw(seen: &Seen, prefix: &str) -> bool {
    seen.lock()
        .unwrap()
        .log
        .iter()
        .any(|entry| entry.starts_with(prefix))
}

pub(crate) fn commands(seen: &Seen) -> Vec<String> {
    seen.lock().unwrap().log.clone()
}

pub(crate) async fn start(script: Script) -> (u16, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Seen::default();
    let record = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            record.lock().unwrap().connections += 1;
            let script = script.clone();
            let record = record.clone();
            tokio::spawn(async move {
                let mut socket = socket;
                if let Mode::Implicit(config) = &script.mode {
                    if refuse_handshake(&mut socket, &script, &record).await {
                        return;
                    }
                    match tokio_rustls::TlsAcceptor::from(config.clone())
                        .accept(socket)
                        .await
                    {
                        Ok(tls) => serve(BufReader::new(Box::new(tls)), script, record).await,
                        Err(_) => record.lock().unwrap().tls_handshakes_failed += 1,
                    }
                } else {
                    serve(BufReader::new(Box::new(socket)), script, record).await;
                }
            });
        }
    });
    (port, seen)
}

/// Consumes one scripted refusal: reads the ClientHello and answers with a
/// fatal `handshake_failure` alert. Returns whether the handshake was refused.
async fn refuse_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    socket: &mut S,
    script: &Script,
    seen: &Seen,
) -> bool {
    let refuse = script
        .refuse_handshakes
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
            left.checked_sub(1)
        })
        .is_ok();
    if refuse {
        let mut hello = [0; 512];
        let _ = socket.read(&mut hello).await;
        let _ = socket
            .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28])
            .await;
        let _ = socket.flush().await;
        seen.lock().unwrap().tls_handshakes_refused += 1;
    }
    refuse
}

trait Duplex: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Duplex for T {}

type Socket = BufReader<Box<dyn Duplex>>;

async fn stall() {
    tokio::time::sleep(Duration::from_secs(3600)).await;
}

async fn serve(socket: Socket, script: Script, seen: Seen) {
    let _ = run(socket, script, seen).await;
}

async fn say(socket: &mut Socket, text: &str) -> std::io::Result<()> {
    socket.get_mut().write_all(text.as_bytes()).await?;
    socket.get_mut().flush().await
}

async fn read_line(socket: &mut Socket) -> std::io::Result<Option<String>> {
    let mut line = String::new();
    Ok((socket.read_line(&mut line).await? > 0).then_some(line))
}

/// An AUTH exchange waiting for its next client line.
#[derive(Clone, Copy)]
enum Pending {
    /// `AUTH PLAIN` without an initial response: the next line is one.
    PlainResponse,
    LoginUsername,
    LoginPassword,
}

fn decode(text: &str) -> String {
    STANDARD
        .decode(text.trim())
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .unwrap_or_default()
}

/// `authzid NUL authcid NUL passwd`.
fn decode_plain(text: &str) -> (String, String) {
    let decoded = decode(text);
    let mut parts = decoded.split('\0');
    let _authzid = parts.next();
    let user = parts.next().unwrap_or_default().to_owned();
    let password = parts.next().unwrap_or_default().to_owned();
    (user, password)
}

/// The verdict on a credential pair. The scripted `Auth` line replaces it,
/// so `+` there keeps the exchange open.
async fn verdict(
    socket: &mut Socket,
    script: &Script,
    seen: &Seen,
    user: &str,
    password: &str,
) -> std::io::Result<()> {
    let accepted = if let Some(reply) = script.replies.get(&Stage::Auth) {
        say(socket, &format!("{reply}\r\n")).await?;
        reply.starts_with("+OK")
    } else if user == script.username && password == script.password {
        say(socket, "+OK maildrop locked and ready\r\n").await?;
        true
    } else {
        let echo = if script.echo_credentials {
            format!(" {password} {}", STANDARD.encode(password))
        } else {
            String::new()
        };
        say(
            socket,
            &format!("-ERR [AUTH] invalid credentials{echo}\r\n"),
        )
        .await?;
        false
    };
    if accepted {
        seen.lock().unwrap().log.push("AUTHOK".to_owned());
    }
    Ok(())
}

/// Adds a dot to every line that starts with one and makes sure the last
/// line ends with CRLF (RFC 1939 section 3).
fn stuff(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 16);
    let mut at_line_start = true;
    for &byte in body {
        if at_line_start && byte == b'.' {
            out.push(b'.');
        }
        at_line_start = byte == b'\n';
        out.push(byte);
    }
    if !out.ends_with(b"\n") {
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// The headers, the blank line and the first `lines` body lines.
fn top(body: &[u8], mut lines: usize) -> Vec<u8> {
    let headers_end = body
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map_or(body.len(), |index| index + 4);
    let mut out = body[..headers_end].to_vec();
    for line in body[headers_end..].split_inclusive(|&byte| byte == b'\n') {
        if lines == 0 {
            break;
        }
        out.extend_from_slice(line);
        lines -= 1;
    }
    out
}

/// The keyword (upper-case) and the rest of a command line.
fn split_command(line: &str) -> (String, Option<String>) {
    match line.split_once(' ') {
        Some((keyword, argument)) => (keyword.to_ascii_uppercase(), Some(argument.to_owned())),
        None => (line.to_ascii_uppercase(), None),
    }
}

async fn run(mut socket: Socket, script: Script, seen: Seen) -> std::io::Result<()> {
    let log = |entry: String| seen.lock().unwrap().log.push(entry);
    let canned = |stage: Stage| script.replies.get(&stage).cloned();

    if script.stall == Some(Stage::Greeting) {
        stall().await;
    }
    let greeting = canned(Stage::Greeting).unwrap_or_else(|| "+OK fake POP3 ready".into());
    say(&mut socket, &format!("{greeting}\r\n")).await?;
    if greeting.starts_with('-') {
        return Ok(());
    }

    let mut starttls = match &script.mode {
        Mode::StartTls(config) => Some(config.clone()),
        _ => None,
    };
    let mut encrypted = matches!(script.mode, Mode::Implicit(_));
    let mut pending: Option<Pending> = None;
    let mut user: Option<String> = None;
    let mut deleted: Vec<u32> = Vec::new();

    while let Some(line) = read_line(&mut socket).await? {
        // Only the line end goes: a password may end with spaces.
        let command = line.trim_end_matches(['\r', '\n']).to_owned();
        let (keyword, argument) = split_command(&command);

        if let Some(waiting_for) = pending.take() {
            log("AUTH-LINE".to_owned());
            match waiting_for {
                Pending::PlainResponse => {
                    let (user, password) = decode_plain(&command);
                    seen.lock().unwrap().auth_username = Some(user.clone());
                    verdict(&mut socket, &script, &seen, &user, &password).await?;
                }
                Pending::LoginUsername => {
                    seen.lock().unwrap().auth_username = Some(decode(&command));
                    say(&mut socket, "+ \r\n").await?;
                    pending = Some(Pending::LoginPassword);
                }
                Pending::LoginPassword => {
                    let user = seen.lock().unwrap().auth_username.clone();
                    let user = user.unwrap_or_default();
                    verdict(&mut socket, &script, &seen, &user, &decode(&command)).await?;
                }
            }
            continue;
        }

        // Only the SASL mechanism name is logged, never a response line.
        let mechanism = argument
            .as_deref()
            .and_then(|text| text.split(' ').next())
            .unwrap_or_default();
        log(if keyword == "PASS" {
            "PASS".to_owned()
        } else if keyword == "AUTH" {
            format!("AUTH {mechanism}")
        } else {
            command.clone()
        });

        if Stage::of(&keyword).is_some_and(|stage| script.stall == Some(stage)) {
            stall().await;
        }

        match keyword.as_str() {
            "CAPA" => {
                if let Some(reply) = canned(Stage::Capa) {
                    say(&mut socket, &format!("{reply}\r\n")).await?;
                    continue;
                }
                let Some(capabilities) = &script.capabilities else {
                    say(&mut socket, "-ERR no extensions\r\n").await?;
                    continue;
                };
                let mut text = String::from("+OK Capability list follows\r\n");
                if starttls.is_some() && !encrypted && script.offer_stls {
                    text.push_str("STLS\r\n");
                }
                for capability in capabilities {
                    text.push_str(capability);
                    text.push_str("\r\n");
                }
                text.push_str(".\r\n");
                say(&mut socket, &text).await?;
            }
            "STLS" => {
                if let Some(reply) = canned(Stage::Stls) {
                    say(&mut socket, &format!("{reply}\r\n")).await?;
                    continue;
                }
                let Some(config) = starttls.take() else {
                    say(&mut socket, "-ERR STLS not available\r\n").await?;
                    continue;
                };
                let mut reply = b"+OK Begin TLS negotiation\r\n".to_vec();
                reply.extend_from_slice(&script.inject_after_stls);
                socket.get_mut().write_all(&reply).await?;
                socket.get_mut().flush().await?;
                let mut plain = socket.into_inner();
                if refuse_handshake(&mut plain, &script, &seen).await {
                    return Ok(());
                }
                match tokio_rustls::TlsAcceptor::from(config).accept(plain).await {
                    Ok(tls) => {
                        socket = BufReader::new(Box::new(tls));
                        encrypted = true;
                    }
                    Err(_) => {
                        seen.lock().unwrap().tls_handshakes_failed += 1;
                        return Ok(());
                    }
                }
            }
            "AUTH" => {
                let argument = argument.as_deref().unwrap_or_default();
                let (mechanism, response) = match argument.split_once(' ') {
                    Some((mechanism, response)) => (Some(mechanism), Some(response)),
                    None if !argument.is_empty() => (Some(argument), None),
                    None => (None, None),
                };
                match (mechanism, response) {
                    (Some("PLAIN"), Some(response)) => {
                        let (user, password) = decode_plain(response);
                        seen.lock().unwrap().auth_username = Some(user.clone());
                        verdict(&mut socket, &script, &seen, &user, &password).await?;
                    }
                    (Some("PLAIN"), None) => {
                        say(&mut socket, "+ \r\n").await?;
                        pending = Some(Pending::PlainResponse);
                    }
                    (Some("LOGIN"), None) => {
                        say(&mut socket, "+ \r\n").await?;
                        pending = Some(Pending::LoginUsername);
                    }
                    _ => say(&mut socket, "-ERR unsupported mechanism\r\n").await?,
                }
            }
            "*" => {
                say(&mut socket, "-ERR [AUTH] authentication aborted\r\n").await?;
            }
            "USER" => {
                let reply = canned(Stage::User).unwrap_or_else(|| "+OK user accepted".into());
                user = argument.clone();
                seen.lock().unwrap().auth_username = argument;
                say(&mut socket, &format!("{reply}\r\n")).await?;
            }
            "PASS" => {
                if let Some(reply) = canned(Stage::Pass) {
                    say(&mut socket, &format!("{reply}\r\n")).await?;
                    continue;
                }
                verdict(
                    &mut socket,
                    &script,
                    &seen,
                    user.as_deref().unwrap_or_default(),
                    argument.as_deref().unwrap_or_default(),
                )
                .await?;
            }
            "STAT" => {
                let live: Vec<&Message> = script
                    .maildrop
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| !deleted.contains(&(*index as u32 + 1)))
                    .map(|(_, message)| message)
                    .collect();
                let octets: u64 = live.iter().map(|message| message.octets).sum();
                let reply = match canned(Stage::Stat) {
                    Some(reply) => reply,
                    None => format!("+OK {} {}", live.len(), octets),
                };
                say(&mut socket, &format!("{reply}\r\n")).await?;
            }
            "LIST" | "UIDL" => {
                let stage = if keyword == "LIST" {
                    Stage::List
                } else {
                    Stage::Uidl
                };
                if let Some(reply) = canned(stage) {
                    say(&mut socket, &format!("{reply}\r\n")).await?;
                    continue;
                }
                let mut text = String::from("+OK listing follows\r\n");
                for (index, message) in script.maildrop.iter().enumerate() {
                    let number = index + 1;
                    if deleted.contains(&(number as u32)) {
                        continue;
                    }
                    if stage == Stage::List {
                        text.push_str(&format!("{number} {}\r\n", message.octets));
                    } else {
                        text.push_str(&format!("{number} {}\r\n", message.uidl));
                    }
                }
                text.push_str(".\r\n");
                say(&mut socket, &text).await?;
            }
            "RETR" | "TOP" => {
                let stage = if keyword == "RETR" {
                    Stage::Retr
                } else {
                    Stage::Top
                };
                if let Some(reply) = canned(stage) {
                    say(&mut socket, &format!("{reply}\r\n")).await?;
                    continue;
                }
                let numbers: Vec<u32> = argument
                    .unwrap_or_default()
                    .split(' ')
                    .map(|word| word.parse().unwrap_or(0))
                    .collect();
                let message = numbers
                    .first()
                    .and_then(|number| usize::try_from(*number).ok())
                    .and_then(|number| number.checked_sub(1))
                    .and_then(|index| script.maildrop.get(index));
                let Some(message) = message else {
                    say(&mut socket, "-ERR no such message\r\n").await?;
                    continue;
                };
                // RFC 1939 section 5: a message marked deleted is no longer there.
                if deleted.contains(&(numbers[0])) {
                    say(&mut socket, "-ERR no such message\r\n").await?;
                    continue;
                }
                let body = if stage == Stage::Retr {
                    stuff(&message.body)
                } else {
                    stuff(&top(
                        &message.body,
                        numbers.get(1).copied().unwrap_or(0) as usize,
                    ))
                };
                let mut text = format!("+OK {} octets\r\n", message.octets).into_bytes();
                text.extend_from_slice(&body);
                if script.drop_before_terminator != Some(stage) {
                    text.extend_from_slice(b".\r\n");
                }
                if let Some(bytes) = script.stall_body_after.filter(|_| stage == Stage::Retr) {
                    socket
                        .get_mut()
                        .write_all(&text[..bytes.min(text.len())])
                        .await?;
                    socket.get_mut().flush().await?;
                    stall().await;
                }
                if let Some(bytes) = script.drop_body_after.filter(|_| stage == Stage::Retr) {
                    socket
                        .get_mut()
                        .write_all(&text[..bytes.min(text.len())])
                        .await?;
                    socket.get_mut().flush().await?;
                    return Ok(());
                }
                socket.get_mut().write_all(&text).await?;
                socket.get_mut().flush().await?;
                if script.drop_before_terminator == Some(stage) {
                    return Ok(());
                }
            }
            "DELE" => {
                if let Some(reply) = canned(Stage::Dele) {
                    say(&mut socket, &format!("{reply}\r\n")).await?;
                    continue;
                }
                let number: u32 = argument.unwrap_or_default().parse().unwrap_or(0);
                if number == 0
                    || number as usize > script.maildrop.len()
                    || deleted.contains(&number)
                {
                    say(&mut socket, "-ERR no such message\r\n").await?;
                } else {
                    deleted.push(number);
                    say(&mut socket, "+OK message deleted\r\n").await?;
                }
            }
            "RSET" => {
                deleted.clear();
                let reply = canned(Stage::Rset).unwrap_or_else(|| "+OK".into());
                say(&mut socket, &format!("{reply}\r\n")).await?;
            }
            "NOOP" => {
                let reply = canned(Stage::Noop).unwrap_or_else(|| "+OK".into());
                say(&mut socket, &format!("{reply}\r\n")).await?;
            }
            "QUIT" => {
                let reply =
                    canned(Stage::Quit).unwrap_or_else(|| "+OK fake POP3 signing off".into());
                if reply.starts_with("+OK") {
                    seen.lock().unwrap().deleted.append(&mut deleted);
                }
                say(&mut socket, &format!("{reply}\r\n")).await?;
                return Ok(());
            }
            _ => {
                say(&mut socket, "-ERR unknown command\r\n").await?;
            }
        }
    }
    Ok(())
}
