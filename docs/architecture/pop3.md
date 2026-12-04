# POP3 协议客户端

状态：**Implemented（仅自动测试）：`core/src/pop3/` 的协议层**。本页只覆盖 POP3 客户端协议层——连接、TLS、认证、邮件箱命令与响应解析。账号类型、持久化、同步调度（`Pop3SyncWorker`）、删服策略与 `pop3_uidl_state` 由上游设计文档《本地优先邮件数据模型演进》（GuqierMcl/MailX PR #318，尚未合并）的 Phase 4 定义，**尚未实现**：当前没有任何账号能配置为 POP3，也没有代码路径会建立 POP3 连接。真实 POP3 服务商验证矩阵待 Phase 4 补入[验证指引](../development/validation.md)。

## 1. 定位与边界

- 与 SMTP 相同的做法：在 `net::connect` 打开的字节流上**手写**的小客户端（见 `core/src/smtp/mod.rs`），不引入 POP3 crate。账号路由、代理失败不回退直连、证书验证与 rustls→平台 TLS 栈回退全部留在 `net`（`core/src/net/mod.rs`）。
- 模块私有（`mod pop3;`），不对外导出，只提供 `pub(crate)` API 供将来的同步 worker 调用；不触碰 `accounts`、`storage`、`sync`，也不改任何 DTO。
- **不记日志**（与 SMTP 一致）：服务端文本可能含地址或凭证回显，失败只带消毒、截断后的文本（§5）。
- 一个 `Pop3Client` 就是一条连接。单会话独占（能力矩阵 `single_session_only`）由调用方保证，本层不做跨连接协调。
- 本轮明确不做：
  - **APOP**：需要 MD5（新依赖），在 TLS 之内相对 SASL PLAIN / USER-PASS 没有安全收益；问候里的 APOP 时间戳被忽略。
  - **OAuth / XOAUTH2**：POP3 没有标准，服务商不支持。
  - **CRAM-MD5 / GSSAPI** 等 SASL 机制：只实现 `PLAIN` 与 `LOGIN`；CAPA 只宣告其他机制时返回 `AuthUnavailable`。
  - **PIPELINING**：串行同步不需要。

## 2. 接口

```rust
pub(crate) struct Pop3Login {
    pub host: String,
    pub port: u16,
    pub tls: TlsMode,
    pub username: String,
    pub password: SecretValue,
    /// 用户为该端点信任的唯一证书；系统拒绝它时也接受。
    pub trusted_certificate: Option<net::CertificatePin>,
}

pub(crate) enum TlsSource {
    Platform,
    #[cfg(test)]
    Test(std::sync::Arc<rustls::ClientConfig>),
}

pub(crate) struct Pop3Client { /* 私有 */ }

impl Pop3Client {
    /// 建连、TLS、问候、CAPA、认证；失败时不留下打开的连接。
    pub(crate) async fn connect(
        route: &NetRoute,
        login: &Pop3Login,
        timeouts: &Timeouts,
        tls: &TlsSource,
    ) -> Result<Self, Failure>;
    pub(crate) fn capabilities(&self) -> &Capabilities;
    /// 认证后再发一次 CAPA（RFC 2449 §6.5：LOGIN-DELAY 在认证后可能更准）。
    pub(crate) async fn capa(&mut self) -> Result<(), Failure>;
    pub(crate) async fn stat(&mut self) -> Result<Maildrop, Failure>;
    pub(crate) async fn list(&mut self) -> Result<Vec<Listing>, Failure>;
    pub(crate) async fn uidl(&mut self) -> Result<Vec<Uidl>, Failure>;
    pub(crate) async fn retr(&mut self, number: u32, max_bytes: u64) -> Result<Vec<u8>, Failure>;
    pub(crate) async fn top(&mut self, number: u32, lines: u32, max_bytes: u64) -> Result<Vec<u8>, Failure>;
    pub(crate) async fn dele(&mut self, number: u32) -> Result<(), Failure>;
    pub(crate) async fn rset(&mut self) -> Result<(), Failure>;
    pub(crate) async fn noop(&mut self) -> Result<(), Failure>;
    /// 消费 `self`：`+OK` 后关闭。
    pub(crate) async fn quit(self) -> Result<(), Failure>;
}

pub(crate) struct Maildrop { pub messages: u32, pub octets: u64 }
pub(crate) struct Listing { pub number: u32, pub octets: u64 }
pub(crate) struct Uidl { pub number: u32, pub uidl: String }

pub(crate) struct Capabilities {
    /// 服务器是否回答了 CAPA；false 时其余字段全为空，只保证 USER/PASS。
    pub known: bool,
    pub stls: bool,
    pub user: bool,
    pub top: bool,
    pub uidl: bool,
    pub resp_codes: bool,
    pub pipelining: bool,
    pub sasl: Vec<String>,
    pub login_delay: Option<u32>,
    /// `EXPIRE <n>` 的天数；`NEVER` 或未宣告为 `None`（`Some(0)` = 下载即删）。
    pub expire: Option<u32>,
    pub implementation: Option<String>,
}
```

`Timeouts`、`Failure` 与 `FailureReason` 见 §5、§6。

## 3. 连接与 TLS

`connect` 按 `login.tls` 走三条路径，之后统一进入认证。每一步的预算见 §6。

| `TlsMode` | 流程 | 说明 |
| --- | --- | --- |
| `Implicit` | `net::connect` → TLS → 问候 → `CAPA` | 995 端口的常规用法 |
| `StartTls` | `net::connect` → 问候 → `CAPA` → 无 `STLS` 则 `QUIT` 并返回 `TlsUnavailable` → `STLS` → `+OK` 后读缓冲必须为空 → TLS → 重新 `CAPA` | 与 SMTP `connect_and_ehlo_on` 同一套规则 |
| `Plaintext` | `net::connect` → 问候 → `CAPA` | 用户显式选择的不加密服务器（[网络与安全](network-security.md#用户自定义服务器的危险选项)）；不是任何失败的回退 |

- 整个「连接 + TLS + 问候 + `CAPA`（+ `STLS` + TLS + `CAPA`）」包在 `net::with_tls_fallback` 里：只有 `NetError::is_tls_incompatible()` 才沿同一路由用平台 TLS 栈重试一次；一旦 TLS 之后的问候与 `CAPA` 成功就固定该端点的栈，认证失败不会丢掉可用的 TLS 栈（与 SMTP 的 EHLO 边界一致）。认证在 `with_tls_fallback` 之外。
- **`STLS` 注入防护**（RFC 2595 §4）：`STLS` 的 `+OK` 之后、握手之前，读缓冲里若已有字节，视为注入，返回 `Protocol`，不丢弃、不重放。TLS 之前学到的能力全部丢弃，握手后重新 `CAPA`。
- TLS 之前的问候若为 `-ERR`（服务不可用、邮件箱被锁），返回 `Server` / `Locked`，不尝试认证。
- 信任来源与 SMTP 的 `TlsSource` 相同：生产走 `net::upgrade_tls_on(stream, host, stack, pin)`，测试以 `TlsSource::Test(Arc<rustls::ClientConfig>)` 注入测试 CA（`net::upgrade_tls_with`）；没有跳过验证的变体。

## 4. 认证

- `CAPA` 返回 `-ERR` 表示服务器不支持扩展（RFC 2449 §3）：`Capabilities::known = false`，按「只有 USER/PASS」处理，不算失败。
- **只按能力选一种机制，失败不换机制重试**（与 SMTP 一致）：`-ERR` 是对凭证的判定，换机制只会多记一次失败、触发服务商锁定。
- POP3 的 SASL 规则出自 RFC 5034（取代 RFC 1734）：`+` 续行（`+ SP [base64]`，挑战文本忽略）是 `+OK` / `-ERR` 之外的第三种状态，**只在认证交换中出现**，任一步收到 `+OK` 即成功；`*` 中止交换。命令行上限 255 字节含 CRLF（RFC 2449 §4）。

| 优先级 | 条件 | 命令 |
| --- | --- | --- |
| 1 | `SASL` 含 `PLAIN` | 整行 `AUTH PLAIN <base64("\0user\0pass")>` 不超过 255 字节时直接发；超过则发 `AUTH PLAIN`，收到 `+` 后再发 base64 行 |
| 2 | `SASL` 含 `LOGIN` | `AUTH LOGIN` → `+` → `base64(user)` → `+` → `base64(pass)` |
| 3 | 宣告 `USER`，或 `known == false` | `USER` → `+OK` → `PASS` |
| — | 以上都不满足 | 返回 `AuthUnavailable`，不发送任何凭证 |

- 已带初始响应的 `AUTH PLAIN` 却收到 `+` 属服务器违规：发 `*` 中止，返回 `Protocol`，不换机制。
- 命令行上限 255 字节含 CRLF（RFC 2449 §4）对 `USER` / `PASS` 生效，在建连前校验，超限返回 `InvalidLogin`；SASL 的初始响应放不下时按 RFC 5034 改到空挑战之后发送，续行不受 255 字节约束。
- 凭证只在 TLS 之内或显式 `Plaintext` 下发送；`StartTls` 未升级成功到不了认证这一步。
- 认证阶段的 `-ERR` 按 §5 分类（`[AUTH]` 或无响应码 → `AuthRejected`）。认证失败后不发 `QUIT`（没有待提交的 `DELE`），直接断开。

## 5. 失败分类

```rust
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Failure {
    pub reason: FailureReason,
    /// 自动重试是否有意义，构造时按上表填好。
    pub retryable: bool,
    /// 消毒并截断到 200 字符的服务端文本（`-ERR` 行，去掉 `[响应码]` 前缀），没有则为 `None`。
    pub text: Option<String>,
    /// 仅 `Certificate`：被系统拒绝的服务器证书，供用户决定是否信任。
    pub certificate: Option<Box<net::CertificateDetails>>,
}
impl Failure { pub(crate) fn is_retryable(&self) -> bool; }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FailureReason {
    Connect, Proxy, Timeout, Network, Server, LoginDelay, Locked, Protocol,
    TlsVerification, Certificate, TlsUnavailable, AuthUnavailable, AuthRejected,
    Unsupported, TooLarge,
}
```

| `FailureReason` | 来源 | `retryable` |
| --- | --- | --- |
| `Connect` / `Proxy` | `NetError::Connect` / `Proxy` | 是 |
| `Timeout` | 任何读取超过预算（§6） | 是 |
| `Network` | 会话中断、EOF | 是 |
| `Server` | `-ERR` 无响应码或 `[SYS/TEMP]`；`QUIT` 的 `-ERR` | 是 |
| `Server` | `-ERR [SYS/PERM]` | 否 |
| `LoginDelay` | `-ERR [LOGIN-DELAY]`；`seconds` 取 CAPA 的 `LOGIN-DELAY <n>`，由 `Capabilities::login_delay` 提供，无则 `None` | 是 |
| `Locked` | 问候或认证的 `-ERR [IN-USE]`；无响应码时按文本兜底（§7） | 是 |
| `Protocol` | 无法解析的响应、`STLS` 注入、`AUTH` 违规续行、失效会话 | 否 |
| `TlsVerification` | TLS 握手或证书验证失败（`NetError::Tls`） | 否 |
| `Certificate` | `NetError::Certificate` | 否 |
| `TlsUnavailable` | `StartTls` 模式但服务器不提供 `STLS` | 否 |
| `AuthUnavailable` | 没有可用的认证机制 | 否 |
| `AuthRejected` | 认证被拒（`[AUTH]` 或无响应码） | 否 |
| `InvalidLogin` | 用户名为空、含空白或控制字符，密码为空或含控制字符；或 `USER` / `PASS` 命令行会超过 255 字节。全部在发出任何字节之前拒绝（命令注入防护） | 否 |
| `Unsupported` | `UIDL` / `TOP` 回 `-ERR` 且 CAPA 未宣告该能力（或 `known == false`）；已宣告则为可重试的 `Server` | 否 |
| `TooLarge` | `RETR` / `TOP` 超过调用方上限，或 `CAPA` / `LIST` / `UIDL` 响应超过 64 MiB | 否 |

- **会话失效**：凡读取超时、I/O 错误、EOF、`Protocol`、`TooLarge`（半行或半个响应已被消费，无法重新同步）都使会话失效——之后的任何命令（包括 `QUIT`）返回 `Protocol`，不再向流写入字节。只有完整读到 `-ERR` 状态行（`Server` / `Locked` / `LoginDelay` / `AuthRejected` / `Unsupported`）不影响可用性。
- 断开而不 `QUIT` 使服务器丢弃全部待提交的 `DELE`（RFC 1939 §5），这是安全方向。**取消 = 丢弃 `Pop3Client`**（直接断开，不发 `QUIT` / `RSET`）。
- 文本消毒与 `smtp::reply::sanitize` 同一套规则：屏蔽明文密码、`b64(password)`、`b64("\0user\0pass")`、`b64(user)`（`AUTH LOGIN` 续行），并沿用 `mask_encoded_tokens` 的通用解码屏蔽（任何 ≥16 字符、解码后含密码或用户名的 base64 形态的 token）；用户名明文不屏蔽；控制字符压成空格、折叠空白、截断到 200 字符。

## 6. 超时

| 预算 | 默认 | 覆盖 |
| --- | --- | --- |
| `greeting` | 60 s | 连接后到问候行 |
| `command` | 120 s | 每条命令到状态行（含 `RETR` / `TOP` 的 `+OK`、认证交换的每一步） |
| `data` | 60 s | 多行响应中**两个字节之间**的最长间隔，每读到字节即重新计时；不是总上限，慢而不停的传输不受限（与 SMTP `data_write` 同理） |
| `quit` | 5 s | `QUIT` |

测试用 `Timeouts::for_tests(each)` 统一缩短（`#[cfg(test)]`）。TCP 连接与 TLS 握手的预算由 `net::CONNECT_TIMEOUT` 决定。

## 7. 响应解析

- **状态行**只认 `+OK` 与 `-ERR`（RFC 1939 §3），其后可跟一个空格和文本；最多 2048 字节。不以 `\n` 结束：因 EOF → `Network`，因超长截断 → `Protocol`；内容不是状态行 → `Protocol`。行尾容忍裸 LF。
- **多行响应**（`CAPA`、`LIST`、`UIDL`、`RETR`、`TOP`）：状态行之后直到只含一个 `.` 的终止行；**先判终止、再解填充**——行首 `..` 还原为 `.`，`.` 行才是终止（RFC 1939 §3）。原始行尾（CRLF 或 LF）原样保留，只去掉终止行的 `CRLF`。EOF 先于终止行 → `Network`。
- 单行 2048 字节只约束状态行与 `CAPA` / `LIST` / `UIDL` 的条目行；`RETR` / `TOP` 的正文行只受调用方传入的总上限。
- `CAPA` / `LIST` / `UIDL` 响应总计上限 64 MiB，超过 → `TooLarge` 并使会话失效（§5）。
- `LIST` 每行 `<n> <octets>`；`UIDL` 每行 `<n> <uidl>`，`uidl` 为 1–70 个 0x21–0x7E 字符且不含空格（RFC 1939 §7 UIDL）；越界 → `Protocol`。序号 `n` 从 1 起（`u32`），越界由服务器以 `-ERR` 回答，本层不预判。重复的 `uidl` 原样返回，由调用方判定（上游设计文档 §3.5 的 UIDL 漂移合并）。
- `CAPA` 条目（RFC 2449，大小写不敏感，未知能力忽略）：`STLS`、`USER`、`TOP`、`UIDL`、`SASL <mech…>`（机制名大写保存）、`RESP-CODES`、`PIPELINING`、`LOGIN-DELAY <n> [USER]`（`USER` 忽略）、`EXPIRE <n|NEVER> [USER]`、`IMPLEMENTATION <x>`。
- **响应码**（RFC 2449 §8、RFC 3206）：`-ERR [XXX] text` 中方括号内不含空格才算响应码，大小写不敏感，只取前两段（`[SYS/PERM/whatever]` 按 `SYS/PERM`），未知响应码忽略：`IN-USE` → `Locked`；`LOGIN-DELAY` → `LoginDelay`（响应码本身不带秒数）；`SYS/TEMP` → 可重试的 `Server`；`SYS/PERM` → 不可重试的 `Server`；`AUTH` → `AuthRejected`（认证阶段）或可重试的 `Server`（其他阶段）。
- **`Locked` 的文本兜底**只在无响应码时生效：去掉 `[...]` 后的文本不区分大小写包含 `lock`、`in-use`、`in use`、`busy` 之一（Thunderbird 的同类判定；`lock` 会命中 `blocked`，可接受）。
- `-ERR` 文本中的 `[响应码]` 前缀不进入 `Failure.text`。

## 8. 命令语义

| 命令 | 期望响应 | 备注 |
| --- | --- | --- |
| `STAT` | `+OK <n> <m>` | `Maildrop { messages, octets }`；两个数字缺失 → `Protocol` |
| `LIST` | 多行 | `Vec<Listing>`；空邮件箱的服务器可能回 `+OK no messages` 后直接终止行 |
| `UIDL` | 多行 | `Vec<Uidl>` |
| `RETR <n>` | 多行 | 解填充后的原始 RFC 5322 字节 |
| `TOP <n> <k>` | 多行 | 信头 + 空行 + 正文前 k 行，同样解填充 |
| `DELE <n>` | `+OK` | 只在 `QUIT` 后生效（RFC 1939 §5） |
| `RSET` | `+OK` | 撤销本会话全部 `DELE` |
| `NOOP` | `+OK` | 保活与锁箱探测 |
| `QUIT` | `+OK` | `-ERR` → 可重试的 `Server`，调用方按「已发出的 `DELE` 结果未知」处理（两段确认以次轮 `UIDL` 为准） |

## 9. 测试

`core/src/pop3/fake_server.rs` 是只监听 127.0.0.1 的脚本化 POP3 服务器（仿 `smtp/fake_server.rs`）：`Mode::{Plain, StartTls, Implicit}`、可配置的邮件箱条目（序号、尺寸、UIDL、正文）、`CAPA` 能力列表、`Stage` 级别的 canned 回复与停滞、正文发送到一半停滞或断开、`STLS` 后注入字节、`refuse_handshakes`（模拟与 rustls 无公共密码套件）、`Seen` 按序记录命令——`PASS` 与 `AUTH`（含 `AUTH LOGIN` 的两行续行）不记参数。

`core/src/pop3/tests.rs` 至少覆盖：

- 三种 TLS 模式各完成一次「认证 → `STAT` → `LIST` → `UIDL` → `RETR` → `DELE` → `QUIT`」，服务器记录到 `DELE`，`Seen` 不含密码。
- `StartTls` 但服务器不提供 `STLS` → `TlsUnavailable` 且记录到 `QUIT`；`STLS` 后注入字节 → `Protocol` 且没有发出任何凭证。
- 隐式 TLS 握手被拒一次后用平台栈重试成功（`refuse_handshakes = 1`，连接数 2）；`with_tls_fallback` 按 `(host, port)` 进程级记忆已学栈，这类测试用固定端口与专用主机名（同 `smtp/tests.rs` 的 2587 / 2465）。证书验证失败不回退；rustls 成功过的端点不被降级；认证失败仍保留可用的栈。代理失败不回退直连（`NetRoute` 指向 `dead_port`）。
- 认证：`PLAIN`、`LOGIN`、`USER/PASS` 三条路径；只有 `GSSAPI` → `AuthUnavailable` 且未发凭证；超长 `PLAIN` → `AUTH PLAIN` + `+` + base64；带初始响应却回 `+` → 发 `*`、`Protocol`；`-ERR [AUTH]` → `AuthRejected`；认证失败后不发 `QUIT`。
- 响应码：`[IN-USE]` → `Locked`，`[LOGIN-DELAY]` 且 CAPA 含 `LOGIN-DELAY 30` → `LoginDelay`（无参数 → `None`），`[SYS/PERM]` 不可重试，`[SYS/TEMP]` 可重试，无响应码但含 `locked` → `Locked`。
- 多行解析：`..` 还原为 `.`、`.` 行终止、裸 LF 行尾保留、EOF 先于终止行 → `Network`、超长状态行 → `Protocol`、正文行超过 2048 字节正常返回。
- `RETR` 超过上限 → `TooLarge`，之后的 `STAT` 返回 `Protocol`，`Seen` 里没有 `QUIT`；`LIST` 少报尺寸的场景由同一测试覆盖。
- `CAPA` 回 `-ERR` → `known == false`、走 `USER/PASS`；CAPA 未宣告 `UIDL` 而服务器回 `-ERR` → `Unsupported`。
- `QUIT` 回 `-ERR` → 可重试的 `Server`。
- 超时：问候停滞 → `Timeout`；`RETR` 中途停滞超过 `data` 预算 → `Timeout`，之后 `STAT` → `Protocol`、无 `QUIT`。
- 服务端回显密码的 `-ERR` → `Failure.text` 不含密码及其 base64 形态。

## 10. 与 Phase 4 的衔接

Phase 4 的 `Pop3SyncWorker` 在本层之上还需要：按 `LIST` 尺寸与 `MAX_MESSAGE_BYTES` 预判再 `RETR`；超大邮件改用 `TOP n 0` 取信头——`retr` / `top` 超限时**不返回已读的部分字节**，调用方重连后继续；两段 `DELE` / `QUIT` 确认；UIDL 漂移合并；无 UIDL 时的指纹身份（无 TOP 的服务器需流式取头部，本层不提供，Phase 4 另议）；`LOGIN-DELAY` 与 `Locked` 的退避；单会话独占与取消（丢弃 client）。这些都不在本页范围。

## 11. 待上游决定

- `TlsSource`、文本消毒与 `smtp/` 重复，整合时可提升到 `net`；本轮为了不触碰 `smtp/` 保持独立副本。
- §6 的默认预算是参照 SMTP 取的保守值，真实服务商矩阵验证后可调整。
