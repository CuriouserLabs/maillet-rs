use std::{io, net::IpAddr, time::Duration};

use mail_parser::MessageParser;
use sqlx::Row;
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
    sync::watch,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

use crate::{AppState, util};

const MAX_COMMAND: usize = 1024;
const MAX_DATA_LINE: usize = 16 * 1024;

struct Line {
    bytes: Vec<u8>,
    /// The line was longer than the limit; the excess was discarded.
    truncated: bool,
}

/// Reads through the next LF, never buffering more than `max` bytes.
async fn read_line<R: AsyncBufRead + Unpin>(reader: &mut R, max: usize) -> io::Result<Option<Line>> {
    let mut line = Line {
        bytes: Vec::new(),
        truncated: false,
    };
    loop {
        let buffer = reader.fill_buf().await?;
        if buffer.is_empty() {
            return Ok(None);
        }
        let end = buffer.iter().position(|b| *b == b'\n').map(|i| i + 1);
        let take = end.unwrap_or(buffer.len());
        let room = max.saturating_sub(line.bytes.len());
        line.bytes.extend_from_slice(&buffer[..take.min(room)]);
        line.truncated |= take > room;
        reader.consume(take);
        if end.is_some() {
            return Ok(Some(line));
        }
    }
}

async fn reply<W: AsyncWrite + Unpin>(writer: &mut W, text: &str) -> io::Result<()> {
    writer.write_all(format!("{text}\r\n").as_bytes()).await?;
    writer.flush().await
}

/// Extracts the path from `FROM:<a@b> PARAMS` / `TO:<a@b>`.
fn path_argument<'a>(args: &'a str, keyword: &str) -> Option<(&'a str, &'a str)> {
    let head = args.get(..keyword.len())?;
    if !head.eq_ignore_ascii_case(keyword) {
        return None;
    }
    let rest = args[keyword.len()..].trim_start().strip_prefix('<')?;
    let (path, params) = rest.split_once('>')?;
    // Source routes (`@relay:user@host`) are ignored, as RFC 5321 requires.
    let path = if path.starts_with('@') {
        path.split_once(':')?.1
    } else {
        path
    };
    Some((path, params.trim()))
}

/// The mailbox that receives mail for `address`: the address, its alias target, or the catch-all.
pub async fn resolve_mailbox(state: &AppState, address: &str) -> sqlx::Result<Option<String>> {
    let row = sqlx::query(
        "SELECT COALESCE(t.email, a.email) AS mailbox FROM addresses a \
         LEFT JOIN addresses t ON t.id = a.alias_of WHERE a.email = ?1 \
         UNION ALL \
         SELECT COALESCE(t.email, a.email) FROM domains d \
         JOIN addresses a ON a.id = d.catch_all_address_id \
         LEFT JOIN addresses t ON t.id = a.alias_of WHERE d.name = ?2 LIMIT 1",
    )
    .bind(address)
    .bind(util::domain_of(address))
    .fetch_optional(&state.db)
    .await?;
    Ok(row.map(|r| r.get("mailbox")))
}

enum Next {
    Close,
    StartTls,
}

#[derive(Default)]
struct Envelope {
    from: Option<String>,
    /// (recipient as given, mailbox it resolves to)
    recipients: Vec<(String, String)>,
}

pub async fn handle(
    state: AppState,
    stream: TcpStream,
    peer: IpAddr,
    tls: Option<TlsAcceptor>,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut stream = BufReader::new(stream);
    reply(&mut stream, &format!("220 {} ESMTP", state.config.server.hostname)).await?;
    match converse(&state, &mut stream, peer, tls.is_some(), false, &mut shutdown).await? {
        Next::Close => Ok(()),
        Next::StartTls => {
            // Bytes sent before the handshake must never be run as if they were encrypted.
            if !stream.buffer().is_empty() {
                return Ok(());
            }
            let Some(acceptor) = tls else { return Ok(()) };
            reply(&mut stream, "220 2.0.0 ready to start TLS").await?;
            let limit = Duration::from_secs(state.config.smtp.timeout_seconds);
            let secured = timeout(limit, acceptor.accept(stream.into_inner()))
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
            let mut stream = BufReader::new(secured);
            converse(&state, &mut stream, peer, false, true, &mut shutdown).await?;
            stream.shutdown().await
        }
    }
}

async fn converse<S: AsyncRead + AsyncWrite + Unpin>(
    state: &AppState,
    stream: &mut BufReader<S>,
    peer: IpAddr,
    offer_tls: bool,
    secured: bool,
    shutdown: &mut watch::Receiver<bool>,
) -> io::Result<Next> {
    let config = &state.config.smtp;
    let idle = Duration::from_secs(config.timeout_seconds);
    let mut envelope = Envelope::default();
    let mut greeted = false;
    let mut errors = 0;

    loop {
        if errors >= 10 {
            reply(stream, "421 4.7.0 too many errors").await?;
            return Ok(Next::Close);
        }
        let line = tokio::select! {
            line = timeout(idle, read_line(stream, MAX_COMMAND)) => match line {
                Ok(line) => line?,
                Err(_) => { reply(stream, "421 4.4.2 timeout").await?; return Ok(Next::Close) }
            },
            _ = util::stopped(shutdown) => {
                reply(stream, "421 4.3.2 shutting down").await?;
                return Ok(Next::Close);
            }
        };
        let Some(line) = line else { return Ok(Next::Close) };
        if line.truncated {
            errors += 1;
            reply(stream, "500 5.5.2 line too long").await?;
            continue;
        }
        let text = String::from_utf8_lossy(&line.bytes);
        let text = text.trim_end_matches(['\r', '\n']);
        let (verb, args) = text.split_once(' ').unwrap_or((text, ""));
        let response: String = match verb.to_ascii_uppercase().as_str() {
            "EHLO" => {
                greeted = true;
                envelope = Envelope::default();
                let mut lines = vec![
                    state.config.server.hostname.clone(),
                    format!("SIZE {}", config.max_message_bytes),
                    "8BITMIME".into(),
                    "ENHANCEDSTATUSCODES".into(),
                ];
                if offer_tls {
                    lines.push("STARTTLS".into());
                }
                let last = lines.len() - 1;
                lines
                    .iter()
                    .enumerate()
                    .map(|(i, l)| format!("250{}{l}", if i == last { ' ' } else { '-' }))
                    .collect::<Vec<_>>()
                    .join("\r\n")
            }
            "HELO" => {
                greeted = true;
                envelope = Envelope::default();
                format!("250 {}", state.config.server.hostname)
            }
            "STARTTLS" if offer_tls => return Ok(Next::StartTls),
            "MAIL" => match path_argument(args, "FROM:") {
                _ if !greeted => "503 5.5.1 send EHLO first".into(),
                _ if envelope.from.is_some() => "503 5.5.1 sender already given".into(),
                Some((from, params)) => {
                    let too_big = params.split_whitespace().any(|p| {
                        p.len() > 5
                            && p.as_bytes()[..5].eq_ignore_ascii_case(b"SIZE=")
                            && p[5..].parse::<usize>().map_or(true, |n| n > config.max_message_bytes)
                    });
                    let sender = if from.is_empty() {
                        Some(String::new())
                    } else {
                        util::normalize_email(from)
                    };
                    match sender {
                        _ if too_big => "552 5.3.4 message too large".into(),
                        Some(sender) => {
                            envelope.from = Some(sender);
                            "250 2.1.0 ok".into()
                        }
                        None => "553 5.1.7 bad sender address".into(),
                    }
                }
                None => "501 5.5.4 syntax: MAIL FROM:<address>".into(),
            },
            "RCPT" => match path_argument(args, "TO:") {
                _ if envelope.from.is_none() => "503 5.5.1 send MAIL first".into(),
                _ if envelope.recipients.len() >= config.max_recipients => "452 4.5.3 too many recipients".into(),
                Some((to, _)) => match util::normalize_email(to) {
                    Some(to) => match resolve_mailbox(state, &to).await {
                        Ok(Some(mailbox)) => {
                            envelope.recipients.push((to, mailbox));
                            "250 2.1.5 ok".into()
                        }
                        Ok(None) => {
                            errors += 1;
                            "550 5.7.1 no such recipient here; relaying denied".into()
                        }
                        Err(e) => {
                            tracing::error!(error = %e, "recipient lookup failed");
                            "451 4.3.0 try again later".into()
                        }
                    },
                    None => "553 5.1.3 bad recipient address".into(),
                },
                None => "501 5.5.4 syntax: RCPT TO:<address>".into(),
            },
            "DATA" if envelope.recipients.is_empty() => "503 5.5.1 send RCPT first".into(),
            "DATA" => {
                reply(stream, "354 end data with <CR><LF>.<CR><LF>").await?;
                let taken = std::mem::take(&mut envelope);
                match timeout(
                    Duration::from_secs(600),
                    read_data(stream, config.max_message_bytes, idle),
                )
                .await
                {
                    Ok(Ok(Data::Complete(body))) => store(state, taken, body, peer, secured).await,
                    Ok(Ok(Data::TooLarge)) => "552 5.3.4 message too large".into(),
                    Ok(Ok(Data::BadLineEnding)) => "554 5.6.0 bare CR or LF, or line too long".into(),
                    Ok(Ok(Data::Aborted)) => return Ok(Next::Close),
                    Ok(Err(e)) => return Err(e),
                    Err(_) => return Ok(Next::Close),
                }
            }
            "RSET" => {
                envelope = Envelope::default();
                "250 2.0.0 ok".into()
            }
            "NOOP" => "250 2.0.0 ok".into(),
            "VRFY" => "252 2.5.2 cannot verify".into(),
            "QUIT" => {
                reply(stream, "221 2.0.0 bye").await?;
                return Ok(Next::Close);
            }
            _ => {
                errors += 1;
                "502 5.5.2 command not supported".into()
            }
        };
        reply(stream, &response).await?;
    }
}

enum Data {
    Complete(Vec<u8>),
    TooLarge,
    BadLineEnding,
    Aborted,
}

async fn read_data<R: AsyncBufRead + Unpin>(reader: &mut R, max: usize, idle: Duration) -> io::Result<Data> {
    let mut body = Vec::new();
    let (mut total, mut bad, mut too_large) = (0usize, false, false);
    // The DATA command line itself ended in CRLF.
    let mut previous_crlf = true;
    loop {
        let line = timeout(idle, read_line(reader, MAX_DATA_LINE))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        let Some(line) = line else { return Ok(Data::Aborted) };
        // Only CRLF.CRLF ends a message; accepting anything looser allows SMTP smuggling.
        if previous_crlf && line.bytes == b".\r\n" {
            break;
        }
        let crlf = line.bytes.ends_with(b"\r\n");
        let content = &line.bytes[..line.bytes.len().saturating_sub(2)];
        bad |= line.truncated || !crlf || content.contains(&b'\r');
        previous_crlf = crlf;
        total = total.saturating_add(line.bytes.len());
        if total > max.saturating_mul(4) {
            return Ok(Data::Aborted);
        }
        too_large |= total > max;
        if too_large || bad {
            body = Vec::new();
        } else {
            body.extend_from_slice(line.bytes.strip_prefix(b".").unwrap_or(&line.bytes));
        }
    }
    Ok(match (too_large, bad) {
        (true, _) => Data::TooLarge,
        (_, true) => Data::BadLineEnding,
        _ => Data::Complete(body),
    })
}

async fn store(state: &AppState, envelope: Envelope, body: Vec<u8>, peer: IpAddr, secured: bool) -> String {
    let now = util::now();
    let parsed = MessageParser::default().parse(&body);
    let subject = parsed.as_ref().and_then(|m| m.subject()).map(str::to_owned);
    let header_from = parsed
        .as_ref()
        .and_then(|m| m.from())
        .and_then(|a| a.first())
        .and_then(|a| a.address())
        .map(str::to_owned);
    drop(parsed);
    let protocol = if secured { "ESMTPS" } else { "ESMTP" };
    let mut raw = format!(
        "Received: from [{peer}] by {} with {protocol}; unix={now}\r\n",
        state.config.server.hostname
    )
    .into_bytes();
    raw.extend_from_slice(&body);
    drop(body);

    let mut mailboxes: Vec<(&str, &str)> = Vec::new();
    for (rcpt, mailbox) in &envelope.recipients {
        if !mailboxes.iter().any(|(_, m)| m == mailbox) {
            mailboxes.push((rcpt, mailbox));
        }
    }
    let saved: sqlx::Result<()> = async {
        let mut tx = state.db.begin().await?;
        for (rcpt, mailbox) in &mailboxes {
            sqlx::query(
                "INSERT INTO inbound (id, mailbox, rcpt_to, mail_from, header_from, subject, raw, size, received_at) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(util::random_token(16))
            .bind(*mailbox)
            .bind(*rcpt)
            .bind(envelope.from.as_deref().unwrap_or_default())
            .bind(&header_from)
            .bind(&subject)
            .bind(&raw)
            .bind(raw.len() as i64)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await
    }
    .await;
    match saved {
        Ok(()) => {
            tracing::info!(
                recipients = mailboxes.len(),
                bytes = raw.len(),
                tls = secured,
                "message received"
            );
            "250 2.0.0 stored".into()
        }
        Err(e) => {
            tracing::error!(error = %e, "cannot store inbound message");
            "451 4.3.0 cannot store message, try again".into()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn data(input: &[u8]) -> Data {
        read_data(&mut BufReader::new(input), 1000, Duration::from_secs(1))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn dot_unstuffing() {
        assert!(matches!(data(b"a\r\n..b\r\n.\r\n").await, Data::Complete(v) if v == b"a\r\n.b\r\n"));
    }

    #[tokio::test]
    async fn smuggled_terminators_do_not_end_the_message() {
        for input in [
            &b"a\n.\r\nMAIL FROM:<x@y.z>\r\n.\r\n"[..],
            b"a\r\n.\nb\r\n.\r\n",
            b"a\r.\r\nb\r\n.\r\n",
        ] {
            let mut reader = BufReader::new(input);
            let result = read_data(&mut reader, 1000, Duration::from_secs(1)).await.unwrap();
            assert!(matches!(result, Data::BadLineEnding));
            assert!(
                reader.fill_buf().await.unwrap().is_empty(),
                "nothing left to run as a command"
            );
        }
    }

    #[test]
    fn paths() {
        assert_eq!(
            path_argument("FROM:<a@b.co> SIZE=10", "FROM:"),
            Some(("a@b.co", "SIZE=10"))
        );
        assert_eq!(path_argument("to: <@x.y:a@b.co>", "TO:"), Some(("a@b.co", "")));
        assert_eq!(path_argument("FROM a@b.co", "FROM:"), None);
        assert_eq!(path_argument("é", "TO:"), None);
    }
}
