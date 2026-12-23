use std::{net::IpAddr, time::Duration};

use hickory_resolver::{TokioResolver, proto::rr::RData, proto::rr::RecordType};
use lettre::{
    Address, AsyncSmtpTransport, AsyncTransport, Tokio1Executor,
    address::Envelope,
    transport::smtp::{
        authentication::Credentials,
        client::{Tls, TlsParameters},
        extension::ClientId,
    },
};

use crate::config::{Config, DirectTls, Mode, RelayTls};

/// Why an attempt did not succeed. `message` never contains message content.
#[derive(Debug)]
pub struct Failure {
    pub permanent: bool,
    pub code: Option<i64>,
    pub message: &'static str,
}

impl Failure {
    pub fn temporary(message: &'static str) -> Self {
        Self {
            permanent: false,
            code: None,
            message,
        }
    }
    pub fn permanent(message: &'static str) -> Self {
        Self {
            permanent: true,
            code: None,
            message,
        }
    }
}

// Remote reply text is deliberately dropped: it can quote parts of the message.
fn classify(e: lettre::transport::smtp::Error) -> Failure {
    let code = e.status().map(|c| i64::from(u16::from(c)));
    let message = if e.is_permanent() {
        "remote server rejected the message"
    } else if e.is_transient() {
        "remote server reported a temporary failure"
    } else if e.is_timeout() {
        "connection timed out"
    } else if e.is_tls() {
        "TLS negotiation failed"
    } else {
        "connection or protocol error"
    };
    Failure {
        permanent: e.is_permanent(),
        code,
        message,
    }
}

fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || a == 0
                || a >= 240
                || (a == 100 && (64..128).contains(&b)))
        }
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_public(IpAddr::V4(v4)),
            // Global unicast only.
            None => (v6.segments()[0] & 0xe000) == 0x2000,
        },
    }
}

pub struct Transport {
    config: std::sync::Arc<Config>,
    resolver: Option<TokioResolver>,
}

impl Transport {
    pub fn new(config: std::sync::Arc<Config>) -> Result<Self, String> {
        let resolver = match config.delivery.mode {
            Mode::Relay => None,
            Mode::Direct => Some(
                TokioResolver::builder_tokio()
                    .and_then(|b| b.build())
                    .map_err(|e| format!("cannot set up DNS resolver: {e}"))?,
            ),
        };
        Ok(Self { config, resolver })
    }

    pub async fn send(&self, envelope: &Envelope, message: &[u8], to: &Address) -> Result<(), Failure> {
        match self.config.delivery.mode {
            Mode::Relay => self.send_relay(envelope, message).await,
            Mode::Direct => self.send_direct(envelope, message, to.domain()).await,
        }
    }

    fn hello(&self) -> ClientId {
        ClientId::Domain(self.config.server.hostname.clone())
    }

    fn timeout(&self) -> Duration {
        Duration::from_secs(self.config.delivery.timeout_seconds)
    }

    async fn send_relay(&self, envelope: &Envelope, message: &[u8]) -> Result<(), Failure> {
        let relay = self
            .config
            .delivery
            .relay
            .as_ref()
            .ok_or(Failure::temporary("relay not configured"))?;
        let tls = match relay.tls {
            RelayTls::None => Tls::None,
            mode => {
                let parameters = TlsParameters::new(relay.host.clone()).map_err(classify)?;
                if mode == RelayTls::Implicit {
                    Tls::Wrapper(parameters)
                } else {
                    Tls::Required(parameters)
                }
            }
        };
        let mut builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(relay.host.clone())
            .port(relay.port)
            .tls(tls)
            .hello_name(self.hello())
            .timeout(Some(self.timeout()));
        if let (Some(user), Some(password)) = (&relay.username, &relay.password) {
            builder = builder.credentials(Credentials::new(user.clone(), password.clone()));
        }
        builder
            .build()
            .send_raw(envelope, message)
            .await
            .map(|_| ())
            .map_err(classify)
    }

    /// MX hosts in preference order, falling back to the domain itself (RFC 5321 §5.1).
    async fn mail_hosts(&self, resolver: &TokioResolver, domain: &str) -> Result<Vec<String>, Failure> {
        match resolver.lookup(format!("{domain}."), RecordType::MX).await {
            Ok(lookup) => {
                let mut mx: Vec<(u16, String)> = lookup
                    .answers()
                    .iter()
                    .filter_map(|r| match &r.data {
                        RData::MX(mx) => Some((mx.preference, mx.exchange.to_utf8())),
                        _ => None,
                    })
                    .collect();
                mx.sort();
                if mx.iter().any(|(_, host)| host == ".") {
                    return Err(Failure::permanent("recipient domain does not accept mail"));
                }
                if mx.is_empty() {
                    return Ok(vec![domain.to_owned()]);
                }
                Ok(mx
                    .into_iter()
                    .map(|(_, h)| h.trim_end_matches('.').to_owned())
                    .collect())
            }
            Err(e) if e.is_nx_domain() => Err(Failure::permanent("recipient domain does not exist")),
            Err(e) if e.is_no_records_found() => Ok(vec![domain.to_owned()]),
            Err(_) => Err(Failure::temporary("DNS lookup failed")),
        }
    }

    async fn send_direct(&self, envelope: &Envelope, message: &[u8], domain: &str) -> Result<(), Failure> {
        let resolver = self
            .resolver
            .as_ref()
            .ok_or(Failure::temporary("resolver not available"))?;
        let mut last = Failure::temporary("no usable mail server address");
        for host in self.mail_hosts(resolver, domain).await?.into_iter().take(5) {
            let Ok(ips) = resolver.lookup_ip(format!("{host}.")).await else {
                last = Failure::temporary("DNS lookup failed");
                continue;
            };
            let allowed = ips
                .iter()
                .filter(|ip| self.config.delivery.allow_private_destinations || is_public(*ip))
                .take(3);
            for ip in allowed {
                let strict = self.config.delivery.direct_tls == DirectTls::Require;
                // Opportunistic TLS encrypts without verifying, as MTAs conventionally do.
                let parameters = TlsParameters::builder(host.clone())
                    .dangerous_accept_invalid_certs(!strict)
                    .dangerous_accept_invalid_hostnames(false)
                    .build()
                    .map_err(classify)?;
                let mut modes = vec![if strict {
                    Tls::Required(parameters)
                } else {
                    Tls::Opportunistic(parameters)
                }];
                if !strict {
                    // A server with a broken STARTTLS still has to be reachable (RFC 7435).
                    modes.push(Tls::None);
                }
                for tls in modes {
                    let transport = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(ip.to_string())
                        .port(25)
                        .tls(tls)
                        .hello_name(self.hello())
                        .timeout(Some(self.timeout()))
                        .build();
                    match transport.send_raw(envelope, message).await {
                        Ok(_) => return Ok(()),
                        Err(e) => {
                            let tls_failed = e.is_tls();
                            last = classify(e);
                            if last.permanent {
                                return Err(last);
                            }
                            if !tls_failed {
                                break;
                            }
                        }
                    }
                }
            }
        }
        Err(last)
    }
}

#[cfg(test)]
mod tests {
    use super::is_public;

    #[test]
    fn private_and_reserved_addresses_are_not_delivery_targets() {
        for ip in [
            "127.0.0.1",
            "10.0.0.5",
            "192.168.1.1",
            "172.16.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fc00::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "1.1.1.1", "2606:4700::1111"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
    }
}
