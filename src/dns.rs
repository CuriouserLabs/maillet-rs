use serde_json::{Value, json};

use crate::config::{Config, Mode};

/// DNS records the operator must publish for a domain.
pub fn instructions(config: &Config, domain: &str, selector: &str, public_key: &str) -> Value {
    let host = &config.server.hostname;
    let spf_note = match config.delivery.mode {
        Mode::Direct => "Authorizes the host that the MX record points to.",
        Mode::Relay => "You send through a relay: also add your relay provider's `include:` mechanism.",
    };
    json!({
        "domain": domain,
        "records": [
            { "type": "A/AAAA", "name": host, "value": "<this server's public IP>",
              "note": "The mail host name must resolve to this server." },
            { "type": "MX", "name": domain, "value": format!("10 {host}."),
              "note": "Routes inbound mail here." },
            { "type": "TXT", "name": domain, "value": "v=spf1 mx -all", "note": spf_note },
            { "type": "TXT", "name": format!("{selector}._domainkey.{domain}"),
              "value": format!("v=DKIM1; k=rsa; p={public_key}"),
              "note": "DKIM public key. Split into 255-character strings if your DNS provider requires it." },
            { "type": "TXT", "name": format!("_dmarc.{domain}"),
              "value": format!("v=DMARC1; p=none; rua=mailto:dmarc@{domain}"),
              "note": "Start with p=none, then move to quarantine or reject. Create the dmarc@ address to receive reports." },
            { "type": "PTR", "name": "<this server's public IP>", "value": format!("{host}."),
              "note": "Reverse DNS, set with your hosting provider. Needed for direct delivery." }
        ]
    })
}
