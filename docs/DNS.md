# DNS setup

`GET /api/v1/domains/:id/dns` returns the exact values for your server. In these examples
the domain is `example.com`, the mail host `mail.example.com` and the server `203.0.113.10`.

| Record | Name | Value |
|---|---|---|
| A (and AAAA) | `mail.example.com` | `203.0.113.10` |
| MX | `example.com` | `10 mail.example.com.` |
| TXT (SPF) | `example.com` | `v=spf1 mx -all` |
| TXT (DKIM) | `maillet._domainkey.example.com` | `v=DKIM1; k=rsa; p=…` |
| TXT (DMARC) | `_dmarc.example.com` | `v=DMARC1; p=none; rua=mailto:dmarc@example.com` |
| PTR | `203.0.113.10` | `mail.example.com.` |

- **MX** points inbound mail at your server. Port 25 must be reachable.
- **SPF** lists who may send for the domain. Keep a single SPF record. With a relay, add the
  provider's `include:`, for example `v=spf1 mx include:spf.provider.example -all`.
- **DKIM** lets receivers verify Maillet's signature. The key is longer than 255 characters,
  so some DNS panels need it split into several quoted strings in one record.
- **DMARC** tells receivers what to do when SPF and DKIM fail. Start with `p=none`, read the
  reports, then tighten to `quarantine` or `reject`.
- **PTR** (reverse DNS) is set at your hosting provider and should match `server.hostname`.
  Large providers often reject direct mail without it.

Check with:

```sh
dig +short MX example.com
dig +short TXT maillet._domainkey.example.com
dig +short -x 203.0.113.10
```
