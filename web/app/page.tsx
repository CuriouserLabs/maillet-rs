import { loadProject, REPO_URL } from "./release";

export const revalidate = 600;

// Fallback figures, measured on the glibc build; a published release replaces them with its own.
const LOCAL = { binary: "9 MiB", idle: "11 MiB", load: "33 MiB" };

const features = [
  ["Your domains", "Addresses, aliases, catch-all, and the exact MX, SPF, DKIM and DMARC records to publish."],
  ["Send", "Direct to MX or through a relay. DKIM signed, queued on disk, retried with exponential backoff."],
  ["Receive", "Built-in SMTP receiver with STARTTLS, inbox API, size and retention limits."],
  ["OTP friendly", "Reusable templates. Sensitive content is purged once delivery finishes, and never logged."],
  ["Locked down", "Per-project keys limited to their own domains, rate limits, quotas, no open relay."],
  ["Boring to run", "One binary, one SQLite file, a systemd unit. No Redis, PostgreSQL or Kafka."],
];

const example = `curl -X POST https://mail.example.com/api/v1/emails/send \\
  -H "authorization: Bearer $MAILLET_KEY" \\
  -H "content-type: application/json" \\
  -d '{
    "from": "login@example.com",
    "to": "user@example.org",
    "template": "otp",
    "variables": { "code": "481516" },
    "expires_in_seconds": 300
  }'`;

const install = `tar -xzf maillet-linux-x86_64.tar.gz && cd maillet
sudo install -m755 maillet /usr/local/bin/
maillet admin-key      # admin key + hash for the config
maillet --config maillet.toml`;

const code = "rounded-lg bg-ink p-5 text-sm leading-6 text-paper";
const h2 = "text-3xl font-bold tracking-tight";

export default async function Home() {
  const { sourcePublic, version, downloads, measured } = await loadProject();
  const x86 = measured.find((m) => m.arch === "x86_64");
  const stats = [
    [x86 ? `${x86.idle_mib} MiB` : LOCAL.idle, "memory at idle"],
    [x86 ? `${x86.after_load_mib} MiB` : LOCAL.load, "after 500 mails in and 500 out"],
    [x86 ? `${x86.binary_mib} MiB` : LOCAL.binary, "single binary"],
  ];

  return (
    <>
      <div className="airmail" />
      <main className="mx-auto max-w-4xl px-6">
        <nav className="flex items-center justify-between py-6 text-sm">
          <span className="text-lg font-bold">✉ Maillet</span>
          <span className="flex gap-6 text-soft">
            <a href="#download">Download</a>
            <a href="#api">API</a>
            {sourcePublic && <a href={REPO_URL}>GitHub</a>}
          </span>
        </nav>

        <header className="py-14">
          <p className="mb-4 font-mono text-sm uppercase tracking-widest text-post">Ultra-lightweight · self-hosted · Rust</p>
          <h1 className="text-5xl font-extrabold leading-tight tracking-tight sm:text-6xl">
            An email service that fits in a corner of your server.
          </h1>
          <p className="mt-6 max-w-2xl text-lg text-soft">
            A small REST API to send OTPs and notifications, and to receive mail on your own domains. A private tool for
            developers, not another hosted platform.
          </p>
          <div className="mt-8 flex flex-wrap gap-3">
            <a href="#download" className="rounded-md bg-post px-6 py-3 font-semibold text-white">Get Maillet</a>
            <a href="#api" className="rounded-md border border-ink px-6 py-3 font-semibold">See the API</a>
          </div>
        </header>

        <section className="grid gap-4 sm:grid-cols-3">
          {stats.map(([value, label]) => (
            <div key={label} className="rounded-lg border border-line bg-card p-6">
              <p className="font-mono text-4xl font-bold text-air">{value}</p>
              <p className="mt-1 text-sm text-soft">{label}</p>
            </div>
          ))}
        </section>
        <p className="mt-3 text-xs text-soft">
          {x86
            ? `Measured on the static x86-64 binary of release ${version}.`
            : "Measured on a 2-core x86-64 Linux machine with a glibc release build."}{" "}
          Measurements, not guarantees: memory grows with concurrent large messages.
        </p>

        <section className="py-20">
          <h2 className={h2}>What is in the box</h2>
          <div className="mt-8 grid gap-4 sm:grid-cols-2">
            {features.map(([title, text]) => (
              <div key={title} className="rounded-lg border border-line bg-card p-6">
                <h3 className="font-semibold">{title}</h3>
                <p className="mt-2 text-sm text-soft">{text}</p>
              </div>
            ))}
          </div>
        </section>

        <section id="api">
          <h2 className={h2}>One request to send a code</h2>
          <p className="mt-3 text-soft">Your app generates and verifies the OTP. Maillet only delivers it.</p>
          <pre className={`mt-6 ${code}`}><code>{example}</code></pre>
          <p className="mt-3 text-sm text-soft">
            A status of <code>sent</code> means the next server accepted the message. Maillet never reports delivery as
            confirmed.
          </p>
        </section>

        <section id="download" className="py-20">
          <h2 className={h2}>Download for Linux</h2>
          {downloads.length > 0 ? (
            <>
              <p className="mt-3 text-soft">Version {version}. Static binaries, built by GitHub Actions.</p>
              <div className="mt-6 grid gap-4 sm:grid-cols-2">
                {downloads.map((d) => (
                  <div key={d.arch} className="rounded-lg border border-line bg-card p-6">
                    <a href={d.url} className="block rounded-md bg-ink px-4 py-3 text-center font-semibold text-paper">
                      {d.arch === "x86_64" ? "x86-64 (Intel, AMD)" : "ARM64 (aarch64)"}
                    </a>
                    <p className="mt-3 text-center text-sm text-soft">
                      {(d.size / 1048576).toFixed(1)} MiB · <a className="underline" href={d.checksum}>SHA-256</a>
                    </p>
                  </div>
                ))}
              </div>
              <pre className={`mt-6 ${code}`}><code>{install}</code></pre>
            </>
          ) : (
            <div className="mt-6 rounded-lg border border-dashed border-ink bg-card p-6">
              <p className="font-semibold">The first public release is not out yet.</p>
              <p className="mt-2 text-sm text-soft">
                Linux builds for x86-64 and ARM64 will appear here as soon as it is published.
              </p>
            </div>
          )}
        </section>

        <section className="pb-20">
          <h2 className={h2}>Before you run it</h2>
          <ul className="mt-6 list-disc space-y-2 pl-5 text-soft">
            <li>Direct delivery needs outbound port 25 and reverse DNS. Otherwise use an SMTP relay.</li>
            <li>No webmail or IMAP, no spam filtering, no attachments on send.</li>
            <li>Early software (0.1): try direct delivery with your own domain before you depend on it.</li>
          </ul>
        </section>

        <footer className="border-t border-line py-8 text-sm text-soft">Maillet · MIT licensed · CuriouserLabs</footer>
      </main>
    </>
  );
}
