# privaein

A native Go client for the **age-privacy** feature set of the Serein privacy
branch — with a **GUI** in the same two-pane shape as Serein: conversation
sidebar, live timeline, auto-encrypting composer, encryption contacts and a
proxy-aware voice transport.

```
$ go build -trimpath -ldflags "-s -w" -o privaein ./cmd/privaein   # ~13 MB
$ ./privaein            # opens the window (token + proxy setup inside)
```

Linux builds use Gio: pure-Go windowing on X11/Wayland; the Wayland GPU backend
needs `vulkan-headers` at compile time only. No GTK, no WebKit, no Electron.

## The privacy feature set

- **Device identity** — one age keypair per account, generated on first run,
  stored with `0600` in `~/.config/privaein/keyring.json`.
- **Contacts** — named `age1…` keys managed in the GUI (or CLI); sending to an
  unknown name fails loudly instead of leaking plaintext.
- **Per-chat auto encryption** — the 🔒 chip in the chat header seals every
  message in that chat to the contact list plus your own key, so you still read
  what you sent.
- **Transparent decryption** — incoming armored blocks your key opens render as
  plaintext with a 🔒 marker; blocks from someone else stay untouched.
- **Reported device** — platform/locale/timezone are local keyring fields, so
  accounts on one machine are not linked through identical values.

## Blocked countries: voice through SOCKS5

The login form (or `proxy socks5://HOST:PORT`) routes REST, both Gateways
**and voice media**:

- TCP: RFC 1928 CONNECT.
- UDP media: one RFC 1928 UDP ASSOCIATE per call; discovery probes and RTP
  datagrams are wrapped for the proxy's relay, and the association's control
  stream is held open for the call. A failed association falls back to direct.

Clicking a 🔊 channel joins it and reports what address Discord discovered —
behind a proxy it is the proxy's relay endpoint.

## Milestones

Done: age chat crypto, keyring/contacts/autoenc, SOCKS5 CONNECT + UDP
ASSOCIATE, REST, Gateway with heartbeats and reconnects, voice discovery
through the proxy, `aead_xchacha20_poly1305_rtpsize` media crypto, GUI with
login, sidebar, live timeline, composer and voice checks.

Next, in order: Gateway RESUME (today it re-identifies), voice **DAVE E2EE**
(normal DM/guild calls require DAVE v1; Stage channels already work in
transport-only mode), Opus audio capture/playback (needs an audio backend), and
guild channel caching like Serein's sidebar.

## Boundaries

Unofficial, not endorsed by Discord; automating a normal account violates the
Discord ToS and can end the account. No credential extraction, no challenge
bypass, no telemetry. The token and the age secret key never leave the device
except to Discord's own endpoints and your proxy.
