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

- **Interactive sign-in** — three paths in the GUI: a **QR code** your phone
  scans (Discord's remote-auth v2 handshake; no password typed anywhere), the
  classic email + password form with the 2FA step (TOTP/SMS/backup), or a pasted
  token. The CLI mirrors it with `privaein login`. A captcha demand on the
  password path is surfaced and the QR path is suggested instead.
- **Device identity** — one age keypair per account, generated on first run,
  stored with `0600` in `~/.config/privaein/keyring.json`.
- **Contacts** — named `age1…` keys managed in the GUI (or CLI); sending to an
  unknown name fails loudly instead of leaking plaintext.
- **Per-chat auto encryption** — the 🔒 chip in the chat header seals every
  message in that chat to the contact list plus your own key, so you still read
  what you sent.
- **Transparent decryption** — incoming armored blocks your key opens render as
  plaintext with a 🔒 marker; blocks from someone else stay untouched.
- **SOCKS5 proxy in the GUI** — set on the login screen or in the Settings
  dialog (sidebar), applied to REST, both Gateways and voice media after a
  reconnect.

## Blocked countries: voice through SOCKS5

The login form (or `proxy socks5://HOST:PORT`) routes REST, both Gateways
**and voice media**:

- TCP: RFC 1928 CONNECT.
- UDP media: one RFC 1928 UDP ASSOCIATE per call; discovery probes and RTP
  datagrams are wrapped for the proxy's relay, and the association's control
  stream is held open for the call. A failed association falls back to direct.

Clicking a 🔊 channel (or `call GUILD_ID CHANNEL_ID`) starts a **full call**:
20 ms Opus frames from the microphone are sealed with
`aead_xchacha20_poly1305_rtpsize` and sent over the proxied path; inbound RTP
is authenticated, decoded, volume-mixed per participant and played back. Mute,
deafen, leave and per-call status live in the chat header / CLI keys.

## Milestones

Done: age chat crypto, keyring/contacts/autoenc, SOCKS5 CONNECT + UDP
ASSOCIATE, REST, Gateway with heartbeats and reconnects, voice discovery
through the proxy, transport media crypto, Opus capture/playback, speaking
states, participant tracking, GUI with login, sidebar, live timeline, composer
and call controls, and **DAVE end-to-end encryption** via a static link of
Discord's reference libdave (vendored `third_party/dave`, MIT): key package
exchange, proposals/commit/welcome handling, per-user key ratchets, epoch
transitions with op 23/31 acks and recovery resets, per-frame AES-GCM media
encryption.

Next, in order: Gateway RESUME (today it re-identifies), voice gateway RESUME,
RTCP feedback for video, guild channel caching like Serein's sidebar, and live
DAVE interop verification (the binding passes local session round trips; real
calls need an owner session per the project's testing policy).

Audio backend: miniaudio (vendored) and libopus via hraban/opus — build needs a
C compiler, `vulkan-headers` for the Wayland GUI, and `opus` runtime package.

## Licenses

privaein sources are licensed under **0BSD** (see `LICENSE`). The vendored
`third_party/dave` archives keep their own licenses: libdave (MIT), mlspp and
OpenSSL 3 (Apache-2.0).

## Packaging

- **Arch**: `cd packaging/arch && ./build.sh`, then
  `doas pacman -U privaein-*.pkg.tar.zst`. Builds from git (the script
  overrides the source to the local checkout), runs the package check tests.
- **Flatpak (local)**: install the freedesktop 24.08 runtime, SDK and the
  golang SDK extension, then `./packaging/flatpak/build.sh` — the manifest
  builds libopus and the Go binary from the local checkout and installs the
  desktop entry, icon and metainfo; run with
  `flatpak run io.github.n3xumc0r3.Privaein`.

## Boundaries

Unofficial, not endorsed by Discord; automating a normal account violates the
Discord ToS and can end the account. No credential extraction, no challenge
bypass, no telemetry. The token and the age secret key never leave the device
except to Discord's own endpoints and your proxy.
