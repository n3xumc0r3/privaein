# privaein

A native Go client for the **age-privacy** feature set of the Serein privacy
branch: age-encrypted direct messages, a device-bound keyring, encryption
contacts, per-chat auto encryption — and a voice transport that reaches Discord
through a SOCKS5 proxy, including UDP media.

One static binary, pure Go, no CGo, no browser stack:

```
$ go build -trimpath -ldflags "-s -w" -o privaein ./cmd/privaein   # ~7.5 MB
```

## The privacy feature set

- **Device identity** — one age keypair per account, generated on first run,
  stored with `0600` in `~/.config/privaein/keyring.json`. `identity new`
  rotates it.
- **Contacts** — named `age1…` keys; sending to an unknown name fails loudly
  instead of leaking plaintext.
- **Per-chat auto encryption** — `autoenc CHANNEL on` seals every message in
  that chat to its contacts plus your own key, so you still read what you sent.
- **Transparent decryption** — incoming armored blocks your key opens are shown
  as plaintext; blocks from someone else stay untouched.
- **Reported device** — platform/locale/timezone are local keyring fields, so
  accounts on one machine are not linked through identical values.

## Blocked countries: voice through SOCKS5

`proxy socks5://HOST:PORT` routes REST, both Gateways **and voice media**:

- TCP: RFC 1928 CONNECT.
- UDP media: one RFC 1928 UDP ASSOCIATE per call; discovery probes and RTP
  datagrams are wrapped for the proxy's relay, and the association's control
  stream is held open for the call. A failed association falls back to direct.

`voicecheck GUILD_ID CHANNEL_ID` joins a channel and prints what address
Discord discovered — behind a proxy it is the proxy's relay endpoint.

## Commands

```
privaein token set TOKEN        # or export PRIVAEIN_TOKEN
privaein proxy socks5://HOST:PORT
privaein pubkey                 # share this with your contacts
privaein contacts add NAME age1…
privaein contacts ls
privaein autoenc CHANNEL_ID on
privaein ls                     # DM conversations
privaein read CHANNEL 20        # decrypted history
privaein send CHANNEL hello     # encrypted when autoenc is on
privaein encsend CHANNEL alice secret words
privaein watch [CHANNEL]        # live timeline
privaein voicecheck GUILD CHANNEL
```

## Milestones

Done: age chat crypto, keyring/contacts/autoenc, SOCKS5 CONNECT + UDP
ASSOCIATE, REST, Gateway with heartbeats and reconnects, voice discovery
through the proxy, `aead_xchacha20_poly1305_rtpsize` media crypto, DM listing.

Next, in order: Gateway RESUME (today it re-identifies), voice **DAVE E2EE**
(normal DM/guild calls require DAVE v1; Stage channels already work in
transport-only mode), Opus audio capture/playback (needs an audio backend), and
a GUI on top of the same packages.

## Boundaries

Unofficial, not endorsed by Discord; automating a normal account violates the
Discord ToS and can end the account. No credential extraction, no challenge
bypass, no telemetry. The token and the age secret key never leave the device
except to Discord's own endpoints and your proxy.
