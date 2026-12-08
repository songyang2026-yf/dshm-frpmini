# dshm-frpmini

A pure-JavaScript frp client plugin for the DSH host. It gives the
[DSH Console (dsh-console-hm)](https://www.npmjs.com/package/dsh-console-hm) a
**public tunnel on HarmonyOS** without any native binary.

> HarmonyOS can't run `frpc`, so this plugin reimplements the frp client protocol
> in Node and runs inside the DSH host process.

## Why

The DSH Console's "public access / remote pairing" features need `frpc`. On HarmonyOS:

1. `frpc-bootstrap` has no `openharmony-arm64` entry, so auto-download reports `unsupported`;
2. even a manually placed `linux-arm64` frpc is refused by the OS because unsigned
   third-party ELF binaries cannot be executed;
3. the tunnel therefore never starts and the phone can only connect over the LAN.

This plugin bypasses native execution entirely: it speaks the frp client protocol in
plain JavaScript and forwards `frps` traffic to `127.0.0.1:8899` (the Console's LAN server).

## How it works

```
phone (internet) → frps:7000 → [this plugin] → 127.0.0.1:8899 → DSH Console
```

- **Transport**: TCP + TLS (TOFU certificate pinning)
- **Multiplexing**: yamux client (frp defaults to `tcpMux=true`)
- **Control channel**: plaintext Login, then AES-128-CFB
  (key `PBKDF2(token, "frp", 64, 16, sha1)`)
- **Work channels**: one stream per `ReqWorkConn`, `NewWorkConn` → `StartWorkConn`,
  then raw bidirectional forwarding
- **Keepalive**: `Ping` every 25s; 90s control-idle timeout; route self-check every 60s

## Requirements

- DSH / DSHM host (tested with `0.2.3-alpha.2+dshm.1`)
- `dsh-console-hm` installed and enabled (it writes `~/.dsh/dsh-console-tunnel.auto.json`)
- A tunnel config issued by the cloud (`serverAddr`, `authToken`, `customDomains`, `locations`)

## Install

This package is not published to npm yet; copy it into your profile:

```bash
PROFILE=~/.dsh/home/profiles/ondevice
mkdir -p "$PROFILE/node_modules/dshm-frpmini"
cp -r lib cordis.patch.yml package.json "$PROFILE/node_modules/dshm-frpmini/"
```

Then add it to `$PROFILE/package.json`:

```json
{
  "dependencies": {
    "dsh-console-hm": "^0.8.2",
    "dshm-frpmini": "0.1.0"
  },
  "dsh": {
    "profile": {
      "bundles": [
        "@deepseek-ai/dsh-base",
        "@deepseek-ai/dsh-web-app",
        "dsh-console-hm",
        "dshm-frpmini"
      ]
    }
  }
}
```

`dshm-frpmini` must come after `dsh-console-hm`, and DSHM must be restarted.

## Security

- **TOFU certificate pinning**: the frps certificate SHA-256 is stored in
  `~/.dsh/dshm-frpmini-pin.json` (0600). A mismatch aborts the tunnel and stops
  reconnecting. Delete the file to re-pin after a legitimate certificate change.
- **Caps**: DATA frame ≤1MB, message body ≤64KB, send queue ≤8MB, 32 concurrent work
  connections, 5-minute work-connection idle timeout.
- **Config validation**: `serverAddr`, port and `publicUrl` are validated; `publicUrl`
  must be https and belong to `customDomains`.
- **Log**: `~/.dsh/dshm-frpmini.log` (0600), never contains the auth token.

### Known limitations

- frp token authentication is replayable (the protocol has no timestamp window). The
  pin protects the transport; rotate the token by re-binding in the Console panel.
- TOFU trusts the first connection; verify the fingerprint manually if that matters.

## Compatibility

- frp protocol: `0.62.1` (yamux `v0.1.1`)
- Tested on HarmonyOS PC, DSHM `0.2.3-alpha.2+dshm.1`, Node `v26.13.0`

## License

MIT
