# @sylvieisnton/rin-transport

A browser proxy transport that speaks the Rin protocol. It implements
the `ProxyTransport` interface from `@mercuryworkshop/proxy-transports`, so it
can replace a Wisp based transport such as `libcurl-transport`.

HTTP, TLS and WebSocket handling are done by
[libcurl.js](https://github.com/ading2210/libcurl.js). Its sockets are carried as
Rin TCP streams over a single WebSocket to a Rin relay. The Rin protocol itself
is `rin-core`, compiled to WebAssembly.

```
page -> libcurl.js -> rin-core (wasm) -> WebSocket -> rin-server -> destination
```

## Usage

```sh
bun add @sylvieisnton/rin-transport
```

```ts
import { RinClient } from '@sylvieisnton/rin-transport';

const transport = new RinClient({
	url: 'wss://relay.example/chat',
	identityKey: '<relay Ed25519 public key, base64url>',
});
await transport.init();
```

| Option            | Meaning                                                            |
| ----------------- | ------------------------------------------------------------------ |
| `url`             | WebSocket URL of the relay profile.                                |
| `subprotocol`     | WebSocket subprotocol of that profile. Defaults to `binary`.       |
| `identityKey`     | Pinned Ed25519 identity public key of the relay.                   |
| `auth.token`      | Token as printed by `rin-server token`.                            |
| `auth.tokenKey`   | X25519 token public key of the relay.                              |
| `auth.signingKey` | Ed25519 private key that the token is bound to.                    |

Keys are unpadded base64url. Omit `auth` to connect anonymously, which the relay
must permit with `allow_anonymous`.

`check()` resolves if the relay is reachable and accepts the credentials, and
`close()` closes every connection.

## Relay configuration

Browsers reject `rin/1` as a WebSocket subprotocol because `/` is not a token
character. The relay therefore needs an `https-ws` discovery profile with its own
subprotocol, plus a `server_name`:

```json
{
	"server_name": "relay.example",
	"discovery": {
		"endpoints": { "websocket": "wss://relay.example/rin" },
		"profiles": [{ "id": 1, "path": "/chat", "subprotocol": "binary" }]
	}
}
```

This shows only the relevant fields. The profile `path` must differ from the
path of the `websocket` endpoint.

The relay serves TLS only, so the browser needs a certificate it trusts, or a
reverse proxy in front of the relay. The relay rejects an `Origin` header that is
neither the origin of its `websocket` endpoint nor listed in `allowed_origins`.

The relay does not print its public keys. They can be derived from the key files:

```sh
node -e '
const { createPrivateKey, createPublicKey } = require("node:crypto");
const { readFileSync } = require("node:fs");
const [file, type] = process.argv.slice(1);
const identifier = type === "ed25519" ? "70" : "6e";
const der = Buffer.concat([
	Buffer.from(`302e020100300506032b65${identifier}04220420`, "hex"),
	Buffer.from(readFileSync(file, "utf8").trim(), "base64url"),
]);
const key = createPublicKey(createPrivateKey({ key: der, format: "der", type: "pkcs8" }));
console.log(key.export({ format: "der", type: "spki" }).subarray(-32).toString("base64url"));
' identity.key ed25519
```

Use `ed25519` for the identity key and `x25519` for the token key.

## Security

- The token and signing key are readable by any script on the page, and by
  anyone who is given them. Issue narrow, short lived grants to untrusted users.
- The relay has no destination port block list. To block ports such as SMTP, use
  token authentication and restrict the grant with `allow` rules.
- The relay can see the destination of every stream. TLS between libcurl.js and
  the destination protects the contents of HTTPS traffic.

## Limitations

- TCP only.
- Host names containing underscores are rejected by the protocol.
- libcurl.js has one transport per page, so only the most recently initialized
  `RinClient` is used.
- A relay session allows 100 concurrent streams. Further connections wait for a
  free stream.
- All streams share one WebSocket, so packet loss stalls every stream.

## Building

Requirements:

- A checkout of `rin` next to this directory, with WebAssembly support in
  `rin-core`.
- Rust with the `wasm32-unknown-unknown` target.
- `wasm-bindgen` CLI 0.2.105 and `wasm-opt`.
- Bun.

```sh
bun install
bun run build
bun run typecheck
bun run format:check
```

## License

Apache-2.0. libcurl.js is a separate dependency under LGPL-3.0-or-later.
