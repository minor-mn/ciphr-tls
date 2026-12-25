# ciphr-tls

A TLS 1.3 client (RFC 8446) in pure Crystal, built on
[ciphr](https://github.com/minor-mn/ciphr). No OpenSSL.

## Installation

Add the dependency to your `shard.yml` and run `shards install`:

```yaml
dependencies:
  ciphr-tls:
    github: minor-mn/ciphr-tls
```

## Usage

`Ciphr::TLS::Client` is an `IO` over another one, usually a `TCPSocket`.

```crystal
require "ciphr-tls"
require "http/client"

socket = TCPSocket.new("example.com", 443)
tls = Ciphr::TLS::Client.new(socket, "example.com")
HTTP::Client.new(tls, "example.com").get("/")
```

It raises `Ciphr::TLS::CertificateError` if the certificate of the server is not trusted
or not for this host, and `Ciphr::TLS::Error` for all other failures. Both are an
`IO::Error`. Closing it also closes the socket, unless `sync_close: false` is passed.
For timeouts, set those of the socket.

```crystal
# Protocols to offer (ALPN)
tls = Ciphr::TLS::Client.new(socket, "example.com", alpn: ["h2", "http/1.1"])
tls.alpn_protocol # => "h2", or nil

tls.cipher       # => "TLS_AES_128_GCM_SHA256"
tls.key_exchange # => "X25519MLKEM768"
tls.certificate  # => Ciphr::TLS::Certificate
```

### Trusted authorities

By default, these are the certificates of the operating system. To trust others, load
a PEM file:

```crystal
roots = Ciphr::TLS::TrustStore.load("ca.pem")
Ciphr::TLS::Client.new(socket, "example.com", roots: roots)
```

A certificate of a server in there is trusted as well, also if it is self-signed.

On macOS, the file `/etc/ssl/cert.pem` lacks newer authorities. The one of Homebrew
(`ca-certificates`) is used instead if it is installed.

## What is supported

| | |
|---|---|
| Cipher suites | AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305 |
| Key exchange | X25519MLKEM768 (post-quantum), X25519 and P-256 |
| Certificates | RSA, P-256, P-384 and Ed25519 |

There is no TLS 1.2, client certificate or session resumption, and no check whether a
certificate was revoked.

## Development

```sh
crystal spec
```

The specs use OpenSSL as the other side.
