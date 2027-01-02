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

### Merkle Tree Certificates

A Merkle Tree Certificate (draft-ietf-plants-merkle-tree-certs-09) has no signature
of its authority. It proves that it is in the log of the authority, up to a landmark:
a part of the log with a hash that the client already has. Tell the trust store which
landmarks you have:

```crystal
authority = Ciphr::TLS::MTC::Authority.new("32473.100") # its trust anchor identifier

# The landmark 42 of the log 1: the entries since the landmark before, in two parts
first, second = Ciphr::TLS::MTC::Subtree.cover(previous_size, size)
authority.trust(log: 1, landmark: 42, subtree: first, hash: first_hash, expires: time)
authority.trust(log: 1, landmark: 42, subtree: second, hash: second_hash, expires: time)

roots = Ciphr::TLS::TrustStore.load("ca.pem")
roots << authority
Ciphr::TLS::Client.new(socket, "example.com", roots: roots)
```

The client then tells the server the last landmark of each log (the `trust_anchors`
extension, draft-ietf-tls-trust-anchor-ids-08), and accepts a certificate that is
relative to one of them. Where the hashes come from, and that they are those of the
log, is up to you: nothing here fetches or verifies landmarks.

`authority.revoke(first..last)` revokes serial numbers, and `min_serial:` and
`max_serial:` of `Authority.new` limit them. Only SHA-256 is supported. Certificates
that carry signatures of the authority and of witnesses instead of a landmark are
not accepted.

On macOS, the file `/etc/ssl/cert.pem` lacks newer authorities. The one of Homebrew
(`ca-certificates`) is used instead if it is installed.

## What is supported

| | |
|---|---|
| Cipher suites | AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305 |
| Key exchange | X25519MLKEM768 (post-quantum), X25519, P-256 and P-384 |
| Certificates | RSA, P-256, P-384 and Ed25519 |

There is no TLS 1.2, client certificate or session resumption, and no check whether a
certificate was revoked.

## Development

```sh
crystal spec
```

The specs use OpenSSL as the other side.
