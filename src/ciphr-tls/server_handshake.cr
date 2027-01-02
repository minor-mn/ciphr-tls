require "crypto/subtle"
require "random/secure"
require "ciphr/p256/private_key"
require "./key_share"
require "./signature"
require "./transport"

module Ciphr::TLS
  # The handshake of a server (RFC 8446, section 4), up to the keys for
  # application data. There are no client certificates and no sessions to
  # resume.
  #
  # :nodoc:
  class ServerHandshake
    private TLS12 = 0x0303_u16
    private TLS13 = 0x0304_u16

    # What a ClientHello has of use.
    private record Hello,
      session : Bytes,
      suites : Array(UInt16),
      groups : Array(UInt16),
      shares : Hash(UInt16, Bytes),
      protocols : Array(String),
      parameters : Bytes

    # The protocol that was selected, or an empty string.
    getter protocol = ""
    getter! suite : CipherSuite
    getter! group : Group

    # For `KeySchedule.export`
    getter exporter_secret = Bytes.empty

    # The transport parameters of the client, only in QUIC.
    getter peer_parameters = Bytes.empty

    @transcript = Transcript.new

    # How the key of the certificate signs: each curve has one way.
    private def scheme : SignatureScheme
      @key.is_a?(P256::PrivateKey) ? SignatureScheme::ECDSA_P256_SHA256 : SignatureScheme::ECDSA_P384_SHA384
    end

    # *chain* has the certificate of the server first, as DER, and *key* is its
    # private key, P-256 or P-384. *protocols* are those to select from, the preferred first: a
    # client that offers only others is refused. *parameters* are the transport
    # parameters to send in QUIC. *groups* are the key exchanges to accept, the
    # preferred first.
    #
    # Raises `ArgumentError` without a certificate and for invalid names in
    # *protocols*.
    def initialize(@io : Transport, @chain : Array(Bytes), @key : PrivateKey, @protocols : Array(String),
                   @parameters : Bytes = Bytes.empty, @groups : Array(Group) = Group.values)
      raise ArgumentError.new("no certificate") if @chain.empty?
      raise ArgumentError.new("no group") if @groups.empty?
      @protocols.each do |name|
        raise ArgumentError.new("invalid protocol name: #{name.inspect}") unless 1 <= name.bytesize <= 255
      end
    end

    def run : Nil
      hello = read_client_hello
      suite = select_suite(hello)
      @suite = suite
      @transcript.algorithm = suite.algorithm

      group = select_group(hello)
      unless hello.shares.has_key?(group.value)
        hello = retry(hello, suite, group)
      end
      @group = group
      select_protocol(hello)
      read_parameters(hello) if @io.quic?

      share, secret = KeyShare.respond(group, hello.shares[group.value])
      send(server_hello(hello, Random::Secure.random_bytes(32), group, share))

      schedule = KeySchedule.new(suite.algorithm)
      schedule.advance(secret)
      client_secret = schedule.derive("c hs traffic", @transcript.hash)
      server_secret = schedule.derive("s hs traffic", @transcript.hash)
      @io.write_secret(Level::Handshake, suite, server_secret)
      change_read_keys(Level::Handshake, client_secret)

      send_encrypted_extensions
      send_certificates
      send_certificate_verify
      send(Writer.message(MessageType::Finished, &.bytes(schedule.finished(server_secret, @transcript.hash))))

      # The keys for application data do not depend on the answer of the client.
      schedule.advance
      client_application = schedule.derive("c ap traffic", @transcript.hash)
      server_application = schedule.derive("s ap traffic", @transcript.hash)
      @exporter_secret = schedule.derive("exp master", @transcript.hash)
      @io.write_secret(Level::Application, suite, server_application)
      @io.flush

      read_finished(schedule.finished(client_secret, @transcript.hash))
      change_read_keys(Level::Application, client_application)
      @io.finish
    end

    private def send(message : Bytes) : Nil
      @transcript << message
      @io.write(message)
    end

    private def read_client_hello : Hello
      message = @io.read
      unless message[0] == MessageType::ClientHello.value
        raise Error.new("unexpected message #{message[0]} instead of ClientHello", Alert::UnexpectedMessage)
      end
      # The key changes after it.
      raise Error.new("unexpected data after ClientHello", Alert::UnexpectedMessage) unless @io.empty?
      @transcript << message

      Reader.read(message + 4) do |hello|
        version = hello.uint16
        hello.bytes(32) # random
        session = hello.vector8
        suites = numbers(hello.vector16)
        compression = hello.vector8
        extensions = hello.empty? ? {} of UInt16 => Bytes : hello.extensions

        # Older versions do not have this extension.
        versions = extensions[Extension::SupportedVersions.value]?
        unless version == TLS12 && versions && Reader.read(versions) { |list| numbers(list.vector8) }.includes?(TLS13)
          raise Error.new("the client does not support TLS 1.3", Alert::ProtocolVersion)
        end
        unless session.size <= 32 && compression == Bytes[0] && (@io.quic? ? session.empty? : true)
          raise Error.new("invalid ClientHello")
        end
        if !@io.quic? && extensions.has_key?(Extension::QUICTransportParameters.value)
          raise Error.new("unexpected transport parameters", Alert::UnsupportedExtension)
        end

        schemes = Reader.read(required(extensions, Extension::SignatureAlgorithms)) { |list| numbers(list.vector16) }
        unless schemes.includes?(scheme.value)
          raise Error.new("the client does not support the signatures of this server", Alert::HandshakeFailure)
        end

        Hello.new(
          session: session,
          suites: suites,
          groups: Reader.read(required(extensions, Extension::SupportedGroups)) { |list| numbers(list.vector16) },
          shares: shares(required(extensions, Extension::KeyShare)),
          protocols: protocols(extensions.fetch(Extension::ALPN.value, Bytes.empty)),
          parameters: @io.quic? ? required(extensions, Extension::QUICTransportParameters) : Bytes.empty)
      end
    end

    private def required(extensions : Hash(UInt16, Bytes), type : Extension) : Bytes
      extensions.fetch(type.value) do
        raise Error.new("no #{type.to_s.underscore.tr("_", " ")} from the client", Alert::MissingExtension)
      end
    end

    # A list of numbers of 16 bits
    private def numbers(bytes : Bytes) : Array(UInt16)
      raise Error.new("malformed list", Alert::DecodeError) if bytes.empty? || bytes.size.odd?
      reader = Reader.new(bytes)
      Array(UInt16).new(bytes.size // 2) { reader.uint16 }
    end

    private def shares(bytes : Bytes) : Hash(UInt16, Bytes)
      result = {} of UInt16 => Bytes
      Reader.read(bytes) do |reader|
        Reader.read(reader.vector16) do |list|
          until list.empty?
            group = list.uint16
            raise Error.new("repeated key share") if result.has_key?(group)
            result[group] = list.vector16
          end
        end
      end
      result
    end

    private def protocols(bytes : Bytes) : Array(String)
      result = [] of String
      return result if bytes.empty?
      Reader.read(bytes) do |reader|
        Reader.read(reader.vector16) do |list|
          raise Error.new("malformed protocol list", Alert::DecodeError) if list.empty?
          until list.empty?
            name = list.vector8
            raise Error.new("malformed protocol list", Alert::DecodeError) if name.empty?
            result << String.new(name)
          end
        end
      end
      result
    end

    # The first of those of this CPU that the client has.
    private def select_suite(hello : Hello) : CipherSuite
      CipherSuite.supported.each do |suite|
        return suite if hello.suites.includes?(suite.value)
      end
      raise Error.new("no cipher suite in common", Alert::HandshakeFailure)
    end

    # The first group that the client has a key for, or else the first that it
    # can make one for.
    private def select_group(hello : Hello) : Group
      @groups.each { |group| return group if hello.shares.has_key?(group.value) }
      @groups.each { |group| return group if hello.groups.includes?(group.value) }
      raise Error.new("no key exchange in common", Alert::HandshakeFailure)
    end

    # Asks for a key of *group* with a HelloRetryRequest, and returns the second
    # ClientHello.
    private def retry(hello : Hello, suite : CipherSuite, group : Group) : Hello
      @transcript.retry
      send(server_hello(hello, RETRY, group, Bytes.empty))
      @io.retry
      @io.flush

      hello = read_client_hello
      unless hello.shares.size == 1 && hello.shares.has_key?(group.value) && select_suite(hello) == suite
        raise Error.new("the second ClientHello is not what was asked for")
      end
      hello
    end

    private def select_protocol(hello : Hello) : Nil
      if !@protocols.empty? && !hello.protocols.empty?
        @protocols.each do |name|
          if hello.protocols.includes?(name)
            @protocol = name
            return
          end
        end
        raise Error.new("no protocol in common", Alert::NoApplicationProtocol)
      end
      # QUIC needs one (RFC 9001, section 8.1).
      raise Error.new("no protocol from the client", Alert::NoApplicationProtocol) if @io.quic?
    end

    private def read_parameters(hello : Hello) : Nil
      @peer_parameters = hello.parameters
      @io.parameters(hello.parameters)
    end

    # Without a *share*, it is a HelloRetryRequest.
    private def server_hello(hello : Hello, random : Bytes, group : Group, share : Bytes) : Bytes
      Writer.message(MessageType::ServerHello) do |writer|
        writer.uint16(TLS12)
        writer.bytes(random)
        writer.vector8 { writer.bytes(hello.session) }
        writer.uint16(suite)
        writer.uint8(0) # no compression
        writer.vector16 do
          writer.extension(Extension::SupportedVersions) { writer.uint16(TLS13) }
          writer.extension(Extension::KeyShare) do
            writer.uint16(group)
            writer.vector16 { writer.bytes(share) } unless share.empty?
          end
        end
      end
    end

    private def send_encrypted_extensions : Nil
      send(Writer.message(MessageType::EncryptedExtensions) do |writer|
        writer.vector16 do
          unless @protocol.empty?
            writer.extension(Extension::ALPN) do
              writer.vector16 { writer.vector8 { writer.bytes(@protocol.to_slice) } }
            end
          end
          writer.extension(Extension::QUICTransportParameters) { writer.bytes(@parameters) } if @io.quic?
        end
      end)
    end

    private def send_certificates : Nil
      send(Writer.message(MessageType::Certificate) do |writer|
        writer.vector8 { } # no context
        writer.vector24 do
          @chain.each do |der|
            writer.vector24 { writer.bytes(der) }
            writer.vector16 { } # no extensions
          end
        end
      end)
    end

    private def send_certificate_verify : Nil
      signed = IO::Memory.new
      64.times { signed << ' ' }
      signed << "TLS 1.3, server CertificateVerify\0"
      signed.write(@transcript.hash)
      signature = Signature.encode_ecdsa(@key.sign(signed.to_slice))

      send(Writer.message(MessageType::CertificateVerify) do |writer|
        writer.uint16(scheme)
        writer.vector16 { writer.bytes(signature) }
      end)
    end

    private def read_finished(expected : Bytes) : Nil
      message = @io.read
      unless message[0] == MessageType::Finished.value
        raise Error.new("unexpected message #{message[0]} instead of Finished", Alert::UnexpectedMessage)
      end
      unless Crypto::Subtle.constant_time_compare(message + 4, expected)
        raise Error.new("the handshake was modified", Alert::DecryptError)
      end
    end

    private def change_read_keys(level : Level, secret : Bytes) : Nil
      raise Error.new("unexpected data before a key change", Alert::UnexpectedMessage) unless @io.empty?
      @io.read_secret(level, suite, secret)
    end
  end
end
