require "crypto/subtle"
require "random/secure"
require "./key_share"
require "./transport"
require "./verifier"

module Ciphr::TLS
  # The handshake of a client (RFC 8446, section 4), up to the keys for
  # application data.
  #
  # :nodoc:
  class Handshake
    private TLS12 = 0x0303_u16
    private TLS13 = 0x0304_u16

    getter protocol : String?
    getter! suite : CipherSuite
    getter! group : Group
    getter! certificate : Certificate

    # For `KeySchedule.export`
    getter exporter_secret = Bytes.empty

    # The transport parameters of the server, only in QUIC.
    getter peer_parameters = Bytes.empty

    @keys = KeyShare.new
    @transcript = Transcript.new
    @random : Bytes = Random::Secure.random_bytes(32)
    @session : Bytes
    @suites : Array(CipherSuite) = CipherSuite.supported
    @shares = [Group::X25519MLKEM768, Group::X25519]
    @retried = false

    # The landmarks of Merkle Tree Certificates that are known, to tell the
    # server.
    @anchors : Array(Bytes)

    # One time for all that depends on it.
    @time : Time = Time.utc

    # Raises `ArgumentError` for invalid names in *protocols*.
    #
    # *parameters* are the transport parameters to send in QUIC. *untrusted*
    # decides about a certificate that the *roots* do not vouch for, or that is
    # for another host: whether to go on with it. It gets the reason, too.
    def initialize(@io : Transport, @host : Host, @roots : TrustStore, @protocols : Array(String),
                   @parameters : Bytes = Bytes.empty,
                   @untrusted : Proc(Certificate, CertificateError, Bool) = ->(_certificate : Certificate, _error : CertificateError) { false })
      @protocols.each do |name|
        raise ArgumentError.new("invalid protocol name: #{name.inspect}") unless 1 <= name.bytesize <= 255
      end
      # Not empty over TCP, so that middleboxes take it for TLS 1.2
      @session = @io.quic? ? Bytes.empty : Random::Secure.random_bytes(32)
      @anchors = @roots.trust_anchors(@time)
    end

    def run : Nil
      send_client_hello
      extensions = read_server_hello
      # After a HelloRetryRequest
      extensions ||= read_server_hello || raise unexpected("HelloRetryRequest")

      schedule = KeySchedule.new(suite.algorithm)
      schedule.advance(shared_secret(extensions))
      client_secret = schedule.derive("c hs traffic", @transcript.hash)
      server_secret = schedule.derive("s hs traffic", @transcript.hash)
      change_read_keys(Level::Handshake, server_secret)
      @io.write_secret(Level::Handshake, suite, client_secret)

      read_encrypted_extensions
      request = read_certificates
      read_certificate_verify
      read_finished(schedule.finished(server_secret, @transcript.hash))

      # The keys for application data do not depend on the messages below.
      schedule.advance
      client_application = schedule.derive("c ap traffic", @transcript.hash)
      @exporter_secret = schedule.derive("exp master", @transcript.hash)
      change_read_keys(Level::Application, schedule.derive("s ap traffic", @transcript.hash))

      send_empty_certificate(request) if request
      send(Writer.message(MessageType::Finished, &.bytes(schedule.finished(client_secret, @transcript.hash))))
      @io.write_secret(Level::Application, suite, client_application)
      @io.flush
      @io.finish
    end

    private def send(message : Bytes) : Nil
      @transcript << message
      @io.write(message)
    end

    private def send_client_hello(cookie : Bytes? = nil) : Nil
      send(Writer.message(MessageType::ClientHello) do |hello|
        hello.uint16(TLS12)
        hello.bytes(@random)
        hello.vector8 { hello.bytes(@session) }
        hello.vector16 { @suites.each { |suite| hello.uint16(suite) } }
        hello.vector8 { hello.uint8(0) } # no compression
        hello.vector16 { write_extensions(hello, cookie) }
      end)
      @io.flush
    end

    private def write_extensions(hello : Writer, cookie : Bytes?) : Nil
      if name = @host.name
        hello.extension(Extension::ServerName) do
          hello.vector16 do
            hello.uint8(0) # a host name
            hello.vector16 { hello.bytes(name.to_slice) }
          end
        end
      end
      hello.extension(Extension::SupportedVersions) { hello.vector8 { hello.uint16(TLS13) } }
      hello.extension(Extension::SupportedGroups) do
        hello.vector16 { Group.each { |group| hello.uint16(group) } }
      end
      hello.extension(Extension::SignatureAlgorithms) do
        hello.vector16 { SignatureScheme.each { |scheme| hello.uint16(scheme) } }
      end
      unless @protocols.empty?
        hello.extension(Extension::ALPN) do
          hello.vector16 { @protocols.each { |name| hello.vector8 { hello.bytes(name.to_slice) } } }
        end
      end
      unless @anchors.empty?
        hello.extension(Extension::TrustAnchors) do
          hello.vector16 { @anchors.each { |anchor| hello.vector8 { hello.bytes(anchor) } } }
        end
      end
      if cookie
        hello.extension(Extension::Cookie) { hello.vector16 { hello.bytes(cookie) } }
      end
      hello.extension(Extension::QUICTransportParameters) { hello.bytes(@parameters) } if @io.quic?
      hello.extension(Extension::KeyShare) do
        hello.vector16 do
          @shares.each do |group|
            hello.uint16(group)
            hello.vector16 { hello.bytes(@keys.public(group)) }
          end
        end
      end
    end

    # Returns the extensions of a ServerHello. If it is a HelloRetryRequest,
    # sends another ClientHello and returns `nil`.
    private def read_server_hello : Hash(UInt16, Bytes)?
      message = read_message(MessageType::ServerHello)
      # The key changes after it.
      raise unexpected("data after ServerHello") unless @io.empty?

      Reader.read(message + 4) do |hello|
        version = hello.uint16
        random = hello.bytes(32)
        session = hello.vector8
        suite = CipherSuite.from_value?(hello.uint16)
        compression = hello.uint8
        extensions = hello.empty? ? {} of UInt16 => Bytes : hello.extensions

        # Older versions do not have this extension.
        selected = extensions[Extension::SupportedVersions.value]?
        unless version == TLS12 && selected && Reader.read(selected, &.uint16) == TLS13
          raise Error.new("the server does not support TLS 1.3", Alert::ProtocolVersion)
        end
        unless session == @session && compression == 0 && suite && @suites.includes?(suite)
          raise Error.new("invalid ServerHello")
        end
        raise Error.new("the server changed the cipher suite") if @suite && suite != @suite

        unless @suite
          @suite = suite
          @transcript.algorithm = suite.algorithm
        end

        if random == RETRY
          allow(extensions, {Extension::SupportedVersions, Extension::Cookie, Extension::KeyShare})
          @transcript.retry
          @transcript << message
          retry(extensions)
          nil
        else
          allow(extensions, {Extension::SupportedVersions, Extension::KeyShare})
          @transcript << message
          extensions
        end
      end
    end

    # Sends another ClientHello as a HelloRetryRequest demands.
    private def retry(extensions : Hash(UInt16, Bytes)) : Nil
      raise unexpected("HelloRetryRequest") if @retried
      @retried = true

      share = extensions[Extension::KeyShare.value]?
      cookie = extensions[Extension::Cookie.value]?
      raise Error.new("useless HelloRetryRequest") unless share || cookie
      if share
        group = Group.from_value?(Reader.read(share, &.uint16))
        raise Error.new("invalid group in HelloRetryRequest") if group.nil? || @shares.includes?(group)
        @shares = [group]
      end

      @io.retry
      send_client_hello(cookie.try { |bytes| Reader.read(bytes, &.vector16) })
    end

    private def shared_secret(extensions : Hash(UInt16, Bytes)) : Bytes
      unless bytes = extensions[Extension::KeyShare.value]?
        raise Error.new("no key share from the server", Alert::MissingExtension)
      end
      Reader.read(bytes) do |share|
        group = Group.from_value?(share.uint16)
        raise Error.new("invalid group in ServerHello") if group.nil? || !@shares.includes?(group)
        @group = group
        @keys.secret(group, share.vector16)
      end
    end

    private def read_encrypted_extensions : Nil
      message = read_message(MessageType::EncryptedExtensions)
      @transcript << message
      extensions = Reader.read(message + 4, &.extensions)

      # Only answers to what was sent
      allowed = [Extension::SupportedGroups]
      allowed << Extension::ServerName if @host.name
      allowed << Extension::ALPN unless @protocols.empty?
      allowed << Extension::QUICTransportParameters if @io.quic?
      # Others that the server has certificates for: there is no other try.
      allowed << Extension::TrustAnchors unless @anchors.empty?
      allow(extensions, allowed)

      unless extensions.fetch(Extension::ServerName.value, Bytes.empty).empty?
        raise Error.new("malformed server name extension", Alert::DecodeError)
      end
      if bytes = extensions[Extension::TrustAnchors.value]?
        read_trust_anchors(bytes)
      end
      if bytes = extensions[Extension::ALPN.value]?
        name = Reader.read(bytes) { |alpn| Reader.read(alpn.vector16) { |list| String.new(list.vector8) } }
        raise Error.new("the server selected another protocol") unless @protocols.includes?(name)
        @protocol = name
      end
      read_parameters(extensions) if @io.quic?
    end

    # What the server has certificates for
    # (draft-ietf-tls-trust-anchor-ids-08, section 5.1). It is not used, as
    # there is no other try, but it must be a list that is not empty.
    private def read_trust_anchors(bytes : Bytes) : Nil
      Reader.read(bytes) do |reader|
        Reader.read(reader.vector16) do |list|
          raise Error.new("malformed trust anchors extension", Alert::DecodeError) if list.empty?
          until list.empty?
            unless 1 <= list.vector8.size <= 32
              raise Error.new("malformed trust anchors extension", Alert::DecodeError)
            end
          end
        end
      end
    end

    # QUIC needs a protocol and the parameters (RFC 9001, sections 8.1 and 8.2).
    private def read_parameters(extensions : Hash(UInt16, Bytes)) : Nil
      raise Error.new("the server selected no protocol", Alert::NoApplicationProtocol) unless @protocol
      unless extensions.has_key?(Extension::QUICTransportParameters.value)
        raise Error.new("no transport parameters from the server", Alert::MissingExtension)
      end
      @peer_parameters = extensions[Extension::QUICTransportParameters.value]
      @io.parameters(@peer_parameters)
    end

    # Reads and verifies the certificates. Returns the context of a
    # CertificateRequest, if there was one.
    private def read_certificates : Bytes?
      message = read_message
      if message[0] == MessageType::CertificateRequest.value
        @transcript << message
        context = Reader.read(message + 4) { |request| request.vector8.tap { request.extensions } }
        message = read_message
      end
      expect(message, MessageType::Certificate)
      @transcript << message

      certificates = [] of Certificate
      Reader.read(message + 4) do |reader|
        raise Error.new("unexpected certificate context") unless reader.vector8.empty?
        Reader.read(reader.vector24) do |list|
          until list.empty?
            der = list.vector24
            extensions = list.extensions
            # The first one may be for what the server was told.
            if certificates.empty? && !@anchors.empty? && extensions[Extension::TrustAnchors.value]?.try(&.empty?)
              extensions.delete(Extension::TrustAnchors.value)
            end
            raise Error.new("unexpected extension of a certificate", Alert::UnsupportedExtension) unless extensions.empty?
            begin
              certificates << Certificate.new(der)
            rescue error : CertificateError
              # Others than the first may be useless.
              raise error if certificates.empty?
            end
          end
        end
      end
      raise Error.new("no certificate from the server", Alert::DecodeError) if certificates.empty?

      begin
        Verifier.new(@roots, @host, @time).verify(certificates)
      rescue error : CertificateError
        raise error unless @untrusted.call(certificates.first, error)
      end
      @certificate = certificates.first
      context
    end

    private def read_certificate_verify : Nil
      signed = IO::Memory.new
      64.times { signed << ' ' }
      signed << "TLS 1.3, server CertificateVerify\0"
      signed.write(@transcript.hash)

      message = read_message(MessageType::CertificateVerify)
      @transcript << message
      Reader.read(message + 4) do |verify|
        scheme = SignatureScheme.from_value?(verify.uint16)
        raise Error.new("invalid signature algorithm") unless scheme && scheme.handshake?
        unless scheme.verify(certificate.public_key, signed.to_slice, verify.vector16)
          raise Error.new("the server does not have the key of its certificate", Alert::DecryptError)
        end
      end
    end

    private def read_finished(expected : Bytes) : Nil
      message = read_message(MessageType::Finished)
      @transcript << message
      unless Crypto::Subtle.constant_time_compare(message + 4, expected)
        raise Error.new("the handshake was modified", Alert::DecryptError)
      end
    end

    # Client certificates are not supported, but the server may go on without.
    private def send_empty_certificate(context : Bytes) : Nil
      send(Writer.message(MessageType::Certificate) do |certificate|
        certificate.vector8 { certificate.bytes(context) }
        certificate.vector24 { }
      end)
    end

    private def change_read_keys(level : Level, secret : Bytes) : Nil
      raise unexpected("data before a key change") unless @io.empty?
      @io.read_secret(level, suite, secret)
    end

    private def read_message(type : MessageType) : Bytes
      read_message.tap { |message| expect(message, type) }
    end

    private def expect(message : Bytes, type : MessageType) : Nil
      raise unexpected("message #{message[0]} instead of #{type}") unless message[0] == type.value
    end

    private def read_message : Bytes
      @io.read
    end

    # Raises if there are other extensions than *types*.
    private def allow(extensions : Hash(UInt16, Bytes), types : Enumerable(Extension)) : Nil
      extensions.each_key do |type|
        unless types.any? { |allowed| allowed.value == type }
          raise Error.new("unexpected extension #{type}", Alert::UnsupportedExtension)
        end
      end
    end

    private def unexpected(message : String) : Error
      Error.new("unexpected #{message}", Alert::UnexpectedMessage)
    end
  end
end
