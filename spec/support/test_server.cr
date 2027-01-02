require "./certificates"

# A small TLS 1.3 server that can misbehave.
class TestServer
  include Ciphr::TLS

  # Changes messages before they are sent. Gets the type and the message, and
  # returns what to send and to hash instead.
  property change : Proc(MessageType, Bytes, Bytes)? = nil

  # Sends a HelloRetryRequest for this group.
  property retry_group : UInt16? = nil
  property cookie : Bytes? = nil
  property? retry_twice = false

  property suite = CipherSuite::TLS_CHACHA20_POLY1305_SHA256

  # Asks for a client certificate.
  property? request_certificate = false

  # Sends handshake messages in records of this size.
  property record_size = 16384

  # Extensions to send in EncryptedExtensions
  property extensions = {} of UInt16 => Bytes

  # Extensions to send with the first certificate
  property certificate_extensions = {} of UInt16 => Bytes

  # What it has received
  getter client_hellos = [] of Bytes
  getter client_messages = [] of Bytes

  getter records : RecordLayer
  @messages = MessageBuffer.new
  @transcript = Transcript.new

  def initialize(@io : IO, @certificates : Array(Bytes), @key : Ciphr::P256::PrivateKey)
    @records = RecordLayer.new(@io)
  end

  def handshake : Nil
    hello = read_client_hello
    @transcript.algorithm = suite.algorithm
    if group = retry_group
      (retry_twice? ? 2 : 1).times do
        @transcript.retry if @client_hellos.size == 1
        send(MessageType::ServerHello) { |io| server_hello(io, hello, "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c".hexbytes, group, nil) }
        @records.write_change_cipher_spec
        @records.flush
        hello = read_client_hello
      end
    end

    group, client_share = hello[:shares].find! { |group, _| group == (retry_group || 0x001d) }
    share, secret = if group == 0x0017
                      key = Ciphr::P256::PrivateKey.generate
                      {Slice.join({Bytes[4], key.public_key.x, key.public_key.y}),
                       key.shared_secret(Ciphr::P256::PublicKey.new(client_share[1, 32], client_share[33, 32]))}
                    else
                      key = Ciphr::X25519::PrivateKey.generate
                      {key.public_key, key.shared_secret(client_share)}
                    end
    send(MessageType::ServerHello) { |io| server_hello(io, hello, Bytes.new(32, 7), group, share) }

    schedule = KeySchedule.new(suite.algorithm)
    schedule.advance(secret)
    client_secret = schedule.derive("c hs traffic", @transcript.hash)
    server_secret = schedule.derive("s hs traffic", @transcript.hash)
    @records.start_encryption(TrafficKeys.new(suite, server_secret), change_cipher_spec: true)
    @records.read_keys = TrafficKeys.new(suite, client_secret)

    send(MessageType::EncryptedExtensions) do |io|
      io.vector16 { extensions.each { |type, value| io.uint16(type); io.vector16 { io.bytes(value) } } }
    end
    if request_certificate?
      send(MessageType::CertificateRequest) do |io|
        io.vector8 { io.bytes("context".to_slice) }
        io.vector16 { io.uint16(13); io.vector16 { io.vector16 { io.uint16(0x0403) } } }
      end
    end
    send(MessageType::Certificate) do |io|
      io.vector8 { }
      io.vector24 do
        @certificates.each_with_index do |der, index|
          io.vector24 { io.bytes(der) }
          io.vector16 do
            next unless index == 0
            certificate_extensions.each do |type, data|
              io.uint16(type)
              io.vector16 { io.bytes(data) }
            end
          end
        end
      end
    end
    signed = "#{" " * 64}TLS 1.3, server CertificateVerify\0".to_slice
    signature = Certificates.signature(@key.sign(Slice.join({signed, @transcript.hash})))
    send(MessageType::CertificateVerify) { |io| io.uint16(0x0403); io.vector16 { io.bytes(signature) } }
    send(MessageType::Finished, &.bytes(schedule.finished(server_secret, @transcript.hash)))
    @records.flush

    schedule.advance
    client_application = schedule.derive("c ap traffic", @transcript.hash)
    @records.write_keys = TrafficKeys.new(suite, schedule.derive("s ap traffic", @transcript.hash))

    if request_certificate?
      @client_messages << (message = read_message)
      @transcript << message
    end
    expected = schedule.finished(client_secret, @transcript.hash)
    raise "wrong Finished" unless read_message + 4 == expected
    @records.read_keys = TrafficKeys.new(suite, client_application)
  end

  def write(data : String) : Nil
    @records.write(ContentType::ApplicationData, data.to_slice)
    @records.flush
  end

  def write_message(message : Bytes) : Nil
    @records.write(ContentType::Handshake, message)
    @records.flush
  end

  # Sends bytes as they are.
  def flush_raw(*parts : Bytes) : Nil
    parts.each { |part| @io.write(part) }
    @io.flush
  end

  def close_notify : Nil
    @records.write(ContentType::Alert, Bytes[1, 0])
    @records.flush
  end

  def read : {ContentType, Bytes}
    @records.read.not_nil!
  end

  private def read_message : Bytes
    loop do
      if message = @messages.shift?
        return message
      end
      type, content = read
      raise "alert #{content[1]}" if type.alert?
      @messages << content
    end
  end

  private def read_client_hello
    message = read_message
    @client_hellos << message
    @transcript << message
    Reader.read(message + 4) do |hello|
      hello.uint16
      hello.bytes(32)
      session = hello.vector8
      hello.vector16
      hello.vector8
      shares = [] of {UInt16, Bytes}
      Reader.read(hello.extensions[51_u16]) do |reader|
        Reader.read(reader.vector16) { |list| while !list.empty?
          shares << {list.uint16, list.vector16}
        end }
      end
      {session: session, shares: shares}
    end
  end

  private def server_hello(io, hello, random, group, share)
    io.uint16(0x0303)
    io.bytes(random)
    io.vector8 { io.bytes(hello[:session]) }
    io.uint16(suite)
    io.uint8(0)
    io.vector16 do
      io.extension(Extension::SupportedVersions) { io.uint16(0x0304) }
      io.extension(Extension::KeyShare) do
        io.uint16(group)
        io.vector16 { io.bytes(share) } if share
      end
      if share.nil? && (cookie = @cookie)
        io.extension(Extension::Cookie) { io.vector16 { io.bytes(cookie) } }
      end
    end
  end

  private def send(type : MessageType, &) : Nil
    message = Writer.message(type) { |io| yield io }
    message = change.try(&.call(type, message)) || message
    @transcript << message
    until message.empty?
      size = Math.min(record_size, message.size)
      @records.write(ContentType::Handshake, message[0, size])
      message += size
    end
  end
end
