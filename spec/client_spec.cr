require "./spec_helper"
require "http/server"
require "openssl"

private HOST = "localhost"

private ROOT   = Certificates.authority("root")
private MIDDLE = Certificates.authority("middle", ROOT)
private SERVER = Certificates.server(HOST, MIDDLE)
private ROOTS  = Certificates.store(ROOT)
private CHAIN  = [SERVER.der, MIDDLE.der]

private alias Client = Ciphr::TLS::Client
private alias Type = Ciphr::TLS::MessageType
private alias Content = Ciphr::TLS::ContentType

# Runs *server* with one end of a connection and yields the other end.
private def connect(server : IO -> _, &)
  client_io, server_io = UNIXSocket.pair
  client_io.read_timeout = server_io.read_timeout = 5.seconds
  done = Channel(Exception?).new(1)
  spawn do
    server.call(server_io)
    done.send(nil)
  rescue error
    done.send(error)
  ensure
    server_io.close
  end
  begin
    yield client_io
  ensure
    client_io.close
  end
  done.receive
end

# Handshakes with a `TestServer` and yields the client. *configure* changes the
# server before, *after* runs on it afterwards.
private def test_server(configure : TestServer -> _ = ->(_server : TestServer) { }, after : TestServer -> _ = ->(_server : TestServer) { },
                        certificates = CHAIN, key = SERVER.key, alpn = [] of String, &)
  server = nil
  run = ->(io : IO) do
    server = made = TestServer.new(io, certificates, key)
    configure.call(made)
    made.handshake
    after.call(made)
  end
  error = connect(run) do |io|
    yield Client.new(io, HOST, roots: ROOTS, alpn: alpn)
  end
  {server.not_nil!, error}
end

private def openssl_context
  directory = File.tempname("ciphr-tls")
  Dir.mkdir(directory)
  key = SERVER.key
  ec_key = Certificates.sequence(Bytes[2, 1, 1], Certificates.element(4, key.to_slice),
    Certificates.element(0xa0, Certificates.oid("2a8648ce3d030107")),
    Certificates.element(0xa1, Certificates.element(3, Bytes[0, 4], key.public_key.x, key.public_key.y)))
  File.write("#{directory}/key", "-----BEGIN EC PRIVATE KEY-----\n#{Base64.encode(ec_key)}-----END EC PRIVATE KEY-----\n")
  File.write("#{directory}/chain", CHAIN.join { |der| "-----BEGIN CERTIFICATE-----\n#{Base64.encode(der)}-----END CERTIFICATE-----\n" })
  context = OpenSSL::SSL::Context::Server.new
  context.certificate_chain = "#{directory}/chain"
  context.private_key = "#{directory}/key"
  context
ensure
  if directory
    {"key", "chain"}.each { |name| File.delete?("#{directory}/#{name}") }
    Dir.delete(directory)
  end
end

describe Ciphr::TLS::Client do
  describe "with OpenSSL" do
    {"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"}.each do |suite|
      it "transfers data with #{suite}" do
        next unless suite.includes?("CHACHA") || Ciphr::AES128GCM.supported?
        context = openssl_context
        context.cipher_suites = suite
        data = Random.new(1).random_bytes(300_000)

        echo = ->(io : IO) do
          tls = OpenSSL::SSL::Socket::Server.new(io, context, sync_close: true)
          buffer = Bytes.new(data.size)
          tls.read_fully(buffer)
          tls.write(buffer)
          tls.close
        end
        error = connect(echo) do |io|
          client = Client.new(io, HOST, roots: ROOTS)
          client.cipher.should eq(suite)
          client.certificate.should eq(SERVER.certificate)
          client.alpn_protocol.should be_nil
          client.write(data)
          client.flush
          client.getb_to_end.should eq(data)
          client.close
          client.closed?.should be_true
          io.closed?.should be_true
        end
        error.should be_nil
      end
    end

    it "selects a protocol" do
      context = openssl_context
      context.alpn_protocol = "h2"
      server = ->(io : IO) { OpenSSL::SSL::Socket::Server.new(io, context).close }
      connect(server) do |io|
        Client.new(io, HOST, roots: ROOTS, alpn: ["http/1.1", "h2"]).alpn_protocol.should eq("h2")
      end
    end

    it "works with HTTP::Client" do
      context = openssl_context
      http = HTTP::Server.new { |request| request.response.print("#{request.request.path} #{"x" * 50_000}") }
      address = http.bind_tls("127.0.0.1", context)
      spawn { http.listen }
      Fiber.yield
      begin
        client = HTTP::Client.new(Client.new(TCPSocket.new("127.0.0.1", address.port), HOST, roots: ROOTS), HOST)
        2.times { |i| client.get("/#{i}").body.should eq("/#{i} #{"x" * 50_000}") }
        client.close
      ensure
        http.close
      end
    end

    it "raises if the server has no TLS 1.3" do
      context = openssl_context
      context.add_options(OpenSSL::SSL::Options::NO_TLS_V1_3)
      server = ->(io : IO) { OpenSSL::SSL::Socket::Server.new(io, context) }
      connect(server) do |io|
        expect_raises(Ciphr::TLS::Error, "protocol version") { Client.new(io, HOST, roots: ROOTS) }
        io.closed?.should be_true
      end
    end
  end

  describe "handshake" do
    it "succeeds with each cipher suite" do
      Ciphr::TLS::CipherSuite.supported.each do |suite|
        _, error = test_server(->(server : TestServer) { server.suite = suite; nil }, ->(server : TestServer) { server.write("hello"); server.close_notify }) do |client|
          client.gets_to_end.should eq("hello")
        end
        error.should be_nil
      end
    end

    it "puts messages together from small records" do
      _, error = test_server(->(server : TestServer) { server.record_size = 1; nil }, ->(server : TestServer) { server.write("hello") }) do |client|
        client.read_string(5).should eq("hello")
      end
      error.should be_nil
    end

    it "retries with another group and a cookie" do
      server, error = test_server(->(server : TestServer) { server.retry_group = 0x0017_u16; server.cookie = "cookie".to_slice; nil }) do |client|
        client.key_exchange.should eq("SECP256R1")
      end
      error.should be_nil
      first, second = server.client_hellos
      # The same random number and session
      second[4, 67].should eq(first[4, 67])
      second.hexstring.should contain("002c00080006" + "cookie".to_slice.hexstring)
    end

    it "answers a certificate request without a certificate" do
      server, error = test_server(->(server : TestServer) { server.request_certificate = true; nil }) { }
      error.should be_nil
      server.client_messages.first.hexstring.should eq("0b00000b07" + "context".to_slice.hexstring + "000000")
    end

    it "sends the name of the server, but not an address" do
      server, _ = test_server { }
      server.client_hellos.first.hexstring.should contain("0000000e000c000009" + HOST.to_slice.hexstring)

      io = IO::Memory.new
      expect_raises(Ciphr::TLS::Error, "closed during the handshake") do
        Client.new(IO::Stapled.new(IO::Memory.new, io), "192.0.2.1", roots: ROOTS)
      end
      io.to_slice.hexstring.should_not contain("192.0.2.1".to_slice.hexstring)
    end

    it "rejects an untrusted certificate and tells the server" do
      other = Certificates.server(HOST)
      client_io, server_io = UNIXSocket.pair
      done = Channel(String?).new
      spawn do
        TestServer.new(server_io, [other.der], other.key).handshake
        done.send(nil)
      rescue error
        done.send(error.message)
      end
      expect_raises(Ciphr::TLS::CertificateError, "trusted authority") { Client.new(client_io, HOST, roots: ROOTS) }
      done.receive.should eq("alert #{Ciphr::TLS::Alert::UnknownCA.value}")
      client_io.closed?.should be_true
      server_io.close
    end

    it "keeps the connection open on failure with sync_close: false" do
      input, output = IO::Memory.new("HTTP/1.1 400 Bad Request\r\n"), IO::Memory.new
      io = IO::Stapled.new(input, output)
      expect_raises(Ciphr::TLS::Error, "does not speak TLS") { Client.new(io, HOST, roots: ROOTS, sync_close: false) }
      io.closed?.should be_false
    end

    it "rejects a server without the key of the certificate" do
      expect_raises(Ciphr::TLS::Error, "does not have the key") do
        test_server(key: Certificates::Key.generate) { }
      end
    end

    it "rejects a certificate for another host" do
      other = Certificates.server("example.com", ROOT)
      expect_raises(Ciphr::TLS::CertificateError, "not for this host") do
        test_server(certificates: [other.der], key: other.key) { }
      end
    end

    it "rejects a second HelloRetryRequest and useless ones" do
      expect_raises(Ciphr::TLS::Error, "HelloRetryRequest") do
        test_server(->(server : TestServer) { server.retry_group = 0x0017_u16; server.retry_twice = true; nil }) { }
      end
      # Already offered, unknown
      {0x001d_u16, 0x0019_u16}.each do |group|
        expect_raises(Ciphr::TLS::Error, "invalid group") do
          test_server(->(server : TestServer) { server.retry_group = group; nil }) { }
        end
      end
    end

    it "rejects extensions that it did not offer or that are malformed" do
      address = Certificates.server(Bytes[192, 0, 2, 1], ROOT)
      h2 = "0003026832".hexbytes
      {
        # The extension, the host, the protocols to offer, the alert
        { {16_u16, h2}, HOST, [] of String, Ciphr::TLS::Alert::UnsupportedExtension },
        { {16_u16, h2}, HOST, ["http/1.1"], Ciphr::TLS::Alert::IllegalParameter },
        { {1_u16, Bytes[4]}, HOST, [] of String, Ciphr::TLS::Alert::UnsupportedExtension },
        { {0_u16, Bytes.empty}, "192.0.2.1", [] of String, Ciphr::TLS::Alert::UnsupportedExtension },
        { {0_u16, Bytes[0]}, HOST, [] of String, Ciphr::TLS::Alert::DecodeError },
      }.each do |(type, value), host, alpn, alert|
        issued = host == HOST ? SERVER : address
        run = ->(io : IO) do
          server = TestServer.new(io, issued == SERVER ? CHAIN : [issued.der], issued.key)
          server.extensions = {type => value}
          server.handshake
        end
        error = connect(run) do |io|
          expect_raises(Ciphr::TLS::Error) { Client.new(io, host, roots: ROOTS, alpn: alpn) }
        end
        error.try(&.message).should eq("alert #{alert.value}")
      end
    end

    it "accepts the empty server name extension" do
      _, error = test_server(->(server : TestServer) { server.extensions = {0_u16 => Bytes.empty}; nil }) { }
      error.should be_nil
    end

    it "sends nothing if a name is invalid" do
      { {HOST, [""]}, {HOST, ["h2", "a" * 256]}, {"a b", [] of String} }.each do |host, alpn|
        output = IO::Memory.new
        io = IO::Stapled.new(IO::Memory.new, output, sync_close: true)
        expect_raises(ArgumentError, "invalid") { Client.new(io, host, roots: ROOTS, alpn: alpn) }
        output.pos.should eq(0)
        io.closed?.should be_true
      end
    end

    it "takes a malformed signature for a wrong one" do
      # Another tag, and a number that is too long
      signatures = {Bytes[0x31, 0], Certificates.sequence(Certificates.element(2, Bytes.new(40, 1)), Bytes[2, 1, 1])}
      signatures.each do |signature|
        run = ->(io : IO) do
          server = TestServer.new(io, CHAIN, SERVER.key)
          server.change = ->(type : Type, message : Bytes) do
            if type.certificate_verify?
              Ciphr::TLS::Writer.message(type) { |writer| writer.uint16(0x0403); writer.vector16 { writer.bytes(signature) } }
            else
              message
            end
          end
          server.handshake
        end
        error = connect(run) do |io|
          raised = expect_raises(Ciphr::TLS::Error, "does not have the key") { Client.new(io, HOST, roots: ROOTS) }
          raised.should_not be_a(Ciphr::TLS::CertificateError)
        end
        error.try(&.message).should eq("alert #{Ciphr::TLS::Alert::DecryptError.value}")
      end
    end

    it "limits ChangeCipherSpec records" do
      {32 => nil, 33 => "too many records"}.each do |count, message|
        # The server sends one itself.
        configure = ->(server : TestServer) do
          server.change = ->(type : Type, bytes : Bytes) do
            (count - 1).times { server.records.write_change_cipher_spec } if type.encrypted_extensions?
            bytes
          end
          nil
        end
        if message
          expect_raises(Ciphr::TLS::Error, message) { test_server(configure) { } }
        else
          test_server(configure) { }[1].should be_nil
        end
      end
    end

    it "rejects a ChangeCipherSpec record inside of a message" do
      hello = Bytes[22, 3, 3, 0, 2, 2, 0, 20, 3, 3, 0, 1, 1]
      io = IO::Stapled.new(IO::Memory.new(hello), IO::Memory.new)
      expect_raises(Ciphr::TLS::Error, "unexpected record") { Client.new(io, HOST, roots: ROOTS) }
    end

    # Each byte of each message of the server
    {Type::ServerHello, Type::EncryptedExtensions, Type::Certificate, Type::CertificateVerify, Type::Finished}.each do |type|
      it "rejects any change of #{type}" do
        size = 0
        count = ->(server : TestServer) do
          server.change = ->(sent : Type, message : Bytes) { size = message.size if sent == type; message }
          nil
        end
        test_server(count) { }

        # The certificate is long, and its content has specs of its own.
        (0...size).step(type.certificate? ? 7 : 1) do |i|
          # The server hashes the changed message, so only the content protects,
          # and the random number of a ServerHello may have any value.
          next if type.server_hello? && 6 <= i < 38
          change = ->(server : TestServer) do
            server.change = ->(sent : Type, message : Bytes) do
              message = message.dup
              # The size of signatures varies.
              message[i % message.size] ^= 1 if sent == type
              message
            end
            nil
          end
          # A timeout if the client waits for the rest of a longer message
          expect_raises(IO::Error) do
            client_io, server_io = UNIXSocket.pair
            client_io.read_timeout = server_io.read_timeout = 50.milliseconds
            spawn do
              server = TestServer.new(server_io, CHAIN, SERVER.key)
              change.call(server)
              server.handshake
            rescue
            ensure
              server_io.close
            end
            Client.new(client_io, HOST, roots: ROOTS)
          end
        end
      end
    end
  end

  describe "after the handshake" do
    none = ->(_server : TestServer) { }

    it "changes keys when the server does" do
      after = ->(server : TestServer) do
        server.write("one ")
        server.records.update_write_keys
        server.write("two ")
        # Asks for the same
        server.write_message(Bytes[24, 0, 0, 1, 1])
        server.records.write_keys = server.records.write_keys.not_nil!.next
        server.write("three")
        type, message = server.read
        type.should eq(Content::Handshake)
        message.should eq(Bytes[24, 0, 0, 1, 0])
        server.records.read_keys = server.records.read_keys.not_nil!.next
        String.new(server.read[1]).should eq("answer")
        server.close_notify
      end
      _, error = test_server(none, after) do |client|
        client.read_string(13).should eq("one two three")
        client << "answer"
        client.flush
        client.gets_to_end.should eq("")
      end
      error.should be_nil
    end

    it "ignores session tickets" do
      after = ->(server : TestServer) do
        server.write_message(Bytes[4, 0, 0, 2, 1, 2])
        server.write("hello")
        server.close_notify
      end
      test_server(none, after) { |client| client.gets_to_end.should eq("hello") }
    end

    it "raises if the connection ends without notice" do
      test_server(none, ->(server : TestServer) { server.write("hello") }) do |client|
        client.read_string(5).should eq("hello")
        expect_raises(Ciphr::TLS::Error, "without notice") { client.read_byte }
        expect_raises(Ciphr::TLS::Error, "earlier error") { client.read_byte }
      end
    end

    it "raises for alerts" do
      after = ->(server : TestServer) do
        server.records.write(Content::Alert, Bytes[2, 80])
        server.records.flush
      end
      test_server(none, after) do |client|
        expect_raises(Ciphr::TLS::Error, "internal error") { client.read_byte }
      end
    end

    it "rejects unexpected messages and records" do
      messages = {
        Bytes[13, 0, 0, 0]       => "unexpected message 13",
        Bytes[24, 0, 0, 1, 2]    => "invalid KeyUpdate",
        Bytes[24, 0, 0, 1, 0, 4] => "data before a key change",
        Bytes[4, 0xff, 0, 0]     => "message too long",
      }
      messages.each do |message, error|
        test_server(none, ->(server : TestServer) { server.write_message(message) }) do |client|
          expect_raises(Ciphr::TLS::Error, error) { client.read_byte }
        end
      end

      interrupted = ->(server : TestServer) { server.write_message(Bytes[4, 0]); server.write("hello") }
      test_server(none, interrupted) { |client| expect_raises(Ciphr::TLS::Error, "incomplete") { client.read_byte } }

      {Bytes[20, 3, 3, 0, 1, 1], Bytes[23, 3, 3, 0, 1, 1], Bytes[21, 3, 3, 0, 2, 1, 0]}.each do |record|
        plain = ->(io : IO) { TestServer.new(io, CHAIN, SERVER.key).handshake; io.write(record) }
        connect(plain) do |io|
          client = Client.new(io, HOST, roots: ROOTS)
          expect_raises(Ciphr::TLS::Error, "unexpected record") { client.read_byte }
        end
      end
    end

    it "rejects modified and too long records" do
      connect(->(io : IO) do
        server = TestServer.new(io, CHAIN, SERVER.key)
        server.handshake
        io.write(Bytes[23, 3, 3, 0, 30])
        io.write(Bytes.new(30))
      end) do |io|
        client = Client.new(io, HOST, roots: ROOTS)
        expect_raises(Ciphr::TLS::Error, "modified") { client.read_byte }
      end
      connect(->(io : IO) do
        TestServer.new(io, CHAIN, SERVER.key).handshake
        io.write(Bytes[23, 3, 3, 0x41, 1])
      end) do |io|
        client = Client.new(io, HOST, roots: ROOTS)
        expect_raises(Ciphr::TLS::Error, "too long") { client.read_byte }
      end
    end

    it "limits records without data" do
      useless = {
        # An empty record
        ->(server : TestServer) { server.records.write_keys.not_nil!.encrypt(Bytes[23], Bytes[23, 3, 3, 0, 17]) },
        # user_canceled, a session ticket
        ->(server : TestServer) { server.records.write(Content::Alert, Bytes[1, 90]) },
        ->(server : TestServer) { server.write_message(Bytes[4, 0, 0, 1, 1]) },
        ->(server : TestServer) do
          server.write_message(Bytes[24, 0, 0, 1, 1])
          server.records.write_keys = server.records.write_keys.not_nil!.next
        end,
      }
      useless.each do |send|
        after = ->(server : TestServer) do
          {32, 32, 33}.each do |count|
            count.times do
              if (parts = send.call(server)).is_a?({Bytes, Bytes})
                server.flush_raw(Bytes[23, 3, 3, 0, 17], *parts)
              end
            end
            server.write("x")
          end
          # The answers to KeyUpdates, until the client closes the connection
          while server.records.read
          end
        end
        test_server(none, after) do |client|
          client.read_string(2).should eq("xx")
          expect_raises(Ciphr::TLS::Error, "too many records") { client.read_byte }
        end
      end
    end

    it "sends nothing after an error" do
      received = [] of Content
      after = ->(server : TestServer) do
        server.write_message(Bytes[13, 0, 0, 0])
        while record = server.records.read
          received << record[0]
        end
      end
      _, error = test_server(none, after) do |client|
        expect_raises(Ciphr::TLS::Error, "unexpected message") { client.read_byte }
        client << "data"
        expect_raises(Ciphr::TLS::Error, "earlier error") { client.flush }
        expect_raises(Ciphr::TLS::Error, "earlier error") { client.close }
        client.closed?.should be_true
      end
      error.should be_nil
      received.should eq([Content::Alert])
    end

    it "sends nothing after an alert of the server" do
      received = [] of Content
      after = ->(server : TestServer) do
        server.records.write(Content::Alert, Bytes[2, 80])
        server.records.flush
        while record = server.records.read
          received << record[0]
        end
      end
      test_server(none, after) do |client|
        expect_raises(Ciphr::TLS::Error, "internal error") { client.read_byte }
        client << "data"
        expect_raises(Ciphr::TLS::Error, "earlier error") { client.flush }
      end
      received.should be_empty
    end

    it "can read again after a timeout" do
      after = ->(server : TestServer) do
        server.write("first")
        sleep 100.milliseconds
        server.write("second")
      end
      connect(->(io : IO) { s = TestServer.new(io, CHAIN, SERVER.key); s.handshake; after.call(s); sleep 50.milliseconds }) do |io|
        client = Client.new(io, HOST, roots: ROOTS)
        client.read_string(5).should eq("first")
        io.read_timeout = 20.milliseconds
        expect_raises(IO::TimeoutError) { client.read_byte }
        io.read_timeout = 1.second
        client.read_string(6).should eq("second")
      end
    end

    it "reads and writes at the same time" do
      data = "0123456789" * 200_000
      echo = ->(io : IO) do
        tls = OpenSSL::SSL::Socket::Server.new(io, openssl_context, sync_close: true)
        IO.copy(tls, tls, data.bytesize)
        tls.close
      end
      connect(echo) do |io|
        client = Client.new(io, HOST, roots: ROOTS)
        spawn { client << data; client.flush }
        client.gets_to_end.should eq(data)
      end
    end

    it "does not show the content in inspect" do
      test_server(none, ->(server : TestServer) { server.write("secret") }) do |client|
        client.read_byte
        client.inspect.should eq(client.to_s)
      end
    end
  end
end
