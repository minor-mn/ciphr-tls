require "./spec_helper"
require "openssl"

private HOST = "localhost"

private ROOT   = Certificates.authority("root")
private SERVER = Certificates.server(HOST, ROOT)
private ROOTS  = Certificates.store(ROOT)
private CHAIN  = [SERVER.der, ROOT.der]

private alias TLS = Ciphr::TLS

# Runs the handshake of a server over *io*, and returns it with its records.
private def accept(io : IO, protocols = [] of String, groups = TLS::Group.values, chain = CHAIN, key : TLS::PrivateKey = SERVER.key)
  records = TLS::RecordLayer.new(io)
  transport = TLS::RecordTransport.new(records, TLS::MessageBuffer.new)
  handshake = TLS::ServerHandshake.new(transport, chain, key, protocols, groups: groups)
  begin
    handshake.run
  rescue error : TLS::Error
    records.close(error.alert)
    raise error
  end
  {handshake, records}
end

# A certificate of *issuer* for a new P-384 key, with that key.
private def p384_server(issuer : Certificates::Issued) : {Bytes, Ciphr::P384::PrivateKey}
  key = Ciphr::P384::PrivateKey.generate
  public_key = key.public_key
  algorithm = Certificates.sequence(Certificates.oid("2a8648ce3d040302"))
  names = [HOST] of String | Bytes
  body = Certificates.sequence(
    Certificates.element(0xa0, Bytes[2, 1, 2]),
    Certificates.element(0x02, Bytes[3]),
    algorithm,
    Certificates.name(issuer.name),
    Certificates.sequence(Certificates.time(Time.utc - 1.day), Certificates.time(Time.utc + 1.day)),
    Certificates.name("server"),
    Certificates.sequence(
      Certificates.sequence(Certificates.oid("2a8648ce3d0201"), Certificates.oid("2b81040022")),
      Certificates.element(0x03, Bytes[0, 4], public_key.x, public_key.y)),
    Certificates.element(0xa3, Certificates.sequence(
      Certificates.alternative_names(names), Certificates.key_usage(0x80), Certificates.purpose(Certificates::SERVER_AUTH))))
  signature = Certificates.signature(issuer.key.sign(body))
  {Certificates.sequence(body, algorithm, Certificates.element(0x03, Bytes[0], signature)), key}
end

# Yields both ends of a connection, the server end in another fiber, and
# returns what that raised.
private def serve(server : IO -> _, &)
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

private def export(handshake : TLS::ServerHandshake) : Bytes
  TLS::KeySchedule.export(handshake.suite.algorithm, handshake.exporter_secret, "EXPORTER-test", Bytes[1, 2], 32)
end

describe Ciphr::TLS::ServerHandshake do
  it "serves the client of this shard" do
    exported = Bytes.empty
    server = ->(io : IO) do
      handshake, records = accept(io, ["h2", "http/1.1"])
      handshake.protocol.should eq("http/1.1")
      handshake.group.should eq(TLS::Group::X25519MLKEM768)
      exported = export(handshake)
      records.write(TLS::ContentType::ApplicationData, "hello".to_slice)
      records.flush
      type, content = records.read.not_nil!
      type.should eq(TLS::ContentType::ApplicationData)
      String.new(content).should eq("world")
    end
    error = serve(server) do |io|
      client = TLS::Client.new(io, HOST, roots: ROOTS, alpn: ["http/1.1"])
      client.alpn_protocol.should eq("http/1.1")
      client.certificate.should eq(SERVER.certificate)
      # The server has read the Finished by then.
      client.read_string(5).should eq("hello")
      client.export("EXPORTER-test", Bytes[1, 2]).should eq(exported)
      client.export("EXPORTER-test", Bytes[1, 3]).should_not eq(exported)
      client.export("EXPORTER-other", Bytes[1, 2]).should_not eq(exported)
      client.export("EXPORTER-test", Bytes[1, 2], 16).size.should eq(16)
      client << "world"
      client.flush
    end
    error.should be_nil
  end

  it "asks for another key with a HelloRetryRequest" do
    server = ->(io : IO) do
      handshake, records = accept(io, groups: [TLS::Group::SECP256R1])
      handshake.group.should eq(TLS::Group::SECP256R1)
      handshake.protocol.should eq("")
      records.write(TLS::ContentType::ApplicationData, "hello".to_slice)
      records.flush
    end
    error = serve(server) do |io|
      client = TLS::Client.new(io, HOST, roots: ROOTS)
      client.key_exchange.should eq("SECP256R1")
      client.read_string(5).should eq("hello")
    end
    error.should be_nil
  end

  it "exchanges keys with P-384" do
    server = ->(io : IO) do
      handshake, records = accept(io, groups: [TLS::Group::SECP384R1])
      handshake.group.should eq(TLS::Group::SECP384R1)
      records.write(TLS::ContentType::ApplicationData, "hello".to_slice)
      records.flush
    end
    error = serve(server) do |io|
      client = TLS::Client.new(io, HOST, roots: ROOTS)
      client.key_exchange.should eq("SECP384R1")
      client.read_string(5).should eq("hello")
    end
    error.should be_nil

    # It is the last choice of a server.
    TLS::Group.values.last.should eq(TLS::Group::SECP384R1)
  end

  it "rejects invalid keys of P-384" do
    keys = TLS::KeyShare.new
    valid = keys.public(TLS::Group::SECP384R1)
    valid.size.should eq(97)
    TLS::KeyShare.respond(TLS::Group::SECP384R1, valid)[1].size.should eq(48)
    share, secret = TLS::KeyShare.respond(TLS::Group::SECP384R1, valid)
    keys.secret(TLS::Group::SECP384R1, share).should eq(secret)

    compressed = valid.dup.tap { |bytes| bytes[0] = 2 }
    off_curve = valid.dup.tap { |bytes| bytes[96] ^= 1 }
    [valid[0, 96], Slice.join({valid, Bytes[0]}), compressed, off_curve, Bytes.new(97).tap { |bytes| bytes[0] = 4 }, Bytes.empty].each do |invalid|
      expect_raises(TLS::Error, "invalid key share") { TLS::KeyShare.respond(TLS::Group::SECP384R1, invalid) }
      expect_raises(TLS::Error, "invalid key share") { keys.secret(TLS::Group::SECP384R1, invalid) }
    end
  end

  it "has a certificate with a P-384 key" do
    der, key = p384_server(ROOT)
    exported = Bytes.empty
    server = ->(io : IO) do
      handshake, records = accept(io, chain: [der, ROOT.der], key: key)
      exported = export(handshake)
      records.write(TLS::ContentType::ApplicationData, "hello".to_slice)
      records.flush
    end
    error = serve(server) do |io|
      client = TLS::Client.new(io, HOST, roots: ROOTS)
      client.certificate.to_slice.should eq(der)
      client.certificate.public_key.should be_a(Ciphr::P384::PublicKey)
      client.read_string(5).should eq("hello")
      client.export("EXPORTER-test", Bytes[1, 2]).should eq(exported)
    end
    error.should be_nil

    # With the key of another certificate, the client notices.
    server = ->(io : IO) { accept(io, chain: [der, ROOT.der], key: Ciphr::P384::PrivateKey.generate) }
    serve(server) do |io|
      expect_raises(TLS::Error, "does not have the key of its certificate") { TLS::Client.new(io, HOST, roots: ROOTS) }
    end
    # Also with a key of the other curve
    server = ->(io : IO) { accept(io, chain: [der, ROOT.der], key: SERVER.key) }
    serve(server) do |io|
      expect_raises(TLS::Error, "does not have the key of its certificate") { TLS::Client.new(io, HOST, roots: ROOTS) }
    end
  end

  it "serves OpenSSL with P-384" do
    der, key = p384_server(ROOT)
    server = ->(io : IO) do
      handshake, records = accept(io, groups: [TLS::Group::SECP384R1], chain: [der, ROOT.der], key: key)
      handshake.group.should eq(TLS::Group::SECP384R1)
      _, content = records.read.not_nil!
      records.write(TLS::ContentType::ApplicationData, content)
      records.flush
      records.close(TLS::Alert::CloseNotify)
    end
    error = serve(server) do |io|
      file = File.tempname("ciphr-tls-root", ".pem")
      File.write(file, "-----BEGIN CERTIFICATE-----\n#{Base64.encode(ROOT.der)}-----END CERTIFICATE-----\n")
      begin
        context = OpenSSL::SSL::Context::Client.new
        context.ca_certificates = file
        client = OpenSSL::SSL::Socket::Client.new(io, context, hostname: HOST)
        client.tls_version.should eq("TLSv1.3")
        client << "ping"
        client.flush
        client.read_string(4).should eq("ping")
      ensure
        File.delete?(file)
      end
    end
    error.should be_nil
  end

  it "refuses a client without one of its protocols" do
    server = ->(io : IO) { accept(io, ["h3"]) }
    error = serve(server) do |io|
      expect_raises(TLS::Error, "no application protocol") { TLS::Client.new(io, HOST, roots: ROOTS, alpn: ["h2"]) }
    end
    error.should be_a(TLS::Error)
    error.not_nil!.message.should eq("no protocol in common")
  end

  it "serves OpenSSL" do
    {"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"}.each do |suite|
      next unless suite.includes?("CHACHA") || Ciphr::AES128GCM.supported?
      server = ->(io : IO) do
        handshake, records = accept(io, ["h2"])
        handshake.protocol.should eq("h2")
        _, content = records.read.not_nil!
        records.write(TLS::ContentType::ApplicationData, content)
        records.flush
        records.close(TLS::Alert::CloseNotify)
      end
      error = serve(server) do |io|
        file = File.tempname("ciphr-tls-root", ".pem")
        File.write(file, "-----BEGIN CERTIFICATE-----\n#{Base64.encode(ROOT.der)}-----END CERTIFICATE-----\n")
        begin
          context = OpenSSL::SSL::Context::Client.new
          context.ca_certificates = file
          context.cipher_suites = suite
          context.alpn_protocol = "h2"
          client = OpenSSL::SSL::Socket::Client.new(io, context, hostname: HOST)
          client.cipher.should eq(suite)
          client.tls_version.should eq("TLSv1.3")
          client.alpn_protocol.should eq("h2")
          client << "ping"
          client.flush
          client.read_string(4).should eq("ping")
        ensure
          File.delete?(file)
        end
      end
      error.should be_nil
    end
  end

  it "refuses a client that has only older versions" do
    server = ->(io : IO) { accept(io) }
    error = serve(server) do |io|
      context = OpenSSL::SSL::Context::Client.insecure
      context.add_options(OpenSSL::SSL::Options::NO_TLS_V1_3)
      expect_raises(OpenSSL::SSL::Error) { OpenSSL::SSL::Socket::Client.new(io, context) }
    end
    error.not_nil!.message.should eq("the client does not support TLS 1.3")
  end

  it "needs a certificate" do
    transport = TLS::RecordTransport.new(TLS::RecordLayer.new(IO::Memory.new), TLS::MessageBuffer.new)
    expect_raises(ArgumentError) { TLS::ServerHandshake.new(transport, [] of Bytes, SERVER.key, [] of String) }
  end
end

describe Ciphr::TLS::KeySchedule do
  it "exports the same for the same secret only" do
    algorithm = Ciphr::Algorithm::SHA256
    secret = Bytes.new(32, 1)
    first = TLS::KeySchedule.export(algorithm, secret, "EXPORTER-SSH3", Bytes.empty, 32)
    first.size.should eq(32)
    TLS::KeySchedule.export(algorithm, secret, "EXPORTER-SSH3", Bytes.empty, 32).should eq(first)
    TLS::KeySchedule.export(algorithm, Bytes.new(32, 2), "EXPORTER-SSH3", Bytes.empty, 32).should_not eq(first)
  end
end

describe Ciphr::TLS::Certificate do
  describe ".self_signed" do
    it "makes the same certificate each time, which a client can trust" do
      key = Ciphr::P256::PrivateKey.generate
      der = TLS::Certificate.self_signed(key, ["selfsigned.ssh3", "localhost"])
      TLS::Certificate.self_signed(key, ["selfsigned.ssh3", "localhost"]).should eq(der)

      certificate = TLS::Certificate.new(der)
      certificate.dns_names.should eq(["selfsigned.ssh3", "localhost"])
      certificate.signed_by?(certificate).should be_true
      certificate.public_key.should eq(key.public_key)
      certificate.not_after.year.should eq(9999)

      roots = TLS::TrustStore.new([certificate])
      TLS::Verifier.new(roots, TLS::Host.new("selfsigned.ssh3"), Time.utc).verify([certificate])
      expect_raises(TLS::CertificateError) do
        TLS::Verifier.new(roots, TLS::Host.new("example.com"), Time.utc).verify([certificate])
      end
    end

    it "is accepted by OpenSSL" do
      key = Ciphr::P256::PrivateKey.generate
      der = TLS::Certificate.self_signed(key, ["localhost"])
      file = File.tempname("ciphr-tls-self", ".pem")
      File.write(file, "-----BEGIN CERTIFICATE-----\n#{Base64.encode(der)}-----END CERTIFICATE-----\n")
      begin
        server = ->(io : IO) do
          records = TLS::RecordLayer.new(io)
          transport = TLS::RecordTransport.new(records, TLS::MessageBuffer.new)
          TLS::ServerHandshake.new(transport, [der], key, [] of String).run
          records.close(TLS::Alert::CloseNotify)
        end
        error = serve(server) do |io|
          context = OpenSSL::SSL::Context::Client.new
          context.ca_certificates = file
          client = OpenSSL::SSL::Socket::Client.new(io, context, hostname: "localhost")
          client.tls_version.should eq("TLSv1.3")
          client.read(Bytes.new(1)).should eq(0)
        end
        error.should be_nil
      ensure
        File.delete?(file)
      end
    end

    it "has IP addresses as such" do
      key = Ciphr::P256::PrivateKey.generate
      certificate = TLS::Certificate.new(TLS::Certificate.self_signed(key, ["localhost", "127.0.0.1", "::1"]))
      certificate.dns_names.should eq(["localhost"])
      certificate.ip_addresses.should eq([Bytes[127, 0, 0, 1], Bytes.new(16).tap { |bytes| bytes[15] = 1 }])
      roots = TLS::TrustStore.new([certificate])
      TLS::Verifier.new(roots, TLS::Host.new("127.0.0.1"), Time.utc).verify([certificate])
      TLS::Verifier.new(roots, TLS::Host.new("::1"), Time.utc).verify([certificate])
    end

    it "needs a name" do
      expect_raises(ArgumentError) { TLS::Certificate.self_signed(Ciphr::P256::PrivateKey.generate, [] of String) }
    end
  end
end
