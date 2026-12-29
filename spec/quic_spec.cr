require "./spec_helper"

private alias TLS = Ciphr::TLS
private alias QUIC = Ciphr::TLS::QUICHandshake

private KEY         = Ciphr::P256::PrivateKey.generate
private CERTIFICATE = TLS::Certificate.self_signed(KEY, ["selfsigned.ssh3"])
private ROOTS       = TLS::TrustStore.new([TLS::Certificate.new(CERTIFICATE)])

# What one side got out of a handshake.
private class Result
  getter events = [] of QUIC::Event
  getter secrets = {} of String => Bytes

  def parameters : Bytes
    events.each { |event| return event.bytes if event.is_a?(QUIC::Parameters) }
    Bytes.empty
  end

  def failure : String
    events.each { |event| return event.error.message.to_s if event.is_a?(QUIC::Failure) }
    ""
  end

  def complete? : Bool
    events.any?(QUIC::Complete)
  end
end

# Carries the events of *from* to *to* until the handshake is over. *change*
# gets what is sent, and returns what arrives instead.
private def carry(from : QUIC, to : QUIC, result : Result, done : Channel(Nil),
                  change : Proc(TLS::Level, Bytes, Bytes)) : Nil
  spawn do
    loop do
      # Closed when the handshake of this side has ended
      event = from.events.receive? || break
      result.events << event
      case event
      in QUIC::Data
        # In parts, as CRYPTO frames may come
        bytes = change.call(event.level, event.bytes)
        bytes.each_slice(700) { |part| to.receive(event.level, Bytes.new(part.size) { |i| part[i] }) }
      in QUIC::ReadSecret  then result.secrets["read #{event.level}"] = event.secret
      in QUIC::WriteSecret then result.secrets["write #{event.level}"] = event.secret
      in QUIC::Parameters
      in QUIC::Complete then break
      in QUIC::Failure  then break
      end
    end
    done.send(nil)
  end
end

private def handshake(client : QUIC, server : QUIC,
                      change : Proc(TLS::Level, Bytes, Bytes) = ->(_level : TLS::Level, bytes : Bytes) { bytes },
                      close : Bool = true) : {Result, Result}
  results = {Result.new, Result.new}
  done = Channel(Nil).new(2)
  carry(client, server, results[0], done, change)
  carry(server, client, results[1], done, ->(_level : TLS::Level, bytes : Bytes) { bytes })
  client.start
  server.start
  2.times do
    select
    when done.receive
    when timeout(5.seconds)
      # The other side waits for what never comes.
      break
    end
  end
  if close
    client.close
    server.close
  end
  results
end

private def new_client(protocols = ["h3"], roots = ROOTS, untrusted = ->(_certificate : TLS::Certificate, _error : TLS::CertificateError) { false },
                       parameters = "client parameters".to_slice)
  QUIC.client("selfsigned.ssh3", protocols, parameters, roots, untrusted)
end

private def new_server(protocols = ["h3"])
  QUIC.server([CERTIFICATE], KEY, protocols, "server parameters".to_slice)
end

describe Ciphr::TLS::QUICHandshake do
  it "gives both sides the same secrets" do
    client, server = new_client, new_server
    client.client?.should be_true
    server.client?.should be_false
    expect_raises(ArgumentError) { client.export("EXPORTER-SSH3") }

    ours, theirs = handshake(client, server)
    ours.failure.should eq("")
    theirs.failure.should eq("")
    ours.complete?.should be_true
    theirs.complete?.should be_true

    {"Handshake", "Application"}.each do |level|
      ours.secrets["write #{level}"].should eq(theirs.secrets["read #{level}"])
      ours.secrets["read #{level}"].should eq(theirs.secrets["write #{level}"])
    end
    ours.secrets.size.should eq(4)
    ours.secrets["write Handshake"].should_not eq(ours.secrets["read Handshake"])

    String.new(ours.parameters).should eq("server parameters")
    String.new(theirs.parameters).should eq("client parameters")
    client.protocol.should eq("h3")
    server.protocol.should eq("h3")
    client.peer_certificate.should eq(CERTIFICATE)
    server.peer_certificate.empty?.should be_true
    client.export("EXPORTER-SSH3").should eq(server.export("EXPORTER-SSH3"))
    client.export("EXPORTER-SSH3").size.should eq(32)
  end

  it "sends the messages in the packets that RFC 9001 has them in" do
    ours, theirs = handshake(new_client, new_server)
    ours.events.select(QUIC::Data).map(&.level).should eq([TLS::Level::Initial, TLS::Level::Handshake])
    theirs.events.select(QUIC::Data).map(&.level).should eq([TLS::Level::Initial, TLS::Level::Handshake])
    # A ClientHello without a session, which records have for middleboxes
    hello = ours.events.select(QUIC::Data).first.bytes
    hello[0].should eq(1)
    hello[4 + 2 + 32].should eq(0)
  end

  it "lets the client decide about an unknown certificate" do
    seen = Bytes.empty
    reason = TLS::Alert::CloseNotify
    untrusted = ->(certificate : TLS::Certificate, error : TLS::CertificateError) do
      seen = certificate.to_slice
      reason = error.alert
      true
    end
    client = new_client(roots: TLS::TrustStore.new([] of TLS::Certificate), untrusted: untrusted)
    ours, _ = handshake(client, new_server)
    ours.failure.should eq("")
    seen.should eq(CERTIFICATE)
    reason.should eq(TLS::Alert::UnknownCA)
    client.complete?.should be_true
  end

  it "fails for an unknown certificate otherwise" do
    client = new_client(roots: TLS::TrustStore.new([] of TLS::Certificate))
    ours, _ = handshake(client, new_server)
    ours.failure.should_not eq("")
    ours.events.last.as(QUIC::Failure).error.should be_a(TLS::CertificateError)
    client.complete?.should be_false
    client.peer_certificate.empty?.should be_true
  end

  it "fails without a protocol in common" do
    server = new_server(["other"])
    _, theirs = handshake(new_client, server)
    theirs.failure.should eq("no protocol in common")
    theirs.events.last.as(QUIC::Failure).error.alert.should eq(TLS::Alert::NoApplicationProtocol)
    server.complete?.should be_false
  end

  it "fails for a modified handshake" do
    # The last byte of the Finished of the client
    change = ->(level : TLS::Level, bytes : Bytes) do
      bytes = bytes.dup
      bytes[-1] ^= 1 if level.handshake?
      bytes
    end
    _, theirs = handshake(new_client, new_server, change)
    theirs.failure.should eq("the handshake was modified")
  end

  it "fails for messages in the wrong packets" do
    server = new_server
    server.start
    server.receive(TLS::Level::Handshake, Bytes[1, 0, 0, 0])
    event = server.events.receive
    event.as(QUIC::Failure).error.alert.should eq(TLS::Alert::UnexpectedMessage)
    server.close
  end

  it "allows only tickets from the server after the handshake" do
    client, server = new_client, new_server
    handshake(client, server, close: false).each(&.failure.should(eq("")))
    ticket, update = Bytes[4, 0, 0, 1, 0], Bytes[24, 0, 0, 1, 0]

    client.receive(TLS::Level::Application, ticket)
    client.receive(TLS::Level::Application, update)
    failure = client.events.receive.as(QUIC::Failure)
    failure.error.message.should eq("unexpected message 24 after the handshake")
    failure.error.alert.should eq(TLS::Alert::UnexpectedMessage)

    server.receive(TLS::Level::Application, ticket)
    server.events.receive.as(QUIC::Failure).error.message.should eq("unexpected message 4 after the handshake")
    client.close
    server.close
  end

  it "closes the events when the handshake is closed" do
    client = new_client
    client.start
    client.events.receive.should be_a(QUIC::Data)
    client.close
    select
    when event = client.events.receive?
      event.should be_nil
    when timeout(5.seconds)
      fail "the events are still open"
    end
  end

  it "keeps the last events after a failure" do
    server = new_server
    server.start
    server.receive(TLS::Level::Handshake, Bytes[1, 0, 0, 0])
    server.events.receive?.should be_a(QUIC::Failure)
    server.events.receive?.should be_nil
  end

  it "accepts empty transport parameters" do
    client, server = new_client(parameters: Bytes.empty), new_server
    ours, theirs = handshake(client, server)
    ours.failure.should eq("")
    theirs.failure.should eq("")
    theirs.events.select(QUIC::Parameters).map(&.bytes).should eq([Bytes.empty])
  end

  it "needs a protocol" do
    expect_raises(ArgumentError) { new_client([] of String) }
    expect_raises(ArgumentError) { new_server([] of String) }
  end
end
