require "./spec_helper"

private HOST = "www.example.com"

private def verify(issued : Array(Certificates::Issued), roots, host = HOST, time = Time.utc)
  Ciphr::TLS::Verifier.new(roots, Ciphr::TLS::Host.new(host), time).verify(issued.map(&.certificate))
end

private def reject(message, issued, roots, host = HOST, time = Time.utc)
  expect_raises(Ciphr::TLS::CertificateError, message) { verify(issued, roots, host, time) }
end

describe Ciphr::TLS::Verifier do
  root = Certificates.authority("root")
  roots = Certificates.store(root)
  middle = Certificates.authority("middle", root)
  server = Certificates.server(HOST, middle)

  it "accepts a chain to a trusted certificate" do
    verify([server, middle], roots)
    verify([server, middle, root], roots)
    verify([Certificates.server(HOST, root)], roots)
  end

  it "accepts additional certificates in any order" do
    other = Certificates.authority("other")
    verify([server, other, root, middle], roots)
  end

  it "accepts a trusted server certificate" do
    self_signed = Certificates.server(HOST)
    verify([self_signed], Certificates.store(self_signed))
    reject("trusted authority", [self_signed], roots)
    reject("not for this host", [self_signed], Certificates.store(self_signed), "example.org")
  end

  it "rejects unknown authorities" do
    reject("trusted authority", [server], roots)
    reject("trusted authority", [server, middle], Ciphr::TLS::TrustStore.new)
    reject("trusted authority", [server, middle], Certificates.store(Certificates.authority("other")))
  end

  it "rejects an authority with the same name but another key" do
    reject("invalid signature", [server, middle], Certificates.store(Certificates.authority("root")))
    reject("invalid signature", [server, Certificates.authority("middle", root)], roots)
  end

  it "rejects a certificate for another host" do
    reject("not for this host", [server, middle], roots, "example.com")
    reject("not for this host", [server, middle], roots, "192.0.2.1")
    # The common name has no meaning.
    reject("not for this host", [Certificates.issue(HOST, root)], roots)
  end

  it "accepts IP addresses" do
    address = Certificates.server(Bytes[192, 0, 2, 1], root)
    verify([address], roots, "192.0.2.1")
    reject("not for this host", [address], roots, "192.0.2.2")
    # An address as a name
    reject("not for this host", [Certificates.server("192.0.2.1", root)], roots, "192.0.2.1")
  end

  it "checks the time of all certificates" do
    now = Time.utc
    reject("expired", [server, middle], roots, time: now + 2.days)
    reject("not valid before", [server, middle], roots, time: now - 2.days)

    old = Certificates.authority("middle", root, key: middle.key, to: now - 1.hour)
    reject("expired", [server, old], roots)
    # Another certificate for the same authority is valid.
    verify([server, old, middle], roots)

    old_root = Certificates.authority("root", key: root.key, to: now - 1.hour)
    reject("expired", [server, middle], Certificates.store(old_root))
    verify([server, middle], Certificates.store(old_root, root))
  end

  it "rejects issuers that are not authorities" do
    signer = Certificates.server(HOST, root)
    reject("not a certificate authority", [Certificates.server(HOST, signer), signer], roots)
    signer = Certificates.issue("no constraints", root)
    reject("not a certificate authority", [Certificates.server(HOST, signer), signer], roots)
    signer = Certificates.issue("wrong usage", root, [Certificates.basic_constraints(true), Certificates.key_usage(0x80)])
    reject("not a certificate authority", [Certificates.server(HOST, signer), signer], roots)
  end

  it "limits the length of chains" do
    short = Certificates.authority("short", root, max_path: 0)
    verify([Certificates.server(HOST, short), short], roots)
    below = Certificates.authority("below", short)
    reject("too many intermediate", [Certificates.server(HOST, below), below, short], roots)

    chain = [root]
    8.times { |i| chain.unshift(Certificates.authority("ca#{i}", chain.first)) }
    chain.unshift(Certificates.server(HOST, chain.first))
    reject("trusted authority", chain, roots)
  end

  it "ends for authorities that sign each other" do
    a = Certificates.authority("a")
    b = Certificates.authority("b", a)
    a2 = Certificates.authority("a", b, key: a.key)
    reject("trusted authority", [Certificates.server(HOST, a), a2, b, a], roots)
  end

  it "limits the number of signatures" do
    same = Array.new(40) { Certificates.authority("middle", root) }
    reject("too many signatures", [server] + same, roots)
  end

  it "rejects certificates for other purposes" do
    client = [Certificates.alternative_names([HOST] of String | Bytes), Certificates.purpose(Certificates::CLIENT_AUTH)]
    reject("not for servers", [Certificates.issue("client", root, client)], roots)

    clients = Certificates.authority("clients", root, [Certificates.purpose(Certificates::CLIENT_AUTH)])
    reject("not for servers", [Certificates.server(HOST, clients), clients], roots)

    names = Certificates.alternative_names([HOST] of String | Bytes)
    reject("not for signatures", [Certificates.issue("key", root, [names, Certificates.key_usage(0x20)])], roots)
  end

  it "rejects unknown critical extensions" do
    unknown = Certificates.extension("2a03", Bytes[5, 0], critical: true)
    reject("critical extension 1.2.3", [Certificates.server(HOST, root, [unknown])], roots)
    verify([Certificates.server(HOST, root, [Certificates.extension("2a03", Bytes[5, 0])])], roots)

    odd = Certificates.authority("odd", root, [unknown])
    reject("critical extension 1.2.3", [Certificates.server(HOST, odd), odd], roots)
  end

  describe "name constraints" do
    it "limits host names" do
      {"example.com" => true, HOST => true, ".example.com" => true, "" => true,
       "ample.com" => false, "example.org" => false, "a.www.example.com" => false}.each do |base, allowed|
        limited = Certificates.authority("limited", root, [Certificates.name_constraints(permitted: [base] of String | Bytes)])
        chain = [Certificates.server(HOST, limited), limited]
        allowed ? verify(chain, roots) : reject("not allowed to issue", chain, roots)

        limited = Certificates.authority("limited", root, [Certificates.name_constraints(excluded: [base] of String | Bytes)])
        chain = [Certificates.server(HOST, limited), limited]
        allowed ? reject("not allowed to issue", chain, roots) : verify(chain, roots)
      end
    end

    it "applies to the names that a wildcard stands for" do
      limited = Certificates.authority("limited", root, [Certificates.name_constraints(excluded: [HOST] of String | Bytes)])
      chain = [Certificates.server("*.example.com", limited), limited]
      reject("not allowed to issue", chain, roots)
      verify(chain, roots, "mail.example.com")
    end

    it "limits IP addresses" do
      range = Bytes[192, 0, 2, 0, 255, 255, 255, 0]
      limited = Certificates.authority("limited", root, [Certificates.name_constraints(permitted: [range] of String | Bytes)])
      verify([Certificates.server(Bytes[192, 0, 2, 9], limited), limited], roots, "192.0.2.9")
      reject("not allowed to issue", [Certificates.server(Bytes[192, 0, 3, 9], limited), limited], roots, "192.0.3.9")
    end

    it "applies to trusted certificates" do
      limited = Certificates.authority("limited", nil, [Certificates.name_constraints(permitted: ["example.org"] of String | Bytes)])
      reject("not allowed to issue", [Certificates.server(HOST, limited)], Certificates.store(limited))
    end
  end
end

describe Ciphr::TLS::Certificate do
  server = Certificates.server("*.example.com")

  it "shows its content" do
    certificate = server.certificate
    certificate.dns_names.should eq(["*.example.com"])
    certificate.ca?.should be_false
    certificate.for?(Ciphr::TLS::Host.new("www.example.com")).should be_true
    certificate.to_slice.should eq(server.der)
    certificate.inspect.should eq(certificate.to_s)
  end

  it "reads PEM" do
    pem = "text\n-----BEGIN CERTIFICATE-----\n#{Base64.encode(server.der)}-----END CERTIFICATE-----\n"
    Ciphr::TLS::Certificate.from_pem(pem * 2).map(&.to_slice).should eq([server.der, server.der])
    expect_raises(Ciphr::TLS::CertificateError) { Ciphr::TLS::Certificate.from_pem(pem.sub(/\nM/, "\n!")) }
  end

  it "verifies ECDSA signatures with all hashes" do
    # Self-signed by OpenSSL, with P-256 and P-384
    certificates = Ciphr::TLS::Certificate.from_pem(File.read("#{__DIR__}/fixtures/ecdsa.pem"))
    certificates.size.should eq(5)
    certificates.each { |certificate| certificate.signed_by?(certificate).should be_true }
    certificates[1].signed_by?(certificates[0]).should be_false
  end

  it "takes a malformed ECDSA signature for a wrong one" do
    issued = Certificates.authority("issuer")
    # The tag of the signature, which follows the only bit string at the end
    der = issued.der.dup
    start = (0...der.size - 1).to_a.rindex! { |i| der[i] == 3 && i + 2 + der[i + 1] == der.size }
    der[start + 3] = 0x31
    Ciphr::TLS::Certificate.new(der).signed_by?(issued.certificate).should be_false
  end

  it "rejects malformed key usages" do
    {Bytes[3, 2, 7, 0x80, 0], Bytes[3, 1, 0], Bytes[3, 0], Bytes[3, 2, 8, 0x80]}.each do |value|
      issued = Certificates.issue("usage", nil, [Certificates.extension("551d0f", value)])
      expect_raises(Ciphr::TLS::CertificateError, "malformed") { issued.certificate }
    end
  end

  it "rejects repeated extensions" do
    twice = Certificates.issue("twice", nil, [Certificates.basic_constraints(false)] * 2)
    expect_raises(Ciphr::TLS::CertificateError, "repeated") { twice.certificate }
  end

  it "raises only CertificateError for damaged certificates" do
    accepted = 0
    server.der.size.times do |i|
      expect_raises(Ciphr::TLS::CertificateError) { Ciphr::TLS::Certificate.new(server.der[0, i]) }
      {0x01, 0x80, 0xff}.each do |bits|
        damaged = server.der.dup
        damaged[i] ^= bits
        begin
          certificate = Ciphr::TLS::Certificate.new(damaged)
          accepted += 1 if certificate.signed_by?(server.certificate)
        rescue Ciphr::TLS::CertificateError
        end
      end
    end
    accepted.should eq(0)
  end
end
