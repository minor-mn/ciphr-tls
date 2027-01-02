require "./spec_helper"

private alias MTC = Ciphr::TLS::MTC
private alias Subtree = Ciphr::TLS::MTC::Subtree

private HOST = "localhost"

private def subtree(start, stop) : Subtree
  Subtree.new(start.to_u64, stop.to_u64)
end

# The leaves of the test vectors of the draft: one byte each, its index.
private LEAVES = Array.new(130) { |i| MerkleLog.digest(Bytes[0], Bytes[i]) }

private def each_subtree(&)
  0.upto(130) do |stop|
    0.upto(stop) do |start|
      yield subtree(start, stop) if subtree(start, stop).valid?
    end
  end
end

# A log with a certificate at *index*, and the landmark of the entries from
# *previous* up to *size*.
private class Issued
  getter log = MerkleLog.new
  getter key = Certificates::Key.generate
  getter body : Bytes
  getter index : Int32
  getter subtree : Subtree
  getter authority : MTC::Authority
  getter roots = Ciphr::TLS::TrustStore.new

  def initialize(@index = 11, previous = 5, size = 13, expires = Time.utc + 1.hour, **options)
    @log.fill(@index)
    @body = @log.add(HOST, @key, **options)
    @log.fill(size - @index - 1)
    @authority = MTC::Authority.new(@log.id)
    subtrees = Subtree.cover(previous.to_u64, size.to_u64)
    subtrees.each { |part| @authority.trust(log: @log.number, landmark: 3, subtree: part, hash: @log.hash(part), expires: expires) }
    @subtree = subtrees.find!(&.includes?(@index.to_u64))
    @roots << @authority
  end

  def proof(**options) : Bytes
    @log.proof(@index, @subtree, **options)
  end

  def der(proof = self.proof, body = @body) : Bytes
    @log.certificate(body, proof)
  end
end

private def verify(der : Bytes, roots, host = HOST, time = Time.utc)
  Ciphr::TLS::Verifier.new(roots, Ciphr::TLS::Host.new(host), time).verify([Ciphr::TLS::Certificate.new(der)])
end

private def reject(message, der : Bytes, roots, host = HOST, time = Time.utc)
  expect_raises(Ciphr::TLS::CertificateError, message) { verify(der, roots, host, time) }
end

private def handshake(issued : Issued, roots = issued.roots, configure : TestServer -> _ = ->(_server : TestServer) { }, &)
  client_io, server_io = UNIXSocket.pair
  client_io.read_timeout = server_io.read_timeout = 5.seconds
  server = TestServer.new(server_io, [issued.der], issued.key)
  configure.call(server)
  done = Channel(Nil).new(1)
  spawn do
    server.handshake
  rescue
  ensure
    done.send(nil)
  end
  begin
    yield Ciphr::TLS::Client.new(client_io, HOST, roots: roots), server
  ensure
    client_io.close
    done.receive
    server_io.close
  end
end

describe Ciphr::TLS::MTC do
  describe ".encode_id" do
    it "encodes the identifier of a trust anchor" do
      MTC.encode_id("32473.1").hexstring.should eq "81fd5901"
      MTC.encode_id("0").hexstring.should eq "00"
      MTC.encode_id("127.128.16383.16384").hexstring.should eq "7f8100ff7f818000"
      MTC.encode_id("18446744073709551615").hexstring.should eq "81ffffffffffffffff7f"
      MTC.name("32473.1").hexstring.should eq "30143112301006082b060105050719030d0481fd5901"
    end

    it "rejects what is not one" do
      ["", ".", "1.", ".1", "1..2", "01", "a", "1.-2", "18446744073709551616", "1 ", Array.new(17, "128").join('.')].each do |id|
        expect_raises(ArgumentError) { MTC.encode_id(id) }
      end
      MTC.encode_id(Array.new(16, "128").join('.')).size.should eq 32
    end
  end

  # The test vectors of draft-ietf-plants-merkle-tree-certs-09, appendix C.
  describe Subtree do
    it "has the hashes of the draft" do
      text = String.build do |io|
        each_subtree do |part|
          io << "[#{part.start}, #{part.stop}) " << MerkleLog.tree_hash(LEAVES[part.start...part.stop]).hexstring << '\n'
        end
      end
      Ciphr::Digest::SHA256.hexdigest(text).should eq "b82806ad4265bb151c1119c0f4db437bb4d1a1f887b3a7fba1cd4ebf552e3e81"
    end

    it "verifies the proofs of the draft" do
      other = Bytes.new(32, 0x5a_u8)
      text = String.build do |io|
        each_subtree do |part|
          leaves = LEAVES[part.start...part.stop]
          expected = MerkleLog.tree_hash(leaves)
          part.start.upto(part.stop.to_i64 - 1) do |index|
            path = MerkleLog.path((index - part.start).to_i, leaves)
            io << index << " [#{part.start}, #{part.stop})"
            path.each { |hash| io << ' ' << hash.hexstring }
            io << '\n'

            proof = Slice.join(path)
            part.root(index, LEAVES[index], proof).should eq expected
            wrong = [Slice.join({proof, Bytes[0]}), Slice.join({proof, other})]
            wrong << proof[0, proof.size - 1] << proof[0, proof.size - 32] unless proof.empty?
            wrong.each do |changed|
              result = begin
                part.root(index, LEAVES[index], changed)
              rescue Ciphr::TLS::CertificateError
                Bytes.empty
              end
              result.should_not eq expected
              # Too many or too few hashes are not evaluated at all.
              result.should be_empty unless changed.size == proof.size
            end
          end
        end
      end
      Ciphr::Digest::SHA256.hexdigest(text).should eq "ac2a8f989e44d99e399db448050ff5f19757df53cfb716aa81015d3955d8163f"
    end

    it "rejects an index outside of the subtree" do
      part = subtree(4, 8)
      proof = Slice.join(MerkleLog.path(1, LEAVES[4...8]))
      part.root(5_u64, LEAVES[5], proof).should eq MerkleLog.tree_hash(LEAVES[4...8])
      [3_u64, 8_u64].each do |index|
        expect_raises(Ciphr::TLS::CertificateError, "invalid proof") { part.root(index, LEAVES[5], proof) }
      end
      expect_raises(Ciphr::TLS::CertificateError, "invalid proof") { subtree(5, 8).root(5_u64, LEAVES[5], proof) }
      expect_raises(Ciphr::TLS::CertificateError, "invalid proof") { subtree(5, 5).root(5_u64, LEAVES[5], Bytes.empty) }
    end

    it "tells which are valid" do
      subtree(0, 0).valid?.should be_true
      subtree(7, 7).valid?.should be_true
      subtree(0, 13).valid?.should be_true
      subtree(4, 8).valid?.should be_true
      subtree(8, 13).valid?.should be_true
      subtree(5, 13).valid?.should be_false
      subtree(2, 1).valid?.should be_false
      subtree(6, 8).valid?.should be_true
      subtree(6, 9).valid?.should be_false

      # Large ones
      [{47, 1}, {48, -1}, {62, 1}, {63, -1}, {63, 1}, {64, -1}].each do |bits, offset|
        stop = bits == 64 ? UInt64::MAX : (1_u64 << bits) &+ offset
        Subtree.new(0_u64, stop).valid?.should be_true
      end
      [{46, 47, 1}, {46, 48, -1}, {61, 62, 1}, {61, 63, -1}, {62, 63, 1}, {62, 64, -1}].each do |start, bits, offset|
        stop = bits == 64 ? UInt64::MAX : (1_u64 << bits) &+ offset
        Subtree.new(1_u64 << start, stop).valid?.should be_false
      end
    end

    it "covers entries as the draft has it" do
      text = String.build do |io|
        0.upto(130) do |stop|
          0.upto(stop) do |start|
            left, right = Subtree.cover(start.to_u64, stop.to_u64)
            left.valid?.should be_true
            right.valid?.should be_true
            io << "[#{left.start}, #{left.stop}) [#{right.start}, #{right.stop})\n"
          end
        end
      end
      Ciphr::Digest::SHA256.hexdigest(text).should eq "7fd9c8b926e9d2b5cf831560e8ce295a5ef97ad5c5ede4ea0dea28a8c8fc8bb0"

      Subtree.cover(5_u64, 13_u64).should eq({subtree(4, 8), subtree(8, 13)})
      [
        {0x0_u64, 0x800000000000_u64, 0x0_u64, 0x400000000000_u64},
        {0x500000000000_u64, 0xd00000000000_u64, 0x400000000000_u64, 0x800000000000_u64},
        {0x7fffffffffff_u64, 0x800000000001_u64, 0x7fffffffffff_u64, 0x800000000000_u64},
        {0xfffffffffffe_u64, 0xffffffffffff_u64, 0xfffffffffffe_u64, 0xffffffffffff_u64},
        {0xffffffffffff_u64, 0xffffffffffff_u64, 0xffffffffffff_u64, 0xffffffffffff_u64},
        {0x0_u64, 0x4000000000000000_u64, 0x0_u64, 0x2000000000000000_u64},
        {0x2800000000000000_u64, 0x6800000000000000_u64, 0x2000000000000000_u64, 0x4000000000000000_u64},
        {0x3fffffffffffffff_u64, 0x4000000000000001_u64, 0x3fffffffffffffff_u64, 0x4000000000000000_u64},
        {0x7ffffffffffffffe_u64, 0x7fffffffffffffff_u64, 0x7ffffffffffffffe_u64, 0x7fffffffffffffff_u64},
        {0x7fffffffffffffff_u64, 0x7fffffffffffffff_u64, 0x7fffffffffffffff_u64, 0x7fffffffffffffff_u64},
        {0x0_u64, 0x8000000000000000_u64, 0x0_u64, 0x4000000000000000_u64},
        {0x5000000000000000_u64, 0xd000000000000000_u64, 0x4000000000000000_u64, 0x8000000000000000_u64},
        {0x7fffffffffffffff_u64, 0x8000000000000001_u64, 0x7fffffffffffffff_u64, 0x8000000000000000_u64},
        {0xfffffffffffffffe_u64, 0xffffffffffffffff_u64, 0xfffffffffffffffe_u64, 0xffffffffffffffff_u64},
        {0xffffffffffffffff_u64, 0xffffffffffffffff_u64, 0xffffffffffffffff_u64, 0xffffffffffffffff_u64},
      ].each do |start, stop, left_start, middle|
        Subtree.cover(start, stop).should eq({Subtree.new(left_start, middle), Subtree.new(middle, stop)})
      end
      expect_raises(ArgumentError) { Subtree.cover(2_u64, 1_u64) }
    end
  end

  describe MTC::Authority do
    it "accepts a certificate of a known landmark" do
      issued = Issued.new
      issued.subtree.should eq subtree(8, 13)
      certificate = Ciphr::TLS::Certificate.new(issued.der)
      certificate.mtc?.should be_true
      Certificates.server(HOST).certificate.mtc?.should be_false
      verify(issued.der, issued.roots)

      # In each place of both subtrees
      5.upto(12) do |index|
        other = Issued.new(index: index)
        verify(other.der, other.roots)
      end
      # A landmark with one subtree, and one with one entry
      [{0, 0, 8}, {3, 0, 5}, {7, 7, 8}, {0, 0, 1}].each do |index, previous, size|
        other = Issued.new(index: index, previous: previous, size: size)
        verify(other.der, other.roots)
      end
    end

    it "does what applies to all certificates" do
      issued = Issued.new
      reject("not for this host", issued.der, issued.roots, "example.com")
      expired = Issued.new(from: Time.utc - 2.days, to: Time.utc - 1.day)
      reject("expired", expired.der, expired.roots)
    end

    it "rejects a certificate that is not in the log" do
      issued = Issued.new
      # For another key: what is signed differs
      other = issued.log.body(HOST, Certificates::Key.generate, index: issued.index)[0]
      reject("not in the log", issued.der(body: other), issued.roots)
      # The proof of another entry
      reject("not in the log", issued.der(issued.log.proof(issued.index, issued.subtree, path: issued.log.path(10, issued.subtree))), issued.roots)
      # The number of another entry
      other = issued.log.body(HOST, issued.key, index: 10)[0]
      reject("not in the log", issued.der(body: other), issued.roots)

      proof = issued.proof
      proof[proof.size - 4] ^= 1
      reject("not in the log", issued.der(proof), issued.roots)
    end

    it "rejects unknown authorities, logs and landmarks" do
      issued = Issued.new
      reject("trusted authority", issued.der, Ciphr::TLS::TrustStore.new)
      reject("trusted authority", issued.der, Ciphr::TLS::TrustStore.new << MTC::Authority.new("32473.101"))
      reject("known landmark", issued.der, Ciphr::TLS::TrustStore.new << MTC::Authority.new(issued.log.id))

      # The same entries in another log
      other = MTC::Authority.new(issued.log.id)
      other.trust(log: 2, landmark: 3, subtree: issued.subtree, hash: issued.log.hash(issued.subtree), expires: Time.utc + 1.hour)
      reject("known landmark", issued.der, Ciphr::TLS::TrustStore.new << other)

      # A valid proof for a subtree that is not of a landmark
      whole = subtree(0, 13)
      reject("known landmark", issued.der(issued.log.proof(issued.index, whole)), issued.roots)

      # With a wrong hash for the landmark
      wrong = MTC::Authority.new(issued.log.id)
      wrong.trust(log: 1, landmark: 3, subtree: issued.subtree, hash: Bytes.new(32), expires: Time.utc + 1.hour)
      reject("not in the log", issued.der, Ciphr::TLS::TrustStore.new << wrong)
    end

    it "rejects a landmark that has expired" do
      issued = Issued.new(expires: Time.utc + 1.hour)
      verify(issued.der, issued.roots, time: Time.utc + 59.minutes)
      reject("known landmark", issued.der, issued.roots, time: Time.utc + 61.minutes)
    end

    it "rejects revoked certificates" do
      issued = Issued.new
      serial = 1_u64 << 48 | issued.index
      issued.authority.revoke(serial + 1..serial + 5)
      verify(issued.der, issued.roots)
      issued.authority.revoke(serial - 3..serial)
      reject("revoked", issued.der, issued.roots)

      {
        MTC::Authority.new(issued.log.id, min_serial: serial + 1),
        MTC::Authority.new(issued.log.id, max_serial: serial - 1),
      }.each do |authority|
        authority.trust(log: 1, landmark: 3, subtree: issued.subtree, hash: issued.log.hash(issued.subtree), expires: Time.utc + 1.hour)
        reject("revoked", issued.der, Ciphr::TLS::TrustStore.new << authority)
      end
      authority = MTC::Authority.new(issued.log.id, min_serial: serial, max_serial: serial)
      authority.trust(log: 1, landmark: 3, subtree: issued.subtree, hash: issued.log.hash(issued.subtree), expires: Time.utc + 1.hour)
      verify(issued.der, Ciphr::TLS::TrustStore.new << authority)
    end

    it "rejects invalid serial numbers" do
      # Log 0: revoked, as it is below the first serial number
      issued = Issued.new(serial: Bytes[0, 0, 0, 0, 0, 0, 0, 11])
      reject("revoked", issued.der, issued.roots)
      authority = MTC::Authority.new(issued.log.id, min_serial: 0_u64)
      authority.trust(log: 1, landmark: 3, subtree: issued.subtree, hash: issued.log.hash(issued.subtree), expires: Time.utc + 1.hour)
      reject("invalid serial number", issued.der, Ciphr::TLS::TrustStore.new << authority)

      # More than 64 bits
      issued = Issued.new(serial: Bytes[1, 0, 1, 0, 0, 0, 0, 0, 11])
      reject("invalid serial number", issued.der, issued.roots)

      # With a zero that is not needed
      issued = Issued.new(pad: true)
      reject("invalid serial number", issued.der, issued.roots)

      # The highest log
      issued = Issued.new(serial: Bytes[0xff, 0xff, 0, 0, 0, 0, 0, 11])
      reject("known landmark", issued.der, issued.roots)
    end

    it "hashes the extensions of the entry" do
      extensions = "f00000026869f0010000".hexbytes
      issued = Issued.new(entry_extensions: extensions)
      verify(issued.der(issued.proof(entry_extensions: extensions)), issued.roots)
      reject("not in the log", issued.der, issued.roots)
      reject("not in the log", issued.der(issued.proof(entry_extensions: "f00000026868f0010000".hexbytes)), issued.roots)

      # Not in the order of their types, twice, or cut off
      ["f0010000f0000000", "f0000000f0000000", "f00000", "f000000200"].each do |hex|
        reject("malformed proof", issued.der(issued.proof(entry_extensions: hex.hexbytes)), issued.roots)
      end
    end

    it "does not need signatures, but takes them in their order" do
      issued = Issued.new
      signature = ->(name : String) { Slice.join({Bytes[name.size // 2], name.hexbytes, Bytes[0, 3, 1, 2, 3]}) }
      verify(issued.der(issued.proof(signatures: signature.call("81fd5901"))), issued.roots)
      verify(issued.der(issued.proof(signatures: Slice.join({signature.call("ff"), signature.call("81fd5901"), signature.call("81fd5902")}))), issued.roots)

      [
        Slice.join({signature.call("81fd5901"), signature.call("ff")}),
        Slice.join({signature.call("81fd5902"), signature.call("81fd5901")}),
        Slice.join({signature.call("81fd5901"), signature.call("81fd5901")}),
        signature.call("81fd5901")[0..-2],
        Bytes[1, 0x81],
      ].each do |signatures|
        reject("malformed proof", issued.der(issued.proof(signatures: signatures)), issued.roots)
      end
    end

    it "rejects malformed proofs" do
      issued = Issued.new
      proof = issued.proof
      reject("malformed proof", issued.der(Slice.join({proof, Bytes[0]})), issued.roots)
      reject("malformed proof", issued.der(proof[0, proof.size - 1]), issued.roots)
      reject("malformed proof", issued.der(Bytes.empty), issued.roots)

      # Hashes that are not whole, or too few or too many
      path = issued.log.path(issued.index, issued.subtree)
      [path[0, path.size - 1], Slice.join({path, Bytes[0]}), path[0, path.size - 32], Slice.join({path, Bytes.new(32)})].each do |changed|
        reject("invalid proof", issued.der(issued.log.proof(issued.index, issued.subtree, path: changed)), issued.roots)
      end
      # A subtree that is none, and one without the entry
      reject("invalid proof", issued.der(issued.log.proof(issued.index, subtree(9, 13), path: path)), issued.roots)
      reject("invalid proof", issued.der(issued.log.proof(issued.index, subtree(4, 8), path: path)), issued.roots)

      # Bits that are not bytes
      der = issued.der
      position = der.size - proof.size - 1
      der[position].should eq 0
      der[position] = 1
      expect_raises(Ciphr::TLS::CertificateError, "malformed") { Ciphr::TLS::Certificate.new(der) }
    end

    it "rejects a certificate that claims another algorithm" do
      issued = Issued.new
      # With parameters: not the algorithm
      algorithm = Certificates.sequence(Certificates.oid("2b06010505070643"), Bytes[5, 0])
      body = issued.body
      der = Certificates.sequence(body, algorithm, Certificates.element(0x03, Bytes[0], issued.proof))
      expect_raises(Ciphr::TLS::CertificateError, "inconsistent") { Ciphr::TLS::Certificate.new(der) }
    end

    it "checks what it is told to trust" do
      authority = MTC::Authority.new("32473.100")
      time = Time.utc + 1.hour
      hash = Bytes.new(32)
      expect_raises(ArgumentError, "32 bytes") { authority.trust(log: 1, landmark: 1, subtree: subtree(0, 4), hash: Bytes.new(31), expires: time) }
      expect_raises(ArgumentError, "subtree") { authority.trust(log: 1, landmark: 1, subtree: subtree(5, 13), hash: hash, expires: time) }
      expect_raises(ArgumentError, "subtree") { authority.trust(log: 1, landmark: 1, subtree: Subtree.new(0_u64, (1_u64 << 48) + 1), hash: hash, expires: time) }
      expect_raises(ArgumentError, "log") { authority.trust(log: 0, landmark: 1, subtree: subtree(0, 4), hash: hash, expires: time) }
      expect_raises(ArgumentError, "log") { authority.trust(log: 65536, landmark: 1, subtree: subtree(0, 4), hash: hash, expires: time) }
      expect_raises(ArgumentError, "landmark") { authority.trust(log: 1, landmark: -1, subtree: subtree(0, 4), hash: hash, expires: time) }
      expect_raises(ArgumentError) { MTC::Authority.new("a") }
    end

    it "tells the landmarks that it knows" do
      authority = MTC::Authority.new("32473.100")
      store = Ciphr::TLS::TrustStore.new << authority
      store.empty?.should be_false
      store.trust_anchors(Time.utc).should be_empty

      hash = Bytes.new(32)
      authority.trust(log: 8, landmark: 41, subtree: subtree(0, 4), hash: hash, expires: Time.utc + 1.hour)
      authority.trust(log: 8, landmark: 42, subtree: subtree(4, 8), hash: hash, expires: Time.utc + 2.hours)
      authority.trust(log: 8, landmark: 42, subtree: subtree(8, 9), hash: hash, expires: Time.utc + 2.hours)
      authority.trust(log: 9, landmark: 0, subtree: subtree(0, 0), hash: hash, expires: Time.utc + 2.hours)
      store.trust_anchors(Time.utc).should eq [MTC.encode_id("32473.100.2.8.42")]
      store.trust_anchors(Time.utc + 90.minutes).should eq [MTC.encode_id("32473.100.2.8.42")]
      store.trust_anchors(Time.utc + 3.hours).should be_empty

      authority.trust(log: 9, landmark: 7, subtree: subtree(0, 2), hash: hash, expires: Time.utc + 1.hour)
      store << MTC::Authority.new("32473.5").trust(log: 1, landmark: 1, subtree: subtree(0, 2), hash: hash, expires: Time.utc + 1.hour)
      store.trust_anchors(Time.utc).map(&.hexstring).sort!.should eq ["32473.100.2.8.42", "32473.100.2.9.7", "32473.5.2.1.1"].map { |id| MTC.encode_id(id).hexstring }.sort!
    end
  end

  describe "in a handshake" do
    it "is told to the server and verified" do
      issued = Issued.new
      handshake(issued) do |client, server|
        client.certificate.mtc?.should be_true
        id = MTC.encode_id("32473.100.2.1.3")
        id.hexstring.should eq "81fd5964020103"
        extension = Ciphr::TLS::Writer.build do |writer|
          writer.uint16(51764)
          writer.vector16 { writer.vector16 { writer.vector8 { writer.bytes(id) } } }
        end
        extension.hexstring.should start_with "ca3400"
        server.client_hellos.first.hexstring.should contain extension.hexstring
      end
    end

    it "takes the answers of the server" do
      issued = Issued.new
      configure = ->(server : TestServer) do
        server.certificate_extensions[51764_u16] = Bytes.empty
        server.extensions[51764_u16] = Bytes[0, 5, 4, 0x81, 0xfd, 0x59, 0x01]
      end
      handshake(issued, configure: configure) { |client, _server| client.certificate.mtc?.should be_true }

      configure = ->(server : TestServer) { server.certificate_extensions[51764_u16] = Bytes[0]; nil }
      expect_raises(Ciphr::TLS::Error, "unexpected extension of a certificate") do
        handshake(issued, configure: configure) { }
      end

      # The most bytes of an identifier, and two of them
      long = Slice.join({Bytes[0, 35, 32], Bytes.new(32, 1_u8), Bytes[1, 5]})
      handshake(issued, configure: ->(server : TestServer) { server.extensions[51764_u16] = long; nil }) { }
      # Nothing, no identifier, an empty or too long one, and what is cut off or goes on
      [Bytes.empty, Bytes[0, 0], Bytes[0, 1, 0], Slice.join({Bytes[0, 34, 33], Bytes.new(33, 1_u8)}),
       Bytes[0, 3, 4, 1, 2], Bytes[0, 2, 1, 5, 0], Bytes[0, 5, 1, 5]].each do |data|
        error = expect_raises(Ciphr::TLS::Error) do
          handshake(issued, configure: ->(server : TestServer) { server.extensions[51764_u16] = data; nil }) { }
        end
        error.alert.should eq Ciphr::TLS::Alert::DecodeError
      end
    end

    it "does not tell or take anything without landmarks" do
      issued = Issued.new
      plain = Certificates.server(HOST)
      roots = Certificates.store(plain)
      {->(server : TestServer) { server.certificate_extensions[51764_u16] = Bytes.empty; nil },
       ->(server : TestServer) { server.extensions[51764_u16] = Bytes[0, 5, 4, 0x81, 0xfd, 0x59, 0x01]; nil },
       ->(_server : TestServer) { nil }}.each_with_index do |configure, index|
        client_io, server_io = UNIXSocket.pair
        client_io.read_timeout = server_io.read_timeout = 5.seconds
        server = TestServer.new(server_io, [plain.der], plain.key)
        configure.call(server)
        spawn do
          server.handshake
        rescue
        end
        if index == 2
          Ciphr::TLS::Client.new(client_io, HOST, roots: roots).close
          server.client_hellos.first.hexstring.should_not contain "ca34"
        else
          expect_raises(Ciphr::TLS::Error, "unexpected extension") { Ciphr::TLS::Client.new(client_io, HOST, roots: roots) }
        end
        server_io.close
      end

      # Not from a known authority
      expect_raises(Ciphr::TLS::CertificateError, "trusted authority") do
        handshake(issued, roots: roots) { }
      end
    end
  end
end
