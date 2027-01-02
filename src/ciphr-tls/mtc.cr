require "ciphr/digest/sha256"
require "./certificate"
require "./wire"

module Ciphr::TLS
  # Merkle Tree Certificates (draft-ietf-plants-merkle-tree-certs-09): a
  # certificate is an entry of the log of its authority, and proves so with the
  # hashes up to a part of the log that is known beforehand, a landmark. There
  # is no signature.
  #
  # Only such certificates are verified, and only with SHA-256. Those that are
  # signed by the authority and by witnesses of the log instead are not.
  module MTC
    # Size in bytes of a hash.
    HASH_SIZE = 32

    # id-alg-mtcProof without parameters, what such a certificate has as the
    # algorithm of its signature.
    #
    # :nodoc:
    ALGORITHM = Bytes[0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x43]

    # The serial numbers that an authority may use, unless it is told otherwise.
    MIN_SERIAL = 1_u64 << 48
    MAX_SERIAL = UInt64::MAX

    # The most bytes of the identifier of a trust anchor.
    private MAX_ID_SIZE = 32

    # id-rdna-trustAnchorID
    private NAME_ATTRIBUTE = Bytes[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x19, 0x03]

    private RELATIVE_OID = 0x0d_u8

    # Returns the bytes of the identifier of a trust anchor, like `"32473.1"`:
    # the numbers below 1.3.6.1.4.1 as they are in an object identifier
    # (draft-ietf-tls-trust-anchor-ids-08, section 4).
    #
    # Raises `ArgumentError` if it is not one.
    def self.encode_id(id : String) : Bytes
      io = IO::Memory.new
      parts = id.split('.')
      parts.each do |part|
        unless part.size.in?(1..20) && part.each_char.all?(&.ascii_number?) && (part == "0" || !part.starts_with?('0'))
          raise ArgumentError.new("invalid trust anchor identifier: #{id.inspect}")
        end
        number = part.to_u64? || raise ArgumentError.new("invalid trust anchor identifier: #{id.inspect}")
        groups = Math.max((70 - number.leading_zeros_count) // 7, 1)
        groups.times do |i|
          shift = 7 * (groups - 1 - i)
          io.write_byte(((number >> shift) & 0x7f).to_u8 | (shift > 0 ? 0x80_u8 : 0_u8))
        end
      end
      raise ArgumentError.new("trust anchor identifier too long: #{id.inspect}") if io.size > MAX_ID_SIZE
      io.to_slice
    end

    # Returns the name that an authority with this identifier has as the issuer
    # of its certificates, as DER.
    #
    # :nodoc:
    def self.name(id : String) : Bytes
      value = DER.encode(RELATIVE_OID, encode_id(id))
      DER.encode(DER::SEQUENCE, DER.encode(0x31_u8, DER.encode(DER::SEQUENCE, NAME_ATTRIBUTE, value)))
    end

    # :nodoc:
    def self.hash(*parts : Bytes) : Bytes
      digest = Digest::SHA256.new
      parts.each { |part| digest.update(part) }
      digest.final
    end

    # The entries of a log from *start* up to, but without, *stop*.
    record Subtree, start : UInt64, stop : UInt64 do
      # Whether the entries are all those below one node of the tree, or of the
      # tree as it was when it had *stop* entries (section 4.1).
      def valid? : Bool
        return false if start > stop
        size = stop - start
        return start == 0 if size > 1_u64 << 63
        # The smallest power of two that is not less than the size
        mask = size <= 1 ? 0_u64 : (1_u64 << (64 - (size - 1).leading_zeros_count)) &- 1
        start & mask == 0
      end

      def includes?(index : UInt64) : Bool
        start <= index < stop
      end

      # Returns the two subtrees that together have the entries from *start* up
      # to *stop*, and possibly some before (section 4.5.1). These are the ones
      # of a landmark: from the size of the log at the landmark before up to
      # its own. The second one, or both, may be empty.
      #
      # Raises `ArgumentError` if *start* is above *stop*.
      def self.cover(start : UInt64, stop : UInt64) : {Subtree, Subtree}
        raise ArgumentError.new("the start is above the end") if start > stop
        return {new(start, stop), new(stop, stop)} if stop - start <= 1

        last = stop - 1
        # The highest bit in which the first and the last differ
        split = 63 - (start ^ last).leading_zeros_count
        low = (1_u64 << split) &- 1
        middle = last & ~low
        # Above the highest of the low bits of the start that is not set
        left_split = 64 - (~start & low).leading_zeros_count
        {new(start & ~((1_u64 << left_split) &- 1), middle), new(middle, stop)}
      end

      # Returns the hash that the subtree has if its entry *index* has the hash
      # *entry*, and *proof* are the hashes beside the way up (section 4.3.2).
      #
      # Raises `CertificateError` if that cannot be.
      #
      # :nodoc:
      def root(index : UInt64, entry : Bytes, proof : Bytes) : Bytes
        raise invalid unless valid? && includes?(index) && proof.size % HASH_SIZE == 0

        node = index - start
        last = stop - start - 1
        result = entry
        (proof.size // HASH_SIZE).times do |i|
          other = proof[i * HASH_SIZE, HASH_SIZE]
          raise invalid if last == 0
          if node.odd? || node == last
            result = MTC.hash(Bytes[1], other, result)
            until node.odd? || node == 0
              node >>= 1
              last >>= 1
            end
          else
            result = MTC.hash(Bytes[1], result, other)
          end
          node >>= 1
          last >>= 1
        end
        raise invalid unless last == 0
        result
      end

      private def invalid : CertificateError
        CertificateError.new("invalid proof of a certificate")
      end
    end

    # What a certificate has in the place of a signature (section 6.2).
    #
    # :nodoc:
    record Proof, extensions : Bytes, subtree : Subtree, hashes : Bytes do
      # Raises `CertificateError` if *bytes* are malformed.
      def self.new(bytes : Bytes) : Proof
        Reader.read(bytes) do |reader|
          # As they are hashed, with their size
          extensions = Reader.new(bytes).bytes(2 + reader.vector16.size)
          check_extensions(extensions + 2)
          subtree = Subtree.new(uint48(reader), uint48(reader))
          hashes = reader.vector16
          check_signatures(reader.vector24)
          new(extensions, subtree, hashes)
        end
      rescue error : Error
        raise error if error.is_a?(CertificateError)
        raise CertificateError.new("malformed proof of a certificate")
      end

      private def self.uint48(reader : Reader) : UInt64
        reader.bytes(6).reduce(0_u64) { |result, byte| result << 8 | byte }
      end

      # Those of the entry in the log. None is known, and what they say does
      # not matter, but they are in the order of their types.
      private def self.check_extensions(bytes : Bytes) : Nil
        Reader.read(bytes) do |list|
          last = -1
          until list.empty?
            type = list.uint16.to_i
            list.vector16
            raise CertificateError.new("malformed proof of a certificate") unless type > last
            last = type
          end
        end
      end

      # The signatures of the authority and of witnesses. They are not
      # verified, but shorter names come first, and then the lower ones.
      private def self.check_signatures(bytes : Bytes) : Nil
        Reader.read(bytes) do |list|
          last = Bytes.empty
          until list.empty?
            name = list.vector8
            list.vector16
            ordered = name.size > last.size || (name.size == last.size && (name <=> last) > 0)
            raise CertificateError.new("malformed proof of a certificate") unless ordered && name.size <= 32
            last = name
          end
        end
      end
    end

    # An authority that issues Merkle Tree Certificates, with the landmarks of
    # its logs that are known. Add it to a `TrustStore`.
    #
    # ```
    # authority = Ciphr::TLS::MTC::Authority.new("32473.100")
    # first, second = Ciphr::TLS::MTC::Subtree.cover(previous_size, size)
    # authority.trust(log: 1, landmark: 42, subtree: first, hash: first_hash, expires: time)
    # authority.trust(log: 1, landmark: 42, subtree: second, hash: second_hash, expires: time)
    # roots << authority
    # ```
    #
    # Nothing here tells whether a hash is the one of the log: that is up to
    # the one who gets the landmarks.
    class Authority
      private record Landmark, log : UInt64, number : UInt64, subtree : Subtree, hash : Bytes, expires : Time

      # The identifier of its trust anchor, like `"32473.100"`.
      getter id : String

      # Its name in certificates as DER.
      #
      # :nodoc:
      getter name : Bytes

      @landmarks = [] of Landmark
      @revoked = [] of Range(UInt64, UInt64)

      # Serial numbers below *min_serial* or above *max_serial* are revoked.
      #
      # Raises `ArgumentError` if *id* is not an identifier.
      def initialize(@id : String, *, @min_serial : UInt64 = MIN_SERIAL, @max_serial : UInt64 = MAX_SERIAL)
        @name = MTC.name(@id)
      end

      # Trusts that the *subtree* of the log with the number *log* has *hash*,
      # until *expires*. It is of the landmark with the number *landmark*.
      #
      # Raises `ArgumentError` for what cannot be a landmark.
      def trust(*, log : Int, landmark : Int, subtree : Subtree, hash : Bytes, expires : Time) : self
        raise ArgumentError.new("the hash must be #{HASH_SIZE} bytes") unless hash.size == HASH_SIZE
        raise ArgumentError.new("invalid subtree") unless subtree.valid? && subtree.stop <= 1_u64 << 48
        raise ArgumentError.new("invalid number of a log") unless 1 <= log <= 0xffff
        raise ArgumentError.new("invalid number of a landmark") if landmark < 0
        # Nothing is in an empty one.
        return self if subtree.start == subtree.stop
        @landmarks << Landmark.new(log.to_u64, landmark.to_u64, subtree, hash.dup, expires)
        self
      end

      # Revokes the certificates with the serial numbers in *serials*: the
      # number of the log times 2^48, and the index of the entry.
      def revoke(serials : Range(UInt64, UInt64)) : self
        @revoked << serials
        self
      end

      # Verifies that *certificate* is in a log, in the place of the signature
      # (section 7.2). *time* is when.
      #
      # Raises `CertificateError` if it is not known to be.
      #
      # :nodoc:
      def verify(certificate : Certificate, time : Time) : Nil
        raise CertificateError.new("not a Merkle Tree Certificate") unless certificate.mtc?
        proof = Proof.new(certificate.signature)

        bytes = certificate.serial
        raise CertificateError.new("invalid serial number of a certificate") if bytes.empty? || bytes[0] >= 0x80
        if bytes[0] == 0 && bytes.size > 1
          # Only before a byte that would make it negative
          raise CertificateError.new("invalid serial number of a certificate") if bytes[1] < 0x80
          bytes += 1
        end
        raise CertificateError.new("invalid serial number of a certificate") if bytes.size > 8
        serial = bytes.reduce(0_u64) { |result, byte| result << 8 | byte }
        if serial < @min_serial || serial > @max_serial || @revoked.any?(&.includes?(serial))
          raise CertificateError.new("the certificate is revoked", Alert::CertificateRevoked)
        end
        log = serial >> 48
        index = serial & ((1_u64 << 48) - 1)
        raise CertificateError.new("invalid serial number of a certificate") if log == 0

        hash = proof.subtree.root(index, certificate.entry_hash(proof.extensions), proof.hashes)
        known = @landmarks.select do |landmark|
          landmark.log == log && landmark.subtree == proof.subtree && time <= landmark.expires
        end
        if known.empty?
          raise CertificateError.new("the certificate is not from a known landmark", Alert::UnknownCA)
        end
        raise CertificateError.new("the certificate is not in the log of its authority") unless known.any? { |landmark| landmark.hash == hash }
      end

      # The identifiers to tell a server which certificates can be verified at
      # *time*: for each log the landmarks up to the last one (section 8.2.1).
      #
      # :nodoc:
      def trust_anchors(time : Time) : Array(Bytes)
        active = @landmarks.select { |landmark| time <= landmark.expires }
        active.group_by(&.log).map do |log, landmarks|
          MTC.encode_id("#{@id}.2.#{log}.#{landmarks.max_of(&.number)}")
        end
      end
    end
  end
end
