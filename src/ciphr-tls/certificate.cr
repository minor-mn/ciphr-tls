require "base64"
require "ciphr/p256/private_key"
require "./der"
require "./host"
require "./mtc"
require "./signature"

module Ciphr::TLS
  # An X.509 certificate (RFC 5280).
  class Certificate
    # Parts of the server name that a certificate authority may be limited to.
    #
    # :nodoc:
    record NameConstraints,
      names : Array(String),
      addresses : Array(Bytes)

    # Extensions that are not needed to verify a certificate, even if critical:
    # policies only matter to those who require a certain one.
    private IGNORED = {"2.5.29.32"}

    # The whole certificate as DER.
    getter to_slice : Bytes

    # The names of the owner and of the issuer as DER.
    #
    # :nodoc:
    getter subject : Bytes
    # :nodoc:
    getter issuer : Bytes

    # The period in which the certificate is valid.
    getter not_before : Time
    getter not_after : Time

    # The host names it is for, which may start with `*.`.
    getter dns_names = [] of String

    # The IP addresses it is for, 4 or 16 bytes each.
    getter ip_addresses = [] of Bytes

    # Whether it may issue certificates.
    getter? ca = false

    # The most intermediate certificates below this one, `nil` for any number.
    #
    # :nodoc:
    getter max_path : Int32?

    # The bits of the key usage from the first on, `nil` for any usage.
    @key_usage : Bytes?

    # OIDs of the extended key usage, `nil` for any usage.
    @purposes : Array(String)?

    # :nodoc:
    getter permitted : NameConstraints?
    # :nodoc:
    getter excluded : NameConstraints?

    @signed : Bytes
    @algorithm : Bytes

    # The public key of the owner with its algorithm, as DER
    # (SubjectPublicKeyInfo).
    getter key_info : Bytes

    # What is in the place of the signature.
    #
    # :nodoc:
    getter signature : Bytes

    # The content of the serial number.
    #
    # :nodoc:
    getter serial : Bytes

    # What is before and after the serial number, the algorithm of the
    # signature and the key.
    @before_key : Bytes
    @after_key : Bytes

    # The first critical extension that is not supported.
    #
    # :nodoc:
    getter unsupported : String?

    # The key of the owner. Raises `CertificateError` if it is not supported.
    #
    # :nodoc:
    getter public_key : PublicKey { Signature.key(@key_info) }

    # Reads all certificates of a text with PEM blocks (`BEGIN CERTIFICATE`).
    # Raises `CertificateError` if one is malformed.
    def self.from_pem(text : String) : Array(Certificate)
      Certificate.each_pem(text).map { |der| new(der) }
    end

    # Returns the DER of each PEM block.
    #
    # :nodoc:
    def self.each_pem(text : String) : Array(Bytes)
      text.scan(/-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----/m).map do |match|
        Base64.decode(match[1])
      rescue Base64::Error
        raise CertificateError.new("malformed PEM")
      end
    end

    # Makes a certificate for *names*, host names or IP addresses, that *key*
    # has signed itself, as DER.
    #
    # The same arguments always give the same certificate, so that a client can
    # remember it. It is for a server, and it is also its own authority.
    def self.self_signed(key : P256::PrivateKey, names : Array(String),
                         not_before : Time = Time.utc(2024, 1, 1),
                         not_after : Time = Time.utc(9999, 12, 31, 23, 59, 59)) : Bytes
      raise ArgumentError.new("no name") if names.empty?
      names.each do |name|
        raise ArgumentError.new("invalid name: #{name.inspect}") unless name.ascii_only? && 1 <= name.bytesize <= 253
      end

      sequence = ->(parts : Array(Bytes)) { DER.encode(DER::SEQUENCE, Slice.join(parts)) }
      oid = ->(hex : String) { DER.encode(DER::OID, hex.hexbytes) }
      time = ->(value : Time) do
        value.year < 2050 ? DER.encode(DER::UTC_TIME, value.to_s("%y%m%d%H%M%SZ").to_slice) : DER.encode(DER::GENERALIZED_TIME, value.to_s("%Y%m%d%H%M%SZ").to_slice)
      end
      extension = ->(type : String, critical : Bool, value : Bytes) do
        sequence.call([oid.call(type), critical ? Bytes[DER::BOOLEAN, 1, 0xff] : Bytes.empty, DER.encode(DER::OCTET_STRING, value)])
      end

      # ecdsa-with-SHA256
      algorithm = sequence.call([oid.call("2a8648ce3d040302")])
      # commonName, a UTF8String
      name = sequence.call([DER.encode(0x31_u8, sequence.call([oid.call("550403"), DER.encode(0x0c_u8, names.first.to_slice)]))])
      public_key = key.public_key
      body = sequence.call([
        DER.encode(DER.constructed(0), DER.encode_integer(Bytes[2])), # version 3
        DER.encode_integer(Bytes[1]),                                 # serial number
        algorithm,
        name,
        sequence.call([time.call(not_before.to_utc), time.call(not_after.to_utc)]),
        name,
        sequence.call([
          # id-ecPublicKey, prime256v1
          sequence.call([oid.call("2a8648ce3d0201"), oid.call("2a8648ce3d030107")]),
          DER.encode(DER::BIT_STRING, Bytes[0, 4], public_key.x, public_key.y),
        ]),
        DER.encode(DER.constructed(3), sequence.call([
          # basicConstraints: an authority
          extension.call("551d13", true, sequence.call([Bytes[DER::BOOLEAN, 1, 0xff]])),
          # keyUsage: digitalSignature and keyCertSign
          extension.call("551d0f", true, DER.encode(DER::BIT_STRING, Bytes[2, 0x84])),
          # extKeyUsage: serverAuth
          extension.call("551d25", false, sequence.call([oid.call("2b06010505070301")])),
          # subjectAltName: iPAddress or dNSName
          extension.call("551d11", false, sequence.call(names.map do |text|
            address = Host.address?(text)
            address ? DER.encode(DER.primitive(7), address) : DER.encode(DER.primitive(2), text.to_slice)
          end)),
        ])),
      ])
      signature = Signature.encode_ecdsa(key.sign(body))
      sequence.call([body, algorithm, DER.encode(DER::BIT_STRING, Bytes[0], signature)])
    end

    # Reads a DER certificate. Raises `CertificateError` if it is malformed.
    def initialize(der : Bytes)
      @to_slice = der = der.dup
      whole = DER.new(der)
      certificate = DER.new(whole.content(DER::SEQUENCE))
      whole.finish

      @signed = certificate.raw
      @algorithm = certificate.raw
      @signature = certificate.bit_string
      certificate.finish

      body = DER.new(DER.new(@signed).content(DER::SEQUENCE))
      version_bytes = body.tag? == DER.constructed(0) ? body.raw(DER.constructed(0)) : Bytes.empty
      version = version_bytes.empty? ? 0 : DER.read(version_bytes, DER.constructed(0), &.small_integer)
      raise CertificateError.new("unknown certificate version") unless 0 <= version <= 2
      @serial = body.content(DER::INTEGER)
      raise CertificateError.new("inconsistent signature algorithm") unless body.raw == @algorithm
      @issuer = body.raw
      validity = body.raw
      @not_before, @not_after = DER.read(validity) { |times| {times.time, times.time} }
      @subject = body.raw
      @key_info = body.raw
      # Only a Merkle Tree Certificate needs it.
      @before_key = mtc? ? Slice.join({version_bytes, @issuer, validity, @subject}) : Bytes.empty
      @after_key = body.rest

      body.content?(DER.primitive(1))
      body.content?(DER.primitive(2))
      if version == 2 && (bytes = body.content?(DER.constructed(3)))
        DER.read(bytes) { |extensions| read_extensions(extensions) }
      end
      body.finish
    end

    # Whether the owner of *other* has signed this certificate.
    #
    # :nodoc:
    def signed_by?(other : Certificate) : Bool
      Signature.verify(other.public_key, @algorithm, @signed, @signature)
    end

    # Whether it is a Merkle Tree Certificate: it has a proof that it is in a
    # log in the place of a signature.
    def mtc? : Bool
      @algorithm == MTC::ALGORITHM
    end

    # The hash of its entry in a log that has *extensions*, a list with its
    # size (draft-ietf-plants-merkle-tree-certs-09, section 7.2). The entry is
    # what is signed but for the serial number and the algorithm of the
    # signature, and with the hash of the key in the place of the key.
    #
    # :nodoc:
    def entry_hash(extensions : Bytes) : Bytes
      algorithm = DER.read(@key_info) { |info| info.raw.tap { info.content(DER::BIT_STRING) } }
      MTC.hash(Bytes[0], extensions, Bytes[0, 1], @before_key, algorithm,
        Bytes[DER::OCTET_STRING, MTC::HASH_SIZE], MTC.hash(@key_info), @after_key)
    end

    # Whether the key may be used for bit *index* of the key usage.
    #
    # :nodoc:
    def key_usage?(index : Int32) : Bool
      return true unless usage = @key_usage
      byte = usage[index // 8]?
      !byte.nil? && byte.bit(7 - index % 8) == 1
    end

    # Whether it is for servers.
    #
    # :nodoc:
    def for_servers? : Bool
      return true unless purposes = @purposes
      # serverAuth and anyExtendedKeyUsage
      purposes.any?(&.in?("1.3.6.1.5.5.7.3.1", "2.5.29.37.0"))
    end

    # Whether it is for *host*.
    def for?(host : Host) : Bool
      if address = host.address
        ip_addresses.includes?(address)
      else
        dns_names.any? { |pattern| host.matches?(pattern) }
      end
    end

    # :nodoc:
    def ==(other : Certificate) : Bool
      to_slice == other.to_slice
    end

    def inspect(io : IO) : Nil
      to_s(io)
    end

    private def read_extensions(extensions : DER) : Nil
      seen = Set(String).new
      until extensions.empty?
        extensions.read do |extension|
          oid = extension.oid
          critical = extension.tag? == DER::BOOLEAN && extension.bool
          value = extension.content(DER::OCTET_STRING)
          raise CertificateError.new("repeated extension #{oid}") unless seen.add?(oid)
          @unsupported ||= oid if !read_extension(oid, value) && critical
        end
      end
    end

    # Returns whether the extension is fully supported.
    private def read_extension(oid : String, value : Bytes) : Bool
      case oid
      when "2.5.29.19" # basic constraints
        DER.read(value) do |der|
          @ca = der.tag? == DER::BOOLEAN && der.bool
          @max_path = der.small_integer unless der.empty?
        end
        true
      when "2.5.29.15" # key usage
        der = DER.new(value)
        bits = der.content(DER::BIT_STRING)
        der.finish
        raise CertificateError.new("malformed key usage") if bits.size < 2 || bits[0] > 7
        @key_usage = bits + 1
        true
      when "2.5.29.37" # extended key usage
        @purposes = DER.read(value) { |der| read_all(der, &.oid) }
        true
      when "2.5.29.17" # subject alternative name
        DER.read(value) { |der| read_names(der) }
        true
      when "2.5.29.30" # name constraints
        read_name_constraints(value)
      else
        IGNORED.includes?(oid)
      end
    end

    private def read_all(der : DER, & : DER -> T) : Array(T) forall T
      result = [] of T
      until der.empty?
        result << yield der
      end
      result
    end

    private def read_names(der : DER) : Nil
      until der.empty?
        if name = der.content?(DER.primitive(2))
          @dns_names << text(name)
        elsif address = der.content?(DER.primitive(7))
          raise CertificateError.new("malformed IP address") unless address.size.in?(4, 16)
          @ip_addresses << address
        else
          # Other names, like e-mail addresses, are never looked at.
          der.content(der.tag?.not_nil!)
        end
      end
    end

    # Returns whether all constraints are on host names and IP addresses.
    private def read_name_constraints(value : Bytes) : Bool
      supported = true
      DER.read(value) do |der|
        lists = {0, 1}.map do |tag|
          names = NameConstraints.new([] of String, [] of Bytes)
          if bytes = der.content?(DER.constructed(tag))
            list = DER.new(bytes)
            until list.empty?
              list.read do |subtree|
                if name = subtree.content?(DER.primitive(2))
                  names.names << text(name).downcase
                elsif address = subtree.content?(DER.primitive(7))
                  raise CertificateError.new("malformed IP address") unless address.size.in?(8, 32)
                  names.addresses << address
                else
                  subtree.content(subtree.tag? || 0_u8)
                  supported = false
                end
                # Limits on the depth must not be used.
                raise CertificateError.new("malformed name constraints") unless subtree.empty?
              end
            end
          end
          names
        end
        @permitted, @excluded = lists
      end
      supported
    end

    private def text(bytes : Bytes) : String
      raise CertificateError.new("malformed name") unless bytes.all? { |byte| 0x20 < byte < 0x7f }
      String.new(bytes)
    end
  end
end
