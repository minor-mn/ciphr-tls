require "base64"
require "./der"
require "./host"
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
    @signature : Bytes
    @key_info : Bytes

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
      version = body.tag? == DER.constructed(0) ? body.read(DER.constructed(0), &.small_integer) : 0
      raise CertificateError.new("unknown certificate version") unless 0 <= version <= 2
      body.content(DER::INTEGER) # serial number
      raise CertificateError.new("inconsistent signature algorithm") unless body.raw == @algorithm
      @issuer = body.raw
      @not_before, @not_after = body.read { |validity| {validity.time, validity.time} }
      @subject = body.raw
      @key_info = body.raw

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
