require "socket"

module Ciphr::TLS
  # The name or IP address of a server, as in its certificate.
  #
  # :nodoc:
  struct Host
    # The name in lower case without a dot at the end, `nil` for an address.
    getter name : String?

    # The 4 or 16 bytes of an address, `nil` for a name.
    getter address : Bytes?

    # Raises `ArgumentError` unless *text* is a valid host name in ASCII or an IP
    # address.
    def initialize(text : String)
      if @address = Host.address?(text)
        @name = nil
      else
        name = text.downcase.rchop('.')
        raise ArgumentError.new("invalid host name: #{text.inspect}") unless Host.name?(name)
        @name = name
      end
    end

    # Whether *pattern*, a DNS name of a certificate, stands for this host.
    #
    # Only a whole first label can be a wildcard (RFC 6125, section 6.4.3).
    def matches?(pattern : String) : Bool
      return false unless name = @name
      pattern = pattern.downcase
      return name == pattern unless pattern.starts_with?("*.")

      # At least two labels must follow the wildcard.
      parent = pattern.lchop("*.")
      return false unless parent.includes?('.')
      _, dot, rest = name.partition('.')
      !dot.empty? && rest == parent
    end

    protected def self.name?(name : String) : Bool
      labels = name.split('.')
      # A number at the end belongs to a malformed address.
      return false if name.bytesize > 253 || labels.last.each_char.all?(&.ascii_number?)
      labels.all? do |label|
        1 <= label.bytesize <= 63 && label.each_char.all? { |char| char.ascii_alphanumeric? || char.in?('-', '_') }
      end
    end

    # The 4 or 16 bytes of an IP address, or `nil` if *text* is none.
    def self.address?(text : String) : Bytes?
      if fields = Socket::IPAddress.parse_v4_fields?(text)
        Bytes.new(4) { |i| fields[i] }
      elsif fields = Socket::IPAddress.parse_v6_fields?(text)
        Bytes.new(16) { |i| (fields[i // 2] >> (i.even? ? 8 : 0)).to_u8! }
      end
    end
  end
end
