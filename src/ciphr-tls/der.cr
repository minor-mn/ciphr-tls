require "./error"

module Ciphr::TLS
  # Reads the elements of a DER encoding (ITU-T X.690) one after the other.
  # Raises `CertificateError` if it is malformed.
  #
  # :nodoc:
  class DER
    BOOLEAN          = 0x01_u8
    INTEGER          = 0x02_u8
    BIT_STRING       = 0x03_u8
    OCTET_STRING     = 0x04_u8
    NULL             = 0x05_u8
    OID              = 0x06_u8
    UTC_TIME         = 0x17_u8
    GENERALIZED_TIME = 0x18_u8
    SEQUENCE         = 0x30_u8

    # Primitive and constructed elements with a context-specific *tag*.
    def self.primitive(tag : Int32) : UInt8
      0x80_u8 | tag
    end

    def self.constructed(tag : Int32) : UInt8
      0xa0_u8 | tag
    end

    def initialize(@bytes : Bytes)
    end

    # Encodes an element with *tag* that has *contents* one after the other.
    def self.encode(tag : UInt8, *contents : Bytes) : Bytes
      size = contents.sum(&.size)
      io = IO::Memory.new(size + 6)
      io.write_byte(tag)
      if size < 0x80
        io.write_byte(size.to_u8)
      else
        count = size < 0x100 ? 1 : size < 0x1_0000 ? 2 : size < 0x100_0000 ? 3 : 4
        io.write_byte(0x80_u8 | count)
        count.times { |i| io.write_byte((size >> (8 * (count - 1 - i))).to_u8!) }
      end
      contents.each { |content| io.write(content) }
      io.to_slice
    end

    # Encodes the big-endian number *value*, which is not negative.
    def self.encode_integer(value : Bytes) : Bytes
      while value.size > 1 && value[0] == 0
        value += 1
      end
      return encode(INTEGER, Bytes[0]) if value.empty?
      value[0] >= 0x80 ? encode(INTEGER, Bytes[0], value) : encode(INTEGER, value)
    end

    # Reads *bytes*, which must be a single element with *tag*, and yields its
    # content, which must be read to the end.
    def self.read(bytes : Bytes, tag : UInt8 = SEQUENCE, &)
      der = new(bytes)
      result = der.read(tag) { |content| yield content }
      der.finish
      result
    end

    def empty? : Bool
      @bytes.empty?
    end

    # Raises unless everything has been read.
    def finish : Nil
      raise malformed unless empty?
    end

    # What has not been read.
    def rest : Bytes
      @bytes
    end

    # Returns the tag of the next element.
    def tag? : UInt8?
      @bytes[0]?
    end

    # Reads the next element and returns its content.
    def content(tag : UInt8) : Bytes
      raise malformed unless tag? == tag
      element[1]
    end

    # Reads the next element, if it has *tag*, and returns its content.
    def content?(tag : UInt8) : Bytes?
      element[1] if tag? == tag
    end

    # Reads the next element and yields its content, which must be read to the
    # end.
    def read(tag : UInt8 = SEQUENCE, &)
      der = DER.new(content(tag))
      result = yield der
      der.finish
      result
    end

    # Reads the next element with *tag* and returns it with its header.
    def raw(tag : UInt8 = SEQUENCE) : Bytes
      raise malformed unless tag? == tag
      element[0]
    end

    def bool : Bool
      value = content(BOOLEAN)
      raise malformed unless value.size == 1 && value[0].in?(0x00_u8, 0xff_u8)
      value[0] != 0
    end

    # A non-negative integer, big-endian without leading zeros. 0 is empty.
    def integer : Bytes
      value = content(INTEGER)
      raise malformed if value.empty? || value[0] >= 0x80
      return value if value[0] != 0
      raise malformed if value.size > 1 && value[1] < 0x80
      value + 1
    end

    # A non-negative integer that fits in 31 bits.
    def small_integer : Int32
      value = integer
      raise malformed if value.size > 4 || (value.size == 4 && value[0] >= 0x80)
      value.reduce(0) { |result, byte| result << 8 | byte }
    end

    # A bit string with whole bytes.
    def bit_string : Bytes
      value = content(BIT_STRING)
      raise malformed unless value[0]? == 0
      value + 1
    end

    # An object identifier in its usual form, like `"2.5.29.17"`.
    def oid : String
      value = content(OID)
      raise malformed if value.empty? || value[-1] >= 0x80

      numbers = [] of UInt64
      number = 0_u64
      start = true
      value.each do |byte|
        raise malformed if (start && byte == 0x80) || number >= 1_u64 << 56
        number = number << 7 | (byte & 0x7f)
        start = byte < 0x80
        next unless start
        if numbers.empty?
          first = Math.min(number // 40, 2_u64)
          numbers << first
          number -= 40 * first
        end
        numbers << number
        number = 0_u64
      end
      numbers.join('.')
    end

    def time : Time
      utc = tag? == UTC_TIME
      text = String.new(content(utc ? UTC_TIME : GENERALIZED_TIME))
      digits = text.rchop('Z')
      unless text.bytesize == (utc ? 13 : 15) && text.ends_with?('Z') && digits.each_char.all?(&.ascii_number?)
        raise malformed
      end

      # Two digits stand for 1950 to 2049 (RFC 5280, section 4.1.2.5.1).
      digits = "#{digits < "50" ? "20" : "19"}#{digits}" if utc
      Time.utc(digits[0, 4].to_i, digits[4, 2].to_i, digits[6, 2].to_i,
        digits[8, 2].to_i, digits[10, 2].to_i, digits[12, 2].to_i)
    rescue ArgumentError
      raise malformed
    end

    # Reads the next element. Returns it with and without its header.
    private def element : {Bytes, Bytes}
      raise malformed if @bytes.size < 2
      # Tags above 30 have more than one byte. Certificates do not use them.
      raise malformed if @bytes[0] & 0x1f == 0x1f

      header = 2
      size = @bytes[1].to_i
      if size >= 0x80
        count = size - 0x80
        raise malformed unless 1 <= count <= 3 && @bytes.size >= 2 + count
        size = @bytes[2, count].reduce(0) { |result, byte| result << 8 | byte }
        # The length must have the shortest form.
        raise malformed if size < 0x80 || @bytes[2] == 0
        header += count
      end
      raise malformed if size > @bytes.size - header

      whole = @bytes[0, header + size]
      @bytes += whole.size
      {whole, whole + header}
    end

    private def malformed : CertificateError
      CertificateError.new("malformed certificate or signature")
    end
  end
end
