require "./error"

module Ciphr::TLS
  # Types of handshake messages (RFC 8446, section 4).
  #
  # :nodoc:
  enum MessageType : UInt8
    ClientHello         =   1
    ServerHello         =   2
    NewSessionTicket    =   4
    EncryptedExtensions =   8
    Certificate         =  11
    CertificateRequest  =  13
    CertificateVerify   =  15
    Finished            =  20
    KeyUpdate           =  24
    MessageHash         = 254
  end

  # Extensions of handshake messages (RFC 8446, section 4.2).
  #
  # :nodoc:
  enum Extension : UInt16
    ServerName          =  0
    SupportedGroups     = 10
    SignatureAlgorithms = 13
    ALPN                = 16
    SupportedVersions   = 43
    Cookie              = 44
    KeyShare            = 51

    # RFC 9001, section 8.2
    QUICTransportParameters = 57

    # draft-ietf-tls-trust-anchor-ids-08, section 5.1
    TrustAnchors = 51764
  end

  # Decodes the data types of RFC 8446, section 3. Raises `Error` at the end of
  # the data.
  #
  # :nodoc:
  class Reader
    # Yields a reader for *bytes*, which must be read to the end.
    def self.read(bytes : Bytes, &)
      reader = new(bytes)
      result = yield reader
      reader.finish
      result
    end

    def initialize(@bytes : Bytes)
    end

    def empty? : Bool
      @bytes.empty?
    end

    # Raises unless everything has been read.
    def finish : Nil
      raise Error.new("message too long", Alert::DecodeError) unless empty?
    end

    def bytes(size : Int) : Bytes
      raise Error.new("message too short", Alert::DecodeError) if size > @bytes.size
      result = @bytes[0, size]
      @bytes += size
      result
    end

    def uint8 : UInt8
      bytes(1)[0]
    end

    def uint16 : UInt16
      IO::ByteFormat::BigEndian.decode(UInt16, bytes(2))
    end

    def uint24 : Int32
      bytes(3).reduce(0) { |result, byte| result << 8 | byte }
    end

    # Bytes after their size, a number of the given width.
    def vector8 : Bytes
      bytes(uint8)
    end

    def vector16 : Bytes
      bytes(uint16)
    end

    def vector24 : Bytes
      bytes(uint24)
    end

    # A list of extensions. Raises if one is repeated.
    def extensions : Hash(UInt16, Bytes)
      result = {} of UInt16 => Bytes
      Reader.read(vector16) do |list|
        until list.empty?
          type = list.uint16
          raise Error.new("repeated extension #{type}") if result.has_key?(type)
          result[type] = list.vector16
        end
      end
      result
    end
  end

  # Encodes the data types of RFC 8446, section 3.
  #
  # :nodoc:
  class Writer
    def self.build(&) : Bytes
      writer = new
      yield writer
      writer.to_slice
    end

    # A handshake message with its header.
    def self.message(type : MessageType, &) : Bytes
      build do |writer|
        writer.uint8(type)
        writer.vector24 { yield writer }
      end
    end

    def initialize
      @io = IO::Memory.new
    end

    def bytes(value : Bytes) : Nil
      @io.write(value)
    end

    def uint8(value : Int | Enum) : Nil
      @io.write_byte(value.to_u8)
    end

    def uint16(value : Int | Enum) : Nil
      @io.write_bytes(value.to_u16, IO::ByteFormat::BigEndian)
    end

    # Writes the size of what the block writes, and then that.
    def vector8(&) : Nil
      vector(1) { yield }
    end

    def vector16(&) : Nil
      vector(2) { yield }
    end

    def vector24(&) : Nil
      vector(3) { yield }
    end

    def extension(type : Extension, &) : Nil
      uint16(type)
      vector16 { yield }
    end

    def to_slice : Bytes
      @io.to_slice
    end

    private def vector(width : Int32, &) : Nil
      start = @io.pos
      width.times { @io.write_byte(0_u8) }
      yield
      size = @io.pos - start - width
      raise ArgumentError.new("too long") if size >= 1_i64 << (8 * width)
      width.times { |i| @io.to_slice[start + i] = (size >> (8 * (width - 1 - i))).to_u8! }
    end
  end
end
