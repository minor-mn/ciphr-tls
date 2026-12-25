require "ciphr/p256/private_key"

# Makes certificates, also invalid ones. All keys are P-256.
module Certificates
  extend self

  alias Key = Ciphr::P256::PrivateKey

  # A certificate with the key of its owner.
  record Issued, der : Bytes, key : Key, name : String do
    def certificate
      Ciphr::TLS::Certificate.new(der)
    end
  end

  SERVER_AUTH = "2b06010505070301"
  CLIENT_AUTH = "2b06010505070302"

  def element(tag : Int, *contents) : Bytes
    content = IO::Memory.new
    contents.each { |part| content.write(part.to_slice) }
    io = IO::Memory.new
    io.write_byte(tag.to_u8)
    if content.size < 0x80
      io.write_byte(content.size.to_u8)
    else
      io.write_byte(0x82_u8)
      io.write_bytes(content.size.to_u16, IO::ByteFormat::BigEndian)
      # The shortest form
      return element_short(tag, content.to_slice) if content.size < 0x100
    end
    io.write(content.to_slice)
    io.to_slice
  end

  private def element_short(tag, content)
    Slice.join({Bytes[tag.to_u8, 0x81, content.size.to_u8], content})
  end

  def sequence(*contents) : Bytes
    element(0x30, *contents)
  end

  def oid(hex : String) : Bytes
    element(0x06, hex.hexbytes)
  end

  def name(text : String) : Bytes
    sequence(element(0x31, sequence(oid("550403"), element(0x0c, text))))
  end

  def extension(oid_hex : String, value : Bytes, critical = false) : Bytes
    critical ? sequence(oid(oid_hex), Bytes[1, 1, 0xff], element(0x04, value)) : sequence(oid(oid_hex), element(0x04, value))
  end

  def basic_constraints(ca : Bool, max_path : Int32? = nil) : Bytes
    parts = IO::Memory.new
    parts.write(Bytes[1, 1, 0xff]) if ca
    parts.write(Bytes[2, 1, max_path.to_u8]) if max_path
    extension("551d13", sequence(parts), critical: true)
  end

  # *bits* is the first byte of the key usage: 0x80 for signatures, 0x04 for
  # certificates.
  def key_usage(bits : Int) : Bytes
    extension("551d0f", element(0x03, Bytes[0, bits.to_u8]), critical: true)
  end

  def purpose(oid_hex : String) : Bytes
    extension("551d25", sequence(oid(oid_hex)))
  end

  def alternative_names(names : Array(String | Bytes)) : Bytes
    parts = names.map { |name| name.is_a?(String) ? element(0x82, name) : element(0x87, name) }
    extension("551d11", sequence(Slice.join(parts)))
  end

  def name_constraints(permitted : Array(String | Bytes) = [] of String | Bytes, excluded : Array(String | Bytes) = [] of String | Bytes) : Bytes
    lists = {permitted, excluded}.map_with_index do |names, i|
      next Bytes.empty if names.empty?
      element(0xa0 + i, Slice.join(names.map { |name| sequence(name.is_a?(String) ? element(0x82, name) : element(0x87, name)) }))
    end
    extension("551d1e", sequence(*lists), critical: true)
  end

  def time(time : Time) : Bytes
    time.year < 2050 ? element(0x17, time.to_s("%y%m%d%H%M%SZ")) : element(0x18, time.to_s("%Y%m%d%H%M%SZ"))
  end

  def signature(signature : Bytes) : Bytes
    numbers = {signature[0, 32], signature[32, 32]}.map do |number|
      number = number[(number.index { |byte| byte != 0 } || 31)..]
      number[0] >= 0x80 ? element(0x02, Bytes[0], number) : element(0x02, number)
    end
    sequence(*numbers)
  end

  # Without an *issuer*, the certificate is self-signed.
  def issue(name : String, issuer : Issued? = nil, extensions : Array(Bytes) = [] of Bytes, *,
            key : Key = Key.generate, from : Time = Time.utc - 1.day, to : Time = Time.utc + 1.day) : Issued
    algorithm = sequence(oid("2a8648ce3d040302"))
    public_key = key.public_key
    body = sequence(
      element(0xa0, Bytes[2, 1, 2]),
      element(0x02, Bytes[1]),
      algorithm,
      name(issuer.try(&.name) || name),
      sequence(time(from), time(to)),
      name(name),
      sequence(
        sequence(oid("2a8648ce3d0201"), oid("2a8648ce3d030107")),
        element(0x03, Bytes[0, 4], public_key.x, public_key.y)),
      extensions.empty? ? Bytes.empty : element(0xa3, sequence(Slice.join(extensions))))
    signature = signature((issuer.try(&.key) || key).sign(body))
    Issued.new(sequence(body, algorithm, element(0x03, Bytes[0], signature)), key, name)
  end

  def authority(name : String, issuer : Issued? = nil, extensions : Array(Bytes) = [] of Bytes, max_path : Int32? = nil, **options) : Issued
    issue(name, issuer, [basic_constraints(true, max_path), key_usage(0x04)] + extensions, **options)
  end

  def server(host : String | Bytes, issuer : Issued? = nil, extensions : Array(Bytes) = [] of Bytes, **options) : Issued
    names = [host] of String | Bytes
    issue("server", issuer, [alternative_names(names), key_usage(0x80), purpose(SERVER_AUTH)] + extensions, **options)
  end

  def store(*issued : Issued) : Ciphr::TLS::TrustStore
    Ciphr::TLS::TrustStore.new(issued.map(&.certificate).to_a)
  end
end
