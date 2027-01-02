require "./certificates"

# A log of Merkle Tree Certificates, written from the definitions (RFC 9162,
# section 2.1) and not with the code that is tested.
class MerkleLog
  alias Subtree = Ciphr::TLS::MTC::Subtree

  MTC_ALGORITHM = Certificates.sequence(Certificates.oid("2b06010505070643"))

  getter id : String
  getter number : Int32

  # The hashes of the entries
  getter entries = [] of Bytes

  def initialize(@id : String = "32473.100", @number : Int32 = 1)
  end

  def self.digest(*parts : Bytes) : Bytes
    Ciphr::Digest::SHA256.digest(Slice.join(parts))
  end

  # MTH
  def self.tree_hash(entries : Array(Bytes)) : Bytes
    return digest(Bytes.empty) if entries.empty?
    return entries[0] if entries.size == 1
    half = split(entries.size)
    digest(Bytes[1], tree_hash(entries[0, half]), tree_hash(entries[half..]))
  end

  # PATH
  def self.path(index : Int32, entries : Array(Bytes)) : Array(Bytes)
    return [] of Bytes if entries.size == 1
    half = split(entries.size)
    if index < half
      path(index, entries[0, half]) << tree_hash(entries[half..])
    else
      path(index - half, entries[half..]) << tree_hash(entries[0, half])
    end
  end

  # The largest power of two below *size*
  private def self.split(size : Int32) : Int32
    half = 1
    while half * 2 < size
      half *= 2
    end
    half
  end

  def hash(subtree : Subtree) : Bytes
    MerkleLog.tree_hash(@entries[subtree.start...subtree.stop])
  end

  def path(index : Int, subtree : Subtree) : Bytes
    Slice.join(MerkleLog.path((index - subtree.start).to_i, @entries[subtree.start...subtree.stop]))
  end

  # Adds entries that are not certificates.
  def fill(count : Int32) : Nil
    count.times { @entries << MerkleLog.digest(Bytes[0], Bytes[0, 0, 0, 0]) }
  end

  def serial(index : Int) : Bytes
    bytes = Bytes.new(8)
    IO::ByteFormat::BigEndian.encode(@number.to_u64 << 48 | index.to_u64, bytes)
    bytes
  end

  # What is signed of a certificate for the entry *index*, and the hash of the
  # entry.
  def body(host : String, key : Certificates::Key, *, index : Int = @entries.size, serial : Bytes = serial(index),
           issuer : Bytes = Ciphr::TLS::MTC.name(@id), entry_extensions : Bytes = Bytes.empty, pad : Bool = false,
           from : Time = Time.utc - 1.day, to : Time = Time.utc + 1.day) : {Bytes, Bytes}
    public_key = key.public_key
    key_algorithm = Certificates.sequence(Certificates.oid("2a8648ce3d0201"), Certificates.oid("2a8648ce3d030107"))
    key_info = Certificates.sequence(key_algorithm, Certificates.element(0x03, Bytes[0, 4], public_key.x, public_key.y))
    names = [host] of String | Bytes
    extensions = Certificates.element(0xa3, Certificates.sequence(
      Certificates.alternative_names(names), Certificates.key_usage(0x80), Certificates.purpose(Certificates::SERVER_AUTH)))
    version = Certificates.element(0xa0, Bytes[2, 1, 2])
    validity = Certificates.sequence(Certificates.time(from), Certificates.time(to))
    subject = Certificates.name("server")
    # As short as it can be, unless *pad*
    serial = serial[(serial.index { |byte| byte != 0 } || serial.size - 1)..]
    serial = Slice.join({Bytes[0], serial}) if serial[0] >= 0x80
    serial = Slice.join({Bytes[0], serial}) if pad
    number = Certificates.element(0x02, serial)
    body = Certificates.sequence(version, number, MTC_ALGORITHM, issuer, validity, subject, key_info, extensions)

    size = Bytes[entry_extensions.size >> 8, entry_extensions.size & 0xff]
    entry = Slice.join({size, entry_extensions, Bytes[0, 1], version, issuer, validity, subject, key_algorithm,
                        Bytes[4, 32], MerkleLog.digest(key_info), extensions})
    {body, MerkleLog.digest(Bytes[0], entry)}
  end

  def proof(index : Int, subtree : Subtree, *, entry_extensions : Bytes = Bytes.empty, signatures : Bytes = Bytes.empty,
            path : Bytes = path(index, subtree)) : Bytes
    Ciphr::TLS::Writer.build do |writer|
      writer.vector16 { writer.bytes(entry_extensions) }
      {subtree.start, subtree.stop}.each do |value|
        writer.uint16(value >> 32)
        writer.uint16((value >> 16) & 0xffff)
        writer.uint16(value & 0xffff)
      end
      writer.vector16 { writer.bytes(path) }
      writer.vector24 { writer.bytes(signatures) }
    end
  end

  def certificate(body : Bytes, proof : Bytes) : Bytes
    Certificates.sequence(body, MTC_ALGORITHM, Certificates.element(0x03, Bytes[0], proof))
  end

  # Adds a certificate for *host* to the log. Returns what is signed of it.
  def add(host : String, key : Certificates::Key, **options) : Bytes
    body, hash = body(host, key, **options)
    @entries << hash
    body
  end
end
