require "./key_schedule"

module Ciphr::TLS
  # :nodoc:
  enum ContentType : UInt8
    ChangeCipherSpec = 20
    Alert            = 21
    Handshake        = 22
    ApplicationData  = 23
  end

  # Encrypts or decrypts the records of one direction (RFC 8446, section 5).
  #
  # :nodoc:
  class TrafficKeys
    # How many records it has processed.
    getter sequence = 0_u64

    @cipher : AESGCM | ChaCha20Poly1305
    @iv : Bytes

    def initialize(@suite : CipherSuite, @secret : Bytes)
      @cipher = @suite.cipher(expand("key", @suite.key_size))
      @iv = expand("iv", 12)
    end

    def encrypt(plaintext : Bytes, header : Bytes) : {Bytes, Bytes}
      @cipher.encrypt(next_nonce, plaintext, header)
    end

    # Raises `AuthenticationError` if the record was modified.
    def decrypt(ciphertext : Bytes, tag : Bytes, header : Bytes) : Bytes
      @cipher.decrypt(next_nonce, ciphertext, tag, header)
    end

    # The keys after a KeyUpdate.
    def next : TrafficKeys
      TrafficKeys.new(@suite, expand("traffic upd", @secret.size))
    end

    private def expand(label : String, size : Int32) : Bytes
      KeySchedule.expand_label(@suite.algorithm, @secret, label, Bytes.empty, size)
    end

    private def next_nonce : Bytes
      nonce = @iv.dup
      8.times { |i| nonce[11 - i] ^= (@sequence >> (8 * i)).to_u8! }
      @sequence += 1
      nonce
    end
  end

  # Reads and writes records, from the handshake on encrypted.
  #
  # One fiber may read while another one writes.
  #
  # :nodoc:
  class RecordLayer
    # The most bytes in a record
    MAX_PLAINTEXT = 1 << 14

    HEADER_SIZE =  5
    TAG_SIZE    = 16

    # AES-GCM is safe for about 2^24.5 records with one key (RFC 8446, section
    # 5.5).
    MAX_RECORDS = 1_u64 << 24

    # The most records or messages in a row that bring neither data nor the
    # handshake forward. A server could otherwise keep a client busy forever.
    MAX_SKIPPED = 32

    # Not set before the handshake has got that far.
    property read_keys : TrafficKeys?

    # Whether ChangeCipherSpec records are allowed. They have no meaning (RFC
    # 8446, appendix D.4).
    property? handshake = true

    # Received part of the current record
    @input = Bytes.new(HEADER_SIZE + MAX_PLAINTEXT + 256)
    @filled = 0
    @skipped = 0

    # Records to send
    @output = IO::Memory.new
    getter write_keys : TrafficKeys?
    @lock = Mutex.new
    @broken = false
    @closed = false

    def initialize(@io : IO)
    end

    # Returns the next record, or `nil` at the end.
    #
    # Can be called again after a timeout. *partial* tells that part of a message
    # was read, which only other handshake records may follow (RFC 8446, section
    # 5.1).
    def read(partial : Bool = false) : {ContentType, Bytes}?
      loop do
        return unless fill(HEADER_SIZE)
        type = ContentType.from_value?(@input[0])
        raise Error.new("the server does not speak TLS", Alert::UnexpectedMessage) unless type && @input[1] == 3

        size = IO::ByteFormat::BigEndian.decode(UInt16, @input[3, 2]).to_i
        if size > MAX_PLAINTEXT + (@read_keys ? 256 : 0)
          raise Error.new("record too long", Alert::RecordOverflow)
        end
        raise Error.new("connection lost", nil) unless fill(HEADER_SIZE + size)
        @filled = 0

        header, content = @input[0, HEADER_SIZE], @input[HEADER_SIZE, size]
        if type.change_cipher_spec?
          unless handshake? && !partial && size == 1 && content[0] == 1
            raise Error.new("unexpected record", Alert::UnexpectedMessage)
          end
          skip
          next
        end

        keys = @read_keys
        type, content = keys ? decrypt(keys, type, header, content) : {type, content.dup}
        if content.empty? && !type.application_data?
          raise Error.new("empty record", Alert::UnexpectedMessage)
        end

        # After the handshake, `Client` counts the messages.
        if type.handshake? ? handshake? : type.application_data? && !content.empty?
          @skipped = 0
        elsif !type.handshake?
          skip
        end
        return {type, content}
      end
    end

    # Counts a record or message without use. Raises after too many in a row.
    def skip : Nil
      @skipped += 1
      if @skipped > MAX_SKIPPED
        raise Error.new("too many records without data", Alert::UnexpectedMessage)
      end
    end

    # Adds *content* to what `#flush` sends.
    def write(type : ContentType, content : Bytes) : Nil
      @lock.synchronize do
        check_open
        add(type, content)
      end
    end

    # Sends everything that was written.
    def flush : Nil
      @lock.synchronize do
        check_open
        send
      end
    end

    # Sends *alert*, if there is one, and nothing after it.
    def close(alert : Alert?) : Nil
      # Before the lock, so that fibers that wait for it do not write any more
      @closed = true
      return unless alert
      @lock.synchronize do
        add(ContentType::Alert, Bytes[alert.close_notify? ? 1 : 2, alert.value])
        send
      end
    end

    # Writes a ChangeCipherSpec record, which some middleboxes need to see, and
    # then encrypts with *keys*.
    def start_encryption(keys : TrafficKeys, change_cipher_spec : Bool) : Nil
      @lock.synchronize do
        add_record(ContentType::ChangeCipherSpec, Bytes[1]) if change_cipher_spec
        @write_keys = keys
      end
    end

    # The same without encryption.
    def write_change_cipher_spec : Nil
      @lock.synchronize { add_record(ContentType::ChangeCipherSpec, Bytes[1]) }
    end

    # Encrypts with *keys* from now on.
    def write_keys=(keys : TrafficKeys) : Nil
      @lock.synchronize { @write_keys = keys }
    end

    # Sends a KeyUpdate and changes the key.
    def update_write_keys : Nil
      @lock.synchronize do
        add_key_update
        send
      end
    end

    private def add_key_update : Nil
      return unless keys = @write_keys
      # update_not_requested
      add_encrypted(keys, ContentType::Handshake, Writer.message(MessageType::KeyUpdate, &.uint8(0)))
      @write_keys = keys.next
    end

    private def add(type : ContentType, content : Bytes) : Nil
      until content.empty?
        part = content[0, Math.min(content.size, MAX_PLAINTEXT)]
        add_key_update if @write_keys.try { |keys| keys.sequence >= MAX_RECORDS }
        if keys = @write_keys
          add_encrypted(keys, type, part)
        else
          add_record(type, part)
        end
        content += part.size
      end
    end

    private def add_encrypted(keys : TrafficKeys, type : ContentType, content : Bytes) : Nil
      plaintext = Bytes.new(content.size + 1)
      content.copy_to(plaintext)
      plaintext[-1] = type.value

      header = header(ContentType::ApplicationData, plaintext.size + TAG_SIZE)
      ciphertext, tag = keys.encrypt(plaintext, header)
      @output.write(header)
      @output.write(ciphertext)
      @output.write(tag)
    end

    private def add_record(type : ContentType, content : Bytes) : Nil
      @output.write(header(type, content.size))
      @output.write(content)
    end

    private def header(type : ContentType, size : Int32) : Bytes
      header = Bytes[type.value, 3, 3, 0, 0]
      IO::ByteFormat::BigEndian.encode(size.to_u16, header[3, 2])
      header
    end

    private def check_open : Nil
      raise Error.new("connection closed or broken by an earlier error", nil) if @closed
    end

    private def send : Nil
      # Part of a record may have been sent.
      raise Error.new("connection broken by an earlier error", nil) if @broken
      return if @output.empty?

      @broken = true
      @io.write(@output.to_slice)
      @io.flush
      @broken = false
      @output.clear
    end

    # Reads until there are *size* bytes of the current record. Returns `false`
    # if there are none.
    private def fill(size : Int32) : Bool
      while @filled < size
        count = @io.read(@input[@filled, size - @filled])
        if count == 0
          return false if @filled == 0
          raise Error.new("connection lost", nil)
        end
        @filled += count
      end
      true
    end

    private def decrypt(keys : TrafficKeys, type : ContentType, header : Bytes, content : Bytes) : {ContentType, Bytes}
      unless type.application_data? && content.size > TAG_SIZE
        raise Error.new("unexpected record", Alert::UnexpectedMessage)
      end
      size = content.size - TAG_SIZE
      plaintext = keys.decrypt(content[0, size], content[size, TAG_SIZE], header)

      # The type follows the content, and zeros may follow the type.
      last = plaintext.rindex { |byte| byte != 0 }
      inner = last && ContentType.from_value?(plaintext[last])
      if !last || !inner || inner.change_cipher_spec?
        raise Error.new("unexpected record", Alert::UnexpectedMessage)
      end
      raise Error.new("record too long", Alert::RecordOverflow) if last > MAX_PLAINTEXT
      {inner, plaintext[0, last]}
    rescue AuthenticationError
      raise Error.new("a record was modified", Alert::BadRecordMac)
    end
  end
end
