require "./record_layer"

module Ciphr::TLS
  # The keys that protect a handshake message: none, those of the handshake, or
  # those for application data.
  enum Level
    Initial
    Handshake
    Application
  end

  # The random number of a ServerHello that is a HelloRetryRequest
  #
  # :nodoc:
  RETRY = "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c".hexbytes

  # Puts the handshake messages together from records.
  #
  # :nodoc:
  class MessageBuffer
    # The largest messages have certificates.
    MAX_SIZE = 256 * 1024

    @bytes = Bytes.empty

    def <<(bytes : Bytes) : self
      @bytes = @bytes.empty? ? bytes : Slice.join({@bytes, bytes})
      self
    end

    # Whether there is no part of a message left. Must be so when the key changes.
    def empty? : Bool
      @bytes.empty?
    end

    # Takes the next message with its header, if it is complete.
    def shift? : Bytes?
      return if @bytes.size < 4
      size = 4 + Reader.new(@bytes[1, 3]).uint24
      raise Error.new("message too long") if size > MAX_SIZE
      return if @bytes.size < size
      message = @bytes[0, size]
      @bytes += size
      message
    end
  end

  # What carries the messages of a handshake and takes its keys: the records of
  # TLS, or the packets of QUIC.
  #
  # :nodoc:
  abstract class Transport
    # Adds a handshake message to what `#flush` sends.
    abstract def write(message : Bytes) : Nil

    abstract def flush : Nil

    # Waits for the next handshake message, with its header.
    abstract def read : Bytes

    # Whether nothing has arrived after the last message of `#read`. Must be so
    # when the keys for reading change.
    abstract def empty? : Bool

    # Protects what is read or written from now on with keys from *secret*.
    abstract def read_secret(level : Level, suite : CipherSuite, secret : Bytes) : Nil
    abstract def write_secret(level : Level, suite : CipherSuite, secret : Bytes) : Nil

    # Whether this is QUIC (RFC 9001), where some of the handshake differs.
    def quic? : Bool
      false
    end

    # Called with the transport parameters of the peer, in QUIC.
    def parameters(bytes : Bytes) : Nil
    end

    # Called after a HelloRetryRequest, before the second ClientHello is sent
    # or read.
    def retry : Nil
    end

    # Called when the handshake is complete.
    def finish : Nil
    end
  end

  # The handshake in records (RFC 8446, section 5), as over TCP.
  #
  # :nodoc:
  class RecordTransport < Transport
    # A ChangeCipherSpec record is sent once, where TLS 1.2 has it (RFC 8446,
    # appendix D.4).
    @compatible = false

    def initialize(@records : RecordLayer, @messages : MessageBuffer)
    end

    def write(message : Bytes) : Nil
      @records.write(ContentType::Handshake, message)
    end

    def flush : Nil
      @records.flush
    end

    def read : Bytes
      loop do
        if message = @messages.shift?
          return message
        end

        type, content = @records.read(!@messages.empty?) || raise Error.new("connection closed during the handshake", nil)
        case type
        when .handshake? then @messages << content
        when .alert?     then TLS.check_alert(content)
        else                  raise Error.new("unexpected application data during the handshake", Alert::UnexpectedMessage)
        end
      end
    end

    def empty? : Bool
      @messages.empty?
    end

    def read_secret(level : Level, suite : CipherSuite, secret : Bytes) : Nil
      @records.read_keys = TrafficKeys.new(suite, secret)
    end

    def write_secret(level : Level, suite : CipherSuite, secret : Bytes) : Nil
      keys = TrafficKeys.new(suite, secret)
      if level.handshake?
        @records.start_encryption(keys, change_cipher_spec: !@compatible)
        @compatible = true
      else
        @records.write_keys = keys
      end
    end

    def retry : Nil
      @records.write_change_cipher_spec
      @compatible = true
    end

    def finish : Nil
      @records.handshake = false
    end
  end

  # Raises for the content of an alert record, except for a warning that has no
  # effect.
  #
  # :nodoc:
  def self.check_alert(content : Bytes) : Nil
    raise Error.new("malformed alert", Alert::DecodeError) unless content.size == 2
    alert = Alert.from_value?(content[1])
    return if alert.try(&.user_canceled?)
    raise Error.new("the peer ended the connection: #{(alert || content[1]).to_s.underscore.tr("_", " ")}", nil)
  end
end
