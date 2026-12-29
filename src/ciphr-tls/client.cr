require "socket"
require "./handshake"

module Ciphr::TLS
  # An encrypted connection to a server, as an `IO`.
  #
  # ```
  # socket = TCPSocket.new("example.com", 443)
  # tls = Ciphr::TLS::Client.new(socket, "example.com")
  # HTTP::Client.new(tls, "example.com").get("/")
  # ```
  #
  # One fiber may read while another one writes.
  class Client < IO
    include IO::Buffered

    # The protocol that the server has selected with ALPN.
    getter alpn_protocol : String?

    # The certificate of the server.
    getter certificate : Certificate

    # The name of the cipher suite, like `"TLS_AES_128_GCM_SHA256"`.
    getter cipher : String

    # The name of the key exchange, like `"X25519MLKEM768"`.
    getter key_exchange : String

    getter? closed = false

    @messages = MessageBuffer.new
    @suite : CipherSuite
    @exporter_secret : Bytes
    @pending = Bytes.empty
    @ended = false
    @failed = false

    # Connects over *io*, usually a `TCPSocket`, to the server *host*.
    #
    # The certificate must be for *host*, a name or an IP address, and from an
    # authority in *roots*. *alpn* are the protocols to offer, the preferred
    # first.
    #
    # Closes *io* when this connection is closed or fails, unless *sync_close* is
    # `false`.
    #
    # Raises `CertificateError` if the certificate is not trusted, `Error` if the
    # handshake fails otherwise, and `ArgumentError` if *host* or a protocol is
    # not a valid name.
    def initialize(@io : IO, host : String, *, roots : TrustStore? = nil,
                   alpn : Enumerable(String) = [] of String, @sync_close : Bool = true)
      @records = RecordLayer.new(@io)
      # Records are sent as a whole. Waiting for more would only delay them.
      @io.as?(TCPSocket).try(&.tcp_nodelay=(true))
      begin
        transport = RecordTransport.new(@records, @messages)
        handshake = Handshake.new(transport, Host.new(host), roots || TrustStore.system, alpn.to_a)
        begin
          handshake.run
        rescue error
          fail(error)
          raise error
        end
      rescue error
        @io.close if @sync_close
        raise error
      end

      @alpn_protocol = handshake.protocol
      @certificate = handshake.certificate
      @cipher = handshake.suite.to_s
      @key_exchange = handshake.group.to_s
      @suite = handshake.suite
      @exporter_secret = handshake.exporter_secret
    end

    # Returns *size* bytes that only this connection has, and that are the same
    # on both sides (RFC 8446, section 7.5). The server must use the same
    # *label* and *context*.
    def export(label : String, context : Bytes = Bytes.empty, size : Int32 = 32) : Bytes
      KeySchedule.export(@suite.algorithm, @exporter_secret, label, context, size)
    end

    # Does not show the content.
    def inspect(io : IO) : Nil
      to_s(io)
    end

    def unbuffered_read(slice : Bytes) : Int32
      return 0 if slice.empty?
      while @pending.empty?
        return 0 if @ended
        read_record
      end

      count = Math.min(slice.size, @pending.size)
      @pending[0, count].copy_to(slice)
      @pending += count
      count
    end

    def unbuffered_write(slice : Bytes) : Nil
      @records.write(ContentType::ApplicationData, slice)
      @records.flush
    end

    def unbuffered_flush : Nil
      @io.flush
    end

    def unbuffered_rewind : Nil
      raise IO::Error.new("can't rewind a TLS connection")
    end

    def unbuffered_close : Nil
      return if @closed
      @closed = true
      begin
        close_records(Alert::CloseNotify) unless @failed
      ensure
        @io.close if @sync_close
      end
    end

    private def read_record : Nil
      raise TLS::Error.new("connection broken by an earlier error", nil) if @failed
      record = @records.read(!@messages.empty?)
      # Without close_notify, someone else may have cut the connection.
      raise TLS::Error.new("connection closed without notice", nil) unless record

      type, content = record
      unless type.handshake? || @messages.empty?
        raise TLS::Error.new("incomplete message", Alert::UnexpectedMessage)
      end

      case type
      when .application_data?
        @pending = content
      when .handshake?
        @messages << content
        while message = @messages.shift?
          @records.skip
          read_message(message)
        end
      else
        if content.size == 2 && content[1] == Alert::CloseNotify.value
          @ended = true
        else
          TLS.check_alert(content)
        end
      end
    rescue error : TLS::Error
      fail(error)
      raise error
    end

    # Handles a message after the handshake (RFC 8446, section 4.6).
    private def read_message(message : Bytes) : Nil
      case MessageType.from_value?(message[0])
      when .try(&.new_session_ticket?)
        # Sessions are not resumed.
      when .try(&.key_update?)
        requested = Reader.read(message + 4, &.uint8)
        raise TLS::Error.new("invalid KeyUpdate") if requested > 1
        raise TLS::Error.new("data before a key change", Alert::UnexpectedMessage) unless @messages.empty?
        @records.read_keys = @records.read_keys.try(&.next)
        @records.update_write_keys if requested == 1
      else
        raise TLS::Error.new("unexpected message #{message[0]}", Alert::UnexpectedMessage)
      end
    end

    # Tells the server about *error*, if it is not from there.
    private def fail(error : Exception) : Nil
      @failed = true
      close_records(error.is_a?(TLS::Error) ? error.alert : Alert::InternalError)
    end

    # Does not raise if the connection is lost.
    private def close_records(alert : Alert?) : Nil
      @records.close(alert)
    rescue IO::Error
    end
  end
end
