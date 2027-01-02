require "./handshake"
require "./server_handshake"

module Ciphr::TLS
  # The handshake for QUIC (RFC 9001), which has the messages in CRYPTO frames
  # and protects its packets itself, with the secrets from here.
  #
  # It runs in a fiber of its own after `#start`. What arrives in CRYPTO frames
  # goes to `#receive`, and what there is to do comes out of `#events`.
  #
  # ```
  # handshake = Ciphr::TLS::QUICHandshake.server([certificate], key, ["h3"], parameters)
  # handshake.start
  # case event = handshake.events.receive
  # in Ciphr::TLS::QUICHandshake::Data then # send event.bytes in CRYPTO frames
  # # ...
  # end
  # ```
  class QUICHandshake
    # Bytes to send in CRYPTO frames, in packets of *level*.
    record Data, level : Level, bytes : Bytes

    # The secret for the packets of *level* from the peer, or to it. The keys
    # are derived from it with the hash of *suite* (RFC 9001, section 5.1).
    record ReadSecret, level : Level, suite : CipherSuite, secret : Bytes
    # :ditto:
    record WriteSecret, level : Level, suite : CipherSuite, secret : Bytes

    # The transport parameters of the peer, as they are in its extension.
    record Parameters, bytes : Bytes

    # The handshake is complete. A server sends HANDSHAKE_DONE now.
    record Complete

    # The handshake failed, or the peer sent something invalid after it. The
    # connection is to be closed with the alert of *error*, if it has one.
    record Failure, error : Error

    alias Event = Data | ReadSecret | WriteSecret | Parameters | Complete | Failure

    # More than there can be before something is taken out, so that the
    # handshake never waits here.
    private EVENTS = 32

    # CRYPTO frames that may wait for the handshake.
    private INPUT = 32

    # The most messages after the handshake, which are all without use.
    private MAX_SKIPPED = 32

    # Takes the messages from and to the fiber of the handshake.
    private class Pipe < Transport
      @messages = MessageBuffer.new
      @output = IO::Memory.new
      @read_level = Level::Initial
      @write_level = Level::Initial

      def initialize(@input : Channel({Level, Bytes}), @events : Channel(Event))
      end

      def quic? : Bool
        true
      end

      def write(message : Bytes) : Nil
        @output.write(message)
      end

      def flush : Nil
        return if @output.empty?
        @events.send(Data.new(@write_level, @output.to_slice.dup))
        @output.clear
      end

      def read : Bytes
        loop do
          if message = @messages.shift?
            return message
          end
          received = @input.receive? || raise Error.new("connection closed during the handshake", nil)
          level, bytes = received
          # RFC 9001, section 4.1.3
          unless level == @read_level
            raise Error.new("unexpected data in #{level.to_s.downcase} packets", Alert::UnexpectedMessage)
          end
          @messages << bytes
        end
      end

      def empty? : Bool
        @messages.empty?
      end

      def read_secret(level : Level, suite : CipherSuite, secret : Bytes) : Nil
        @read_level = level
        @events.send(ReadSecret.new(level, suite, secret))
      end

      def write_secret(level : Level, suite : CipherSuite, secret : Bytes) : Nil
        flush
        @write_level = level
        @events.send(WriteSecret.new(level, suite, secret))
      end

      def parameters(bytes : Bytes) : Nil
        @events.send(Parameters.new(bytes))
      end
    end

    # See the class.
    getter events = Channel(Event).new(EVENTS)

    @input = Channel({Level, Bytes}).new(INPUT)
    @handshake : Handshake | ServerHandshake
    @pipe : Pipe
    @started = false
    @complete = false

    # For a client that connects to *host*, a name or an IP address.
    #
    # *protocols* are those to offer, at least one. *parameters* are the
    # transport parameters to send, as they are in the extension. The
    # certificate must be for *host* and from an authority in *roots*, or else
    # *untrusted* is called with it and with the reason, in the fiber of the
    # handshake, and decides whether to go on. The alert of the reason tells
    # an unknown authority from, for example, a certificate that has expired.
    #
    # Raises `ArgumentError` if *host* or a protocol is not a valid name.
    def self.client(host : String, protocols : Array(String), parameters : Bytes,
                    roots : TrustStore = TrustStore.system,
                    untrusted : Proc(Certificate, CertificateError, Bool) = ->(_certificate : Certificate, _error : CertificateError) { false }) : QUICHandshake
      raise ArgumentError.new("no protocol") if protocols.empty?
      new { |pipe| Handshake.new(pipe, Host.new(host), roots, protocols, parameters, untrusted) }
    end

    # For a server. *chain* has its certificate first, as DER, and *key* is the
    # private key of that, P-256 or P-384. *protocols* are those to select from, at least one.
    #
    # Raises `ArgumentError` without a certificate, and if a protocol is not a
    # valid name.
    def self.server(chain : Array(Bytes), key : PrivateKey, protocols : Array(String), parameters : Bytes) : QUICHandshake
      raise ArgumentError.new("no protocol") if protocols.empty?
      new { |pipe| ServerHandshake.new(pipe, chain, key, protocols, parameters) }
    end

    private def initialize(&)
      @pipe = Pipe.new(@input, @events)
      @handshake = yield @pipe
    end

    def client? : Bool
      @handshake.is_a?(Handshake)
    end

    # Runs the handshake in a new fiber. It ends with `#close`.
    def start : Nil
      raise ArgumentError.new("already started") if @started
      @started = true
      spawn(name: "ciphr-tls-quic") { run }
    end

    # Takes the bytes of CRYPTO frames from packets of *level*, in their order
    # and without gaps. Waits if the handshake is too far behind.
    def receive(level : Level, bytes : Bytes) : Nil
      @input.send({level, bytes})
    rescue Channel::ClosedError
    end

    # Ends the fiber of the handshake. Nothing is sent to the peer.
    def close : Nil
      @input.close
    end

    # Whether `Complete` has been sent.
    def complete? : Bool
      @complete
    end

    # The protocol that both sides have, known when the handshake is complete.
    def protocol : String
      @handshake.protocol || ""
    end

    # The certificate of the server as DER, for a client after the handshake.
    # Empty otherwise.
    def peer_certificate : Bytes
      handshake = @handshake
      complete? && handshake.is_a?(Handshake) ? handshake.certificate.to_slice : Bytes.empty
    end

    # Returns *size* bytes that only this connection has, and that are the same
    # on both sides (RFC 8446, section 7.5).
    #
    # Raises `ArgumentError` before the handshake is complete.
    def export(label : String, context : Bytes = Bytes.empty, size : Int32 = 32) : Bytes
      raise ArgumentError.new("the handshake is not complete") unless complete?
      KeySchedule.export(@handshake.suite.algorithm, @handshake.exporter_secret, label, context, size)
    end

    private def run : Nil
      @handshake.run
      @complete = true
      @events.send(Complete.new)
      skip
    rescue error : Error
      # Without an alert, the connection is gone.
      @events.send(Failure.new(error)) if error.alert
    rescue error
      @events.send(Failure.new(Error.new(error.message || error.class.name, Alert::InternalError)))
    ensure
      # What has been sent can still be received.
      @events.close
    end

    # After the handshake, a server may send tickets for sessions, which are
    # not used. There is nothing else (RFC 9001, section 6).
    private def skip : Nil
      skipped = 0
      loop do
        message = @pipe.read
        skipped += 1
        unless client? && message[0] == MessageType::NewSessionTicket.value && skipped <= MAX_SKIPPED
          raise Error.new("unexpected message #{message[0]} after the handshake", Alert::UnexpectedMessage)
        end
      end
    end
  end
end
