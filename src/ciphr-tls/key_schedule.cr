require "ciphr/aes128_gcm"
require "ciphr/aes256_gcm"
require "ciphr/chacha20_poly1305"
require "ciphr/hkdf"
require "./wire"

module Ciphr::TLS
  enum CipherSuite : UInt16
    TLS_AES_128_GCM_SHA256       = 0x1301
    TLS_AES_256_GCM_SHA384       = 0x1302
    TLS_CHACHA20_POLY1305_SHA256 = 0x1303

    # Those that this CPU can use, the preferred first.
    #
    # :nodoc:
    def self.supported : Array(CipherSuite)
      return [TLS_CHACHA20_POLY1305_SHA256] unless AES128GCM.supported?
      [TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256]
    end

    # The hash for the key schedule.
    #
    # :nodoc:
    def algorithm : Algorithm
      tls_aes_256_gcm_sha384? ? Algorithm::SHA384 : Algorithm::SHA256
    end

    # :nodoc:
    def key_size : Int32
      tls_aes_128_gcm_sha256? ? 16 : 32
    end

    # :nodoc:
    def cipher(key : Bytes) : AESGCM | ChaCha20Poly1305
      case self
      in TLS_AES_128_GCM_SHA256       then AES128GCM.new(key)
      in TLS_AES_256_GCM_SHA384       then AES256GCM.new(key)
      in TLS_CHACHA20_POLY1305_SHA256 then ChaCha20Poly1305.new(key)
      end
    end
  end

  # Derives the secrets of a connection (RFC 8446, section 7.1).
  #
  # :nodoc:
  class KeySchedule
    @secret : Bytes

    # HKDF-Expand-Label
    def self.expand_label(algorithm : Algorithm, secret : Bytes, label : String, context : Bytes, size : Int32) : Bytes
      info = Writer.build do |writer|
        writer.uint16(size)
        writer.vector8 { writer.bytes("tls13 #{label}".to_slice) }
        writer.vector8 { writer.bytes(context) }
      end
      HKDF.expand(algorithm, secret, info, size)
    end

    # Derives a secret for another protocol from the *secret* of the exporter
    # (RFC 8446, section 7.5), `size` bytes of it.
    def self.export(algorithm : Algorithm, secret : Bytes, label : String, context : Bytes, size : Int32) : Bytes
      empty = algorithm.new_digest.final
      derived = expand_label(algorithm, secret, label, empty, empty.size)
      expand_label(algorithm, derived, "exporter", algorithm.new_digest.update(context).final, size)
    end

    def initialize(@algorithm : Algorithm)
      @size = @algorithm.new_digest.digest_size.as(Int32)
      @secret = HKDF.extract(@algorithm, Bytes.empty, Bytes.new(@size))
    end

    # Goes on to the next stage, with the *input* of a key exchange or none.
    def advance(input : Bytes = Bytes.new(@size)) : Nil
      salt = derive("derived", @algorithm.new_digest.final)
      @secret = HKDF.extract(@algorithm, salt, input)
    end

    # Derive-Secret of the current stage, with the hash of the transcript.
    def derive(label : String, hash : Bytes) : Bytes
      KeySchedule.expand_label(@algorithm, @secret, label, hash, @size)
    end

    # The content of a Finished message (RFC 8446, section 4.4.4).
    def finished(secret : Bytes, hash : Bytes) : Bytes
      key = KeySchedule.expand_label(@algorithm, secret, "finished", Bytes.empty, @size)
      HMAC.digest(@algorithm, key, hash)
    end
  end

  # The hash of all handshake messages so far (RFC 8446, section 4.4.1).
  #
  # :nodoc:
  class Transcript
    # Known after the ServerHello
    property! algorithm : Algorithm

    @messages = IO::Memory.new

    def <<(message : Bytes) : self
      @messages.write(message)
      self
    end

    # Replaces the first ClientHello by its hash, after a HelloRetryRequest.
    def retry : Nil
      hash = self.hash
      @messages.clear
      self << Writer.message(MessageType::MessageHash, &.bytes(hash))
    end

    # There are only a few messages, so they are hashed again each time.
    def hash : Bytes
      algorithm.new_digest.update(@messages.to_slice).final
    end
  end
end
