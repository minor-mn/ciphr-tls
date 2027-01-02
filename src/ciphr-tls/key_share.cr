require "ciphr/mlkem768/private_key"
require "ciphr/p256/private_key"
require "ciphr/p384/private_key"
require "ciphr/x25519/private_key"
require "./error"

module Ciphr::TLS
  # Key exchanges (RFC 8446, section 4.2.7, and draft-ietf-tls-ecdhe-mlkem).
  #
  # :nodoc:
  enum Group : UInt16
    X25519MLKEM768 = 0x11ec
    X25519         = 0x001d
    SECP256R1      = 0x0017
    SECP384R1      = 0x0018
  end

  # The private keys of one connection, generated when they are needed.
  #
  # :nodoc:
  class KeyShare
    private MLKEM_CIPHERTEXT_SIZE = 1088

    private getter x25519 : X25519::PrivateKey { X25519::PrivateKey.generate }
    private getter mlkem : MLKEM768::PrivateKey { MLKEM768::PrivateKey.generate }
    private getter p256 : P256::PrivateKey { P256::PrivateKey.generate }
    private getter p384 : P384::PrivateKey { P384::PrivateKey.generate }

    # What to send for *group*.
    def public(group : Group) : Bytes
      case group
      in Group::X25519MLKEM768 then Slice.join({mlkem.public_key.to_slice, x25519.public_key})
      in Group::X25519         then x25519.public_key
      in Group::SECP256R1      then Slice.join({Bytes[4], p256.public_key.x, p256.public_key.y})
      in Group::SECP384R1      then Slice.join({Bytes[4], p384.public_key.x, p384.public_key.y})
      end
    end

    # Returns the shared secret for the *share* of the server.
    def secret(group : Group, share : Bytes) : Bytes
      case group
      in Group::X25519MLKEM768
        check_size(share, MLKEM_CIPHERTEXT_SIZE + X25519::KEY_SIZE)
        Slice.join({mlkem.decapsulate(share[0, MLKEM_CIPHERTEXT_SIZE]), x25519.shared_secret(share + MLKEM_CIPHERTEXT_SIZE)})
      in Group::X25519
        x25519.shared_secret(share)
      in Group::SECP256R1
        check_size(share, 65)
        raise invalid unless share[0] == 4
        p256.shared_secret(P256::PublicKey.new(share[1, 32], share[33, 32]))
      in Group::SECP384R1
        check_size(share, 97)
        raise invalid unless share[0] == 4
        p384.shared_secret(P384::PublicKey.new(share[1, 48], share[49, 48]))
      end
    rescue X25519::InvalidPublicKey | P256::InvalidPublicKey | P384::InvalidPublicKey
      raise invalid
    end

    # Answers the *share* of a client for *group*: returns what to send and the
    # shared secret.
    def self.respond(group : Group, share : Bytes) : {Bytes, Bytes}
      keys = new
      case group
      in Group::X25519MLKEM768
        keys.check_size(share, MLKEM768::PUBLIC_KEY_SIZE + X25519::KEY_SIZE)
        ciphertext, secret = MLKEM768::PublicKey.new(share[0, MLKEM768::PUBLIC_KEY_SIZE]).encapsulate
        {Slice.join({ciphertext, keys.public(Group::X25519)}),
         Slice.join({secret, keys.secret(Group::X25519, share + MLKEM768::PUBLIC_KEY_SIZE)})}
      in Group::X25519, Group::SECP256R1, Group::SECP384R1
        {keys.public(group), keys.secret(group, share)}
      end
    rescue MLKEM768::InvalidPublicKey
      raise Error.new("invalid key share")
    end

    protected def check_size(share : Bytes, size : Int32) : Nil
      raise invalid unless share.size == size
    end

    private def invalid : Error
      Error.new("invalid key share")
    end
  end
end
