require "ciphr/algorithm"
require "ciphr/ed25519/public_key"
require "ciphr/p256/private_key"
require "ciphr/p256/public_key"
require "ciphr/p384/private_key"
require "ciphr/p384/public_key"
require "ciphr/rsa/public_key"
require "./der"

module Ciphr::TLS
  # :nodoc:
  alias PublicKey = RSA::PublicKey | P256::PublicKey | P384::PublicKey | Ed25519::PublicKey

  # The keys that a server can have for its certificate.
  alias PrivateKey = P256::PrivateKey | P384::PrivateKey

  # Signature algorithms, with their numbers in TLS (RFC 8446, section 4.2.3).
  #
  # :nodoc:
  enum SignatureScheme : UInt16
    ECDSA_P256_SHA256 = 0x0403
    ECDSA_P384_SHA384 = 0x0503
    ED25519           = 0x0807
    RSA_PSS_SHA256    = 0x0804
    RSA_PSS_SHA384    = 0x0805
    RSA_PSS_SHA512    = 0x0806

    # Only for signatures in certificates
    RSA_PKCS1_SHA256 = 0x0401
    RSA_PKCS1_SHA384 = 0x0501
    RSA_PKCS1_SHA512 = 0x0601

    # Whether a server may sign the handshake with it.
    def handshake? : Bool
      !(rsa_pkcs1_sha256? || rsa_pkcs1_sha384? || rsa_pkcs1_sha512?)
    end

    # Verifies *signature*. Returns `false` if *key* is of another type.
    def verify(key : PublicKey, message : Bytes, signature : Bytes) : Bool
      case self
      in ECDSA_P256_SHA256 then Signature.ecdsa(key, message, signature, Algorithm::SHA256, P256::PublicKey)
      in ECDSA_P384_SHA384 then Signature.ecdsa(key, message, signature, Algorithm::SHA384, P384::PublicKey)
      in ED25519           then key.is_a?(Ed25519::PublicKey) && key.verify(message, signature)
      in RSA_PSS_SHA256    then key.is_a?(RSA::PublicKey) && key.verify_pss(message, signature, Algorithm::SHA256)
      in RSA_PSS_SHA384    then key.is_a?(RSA::PublicKey) && key.verify_pss(message, signature, Algorithm::SHA384)
      in RSA_PSS_SHA512    then key.is_a?(RSA::PublicKey) && key.verify_pss(message, signature, Algorithm::SHA512)
      in RSA_PKCS1_SHA256  then key.is_a?(RSA::PublicKey) && key.verify(message, signature, Algorithm::SHA256)
      in RSA_PKCS1_SHA384  then key.is_a?(RSA::PublicKey) && key.verify(message, signature, Algorithm::SHA384)
      in RSA_PKCS1_SHA512  then key.is_a?(RSA::PublicKey) && key.verify(message, signature, Algorithm::SHA512)
      end
    end
  end

  # Signatures and keys as they are in certificates (RFC 5280, RFC 5480 and
  # RFC 8410).
  #
  # :nodoc:
  module Signature
    # The hashes of ECDSA signatures. In certificates, they do not depend on the
    # curve.
    private ECDSA = {
      "1.2.840.10045.4.3.2" => Algorithm::SHA256,
      "1.2.840.10045.4.3.3" => Algorithm::SHA384,
      "1.2.840.10045.4.3.4" => Algorithm::SHA512,
    }

    private RSA_PKCS1 = {
      "1.2.840.113549.1.1.11" => SignatureScheme::RSA_PKCS1_SHA256,
      "1.2.840.113549.1.1.12" => SignatureScheme::RSA_PKCS1_SHA384,
      "1.2.840.113549.1.1.13" => SignatureScheme::RSA_PKCS1_SHA512,
    }

    private RSA_KEY     = "1.2.840.113549.1.1.1"
    private EC_KEY      = "1.2.840.10045.2.1"
    private P256_CURVE  = "1.2.840.10045.3.1.7"
    private P384_CURVE  = "1.3.132.0.34"
    private ED25519_KEY = "1.3.101.112"

    # Verifies a signature in a certificate. *algorithm* is a DER
    # AlgorithmIdentifier.
    def self.verify(key : PublicKey, algorithm : Bytes, message : Bytes, signature : Bytes) : Bool
      DER.read(algorithm) do |der|
        oid = der.oid
        if hash = ECDSA[oid]?
          ecdsa(key, message, signature, hash)
        elsif scheme = RSA_PKCS1[oid]?
          null(der) unless der.empty?
          scheme.verify(key, message, signature)
        elsif oid == ED25519_KEY
          SignatureScheme::ED25519.verify(key, message, signature)
        else
          raise CertificateError.new("unsupported signature algorithm #{oid}", Alert::UnsupportedCertificate)
        end
      end
    end

    # Verifies an ECDSA signature, a DER sequence of r and s. Returns `false` if
    # it is malformed, and unless *key* is of the given *type*.
    def self.ecdsa(key : PublicKey, message : Bytes, signature : Bytes, hash : Algorithm, type = nil) : Bool
      case key
      when P256::PublicKey
        return false unless type.nil? || type == P256::PublicKey
        bytes = join?(signature, P256::PublicKey::COORDINATE_SIZE)
        !bytes.nil? && key.verify(message, bytes, hash)
      when P384::PublicKey
        return false unless type.nil? || type == P384::PublicKey
        bytes = join?(signature, P384::PublicKey::COORDINATE_SIZE)
        !bytes.nil? && key.verify(message, bytes, hash)
      else
        false
      end
    end

    # Encodes an ECDSA signature r || s as the DER sequence that TLS and
    # certificates have.
    def self.encode_ecdsa(signature : Bytes) : Bytes
      size = signature.size // 2
      DER.encode(DER::SEQUENCE, DER.encode_integer(signature[0, size]), DER.encode_integer(signature[size, size]))
    end

    # Decodes a DER SubjectPublicKeyInfo.
    def self.key(info : Bytes) : PublicKey
      DER.read(info) do |der|
        der.read do |algorithm|
          case oid = algorithm.oid
          when RSA_KEY
            null(algorithm)
            rsa_key(der.bit_string)
          when EC_KEY
            ec_key(algorithm.oid, der.bit_string)
          when ED25519_KEY
            Ed25519::PublicKey.new(der.bit_string)
          else
            raise CertificateError.new("unsupported public key algorithm #{oid}", Alert::UnsupportedCertificate)
          end
        end
      end
    rescue RSA::InvalidPublicKey | P256::InvalidPublicKey | P384::InvalidPublicKey | Ed25519::InvalidPublicKey
      raise CertificateError.new("unsupported or invalid public key", Alert::UnsupportedCertificate)
    end

    private def self.rsa_key(bytes : Bytes) : PublicKey
      DER.read(bytes) { |der| RSA::PublicKey.new(der.integer, der.integer) }
    end

    private def self.ec_key(curve : String, point : Bytes) : PublicKey
      # 4 || x || y, the uncompressed form
      raise CertificateError.new("malformed public key") unless point[0]? == 4 && point.size.odd?
      size = point.size // 2
      x, y = point[1, size], point[1 + size, size]
      case curve
      when P256_CURVE then P256::PublicKey.new(x, y)
      when P384_CURVE then P384::PublicKey.new(x, y)
      else                 raise CertificateError.new("unsupported curve #{curve}", Alert::UnsupportedCertificate)
      end
    end

    # Returns r || s, each with *size* bytes, or `nil` if *signature* is
    # malformed.
    private def self.join?(signature : Bytes, size : Int32) : Bytes?
      result = Bytes.new(2 * size)
      DER.read(signature) do |der|
        2.times do |i|
          number = der.integer
          return if number.size > size
          number.copy_to(result + ((i + 1) * size - number.size))
        end
      end
      result
    rescue CertificateError
      nil
    end

    private def self.null(der : DER) : Nil
      raise CertificateError.new("malformed algorithm") unless der.content(DER::NULL).empty?
    end
  end
end
