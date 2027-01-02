require "./host"
require "./trust_store"

module Ciphr::TLS
  # Verifies the certificate of a server (RFC 5280, section 6). There is no
  # check for revoked certificates.
  #
  # :nodoc:
  class Verifier
    # The most certificates in a chain, and the most signatures to verify. A
    # server could otherwise make a client verify very many.
    MAX_CHAIN      =  8
    MAX_SIGNATURES = 32

    # Bits of the key usage
    private DIGITAL_SIGNATURE = 0
    private SIGN_CERTIFICATES = 5

    @signatures = 0

    # The most useful reason why there is no chain.
    @failure : CertificateError?

    def initialize(@roots : TrustStore, @host : Host, @time : Time)
    end

    # Verifies the first of *certificates*. The others may be in any order and
    # may be useless.
    #
    # Raises `CertificateError` unless there is a chain to a trusted certificate.
    def verify(certificates : Array(Certificate)) : Nil
      leaf = certificates.first
      check(leaf)
      raise CertificateError.new("the certificate is not for this host") unless leaf.for?(@host)
      raise CertificateError.new("the key of the certificate is not for signatures") unless leaf.key_usage?(DIGITAL_SIGNATURE)

      return if @roots.find(leaf.subject).includes?(leaf)
      return verify_entry(leaf) if leaf.mtc?
      return if chain?([leaf], certificates[1..])
      raise @failure || CertificateError.new("the certificate is not from a trusted authority", Alert::UnknownCA)
    end

    # A Merkle Tree Certificate has no chain: its authority is known, with the
    # landmark that it is from.
    private def verify_entry(leaf : Certificate) : Nil
      authorities = @roots.authorities(leaf.issuer)
      if authorities.empty?
        raise CertificateError.new("the certificate is not from a trusted authority", Alert::UnknownCA)
      end
      authorities.first.verify(leaf, @time)
    end

    # Whether the last certificate of *chain* leads to a trusted one.
    private def chain?(chain : Array(Certificate), others : Array(Certificate)) : Bool
      last = chain.last
      return true if @roots.find(last.issuer).any? { |root| issued?(root, chain) }
      return false if chain.size >= MAX_CHAIN

      others.any? do |other|
        other.subject == last.issuer && !chain.includes?(other) &&
          issued?(other, chain) && chain?(chain + [other], others)
      end
    end

    # Whether *issuer* may have issued the last certificate of *chain*, and has.
    private def issued?(issuer : Certificate, chain : Array(Certificate)) : Bool
      check(issuer)
      check_authority(issuer, chain)
      check_name_constraints(issuer, chain.first)

      @signatures += 1
      raise CertificateError.new("too many signatures to verify") if @signatures > MAX_SIGNATURES
      raise CertificateError.new("invalid signature of a certificate") unless chain.last.signed_by?(issuer)
      true
    rescue error : CertificateError
      raise error if @signatures > MAX_SIGNATURES
      @failure ||= error
      false
    end

    # What applies to all certificates.
    private def check(certificate : Certificate) : Nil
      if @time < certificate.not_before
        raise CertificateError.new("a certificate is not valid before #{certificate.not_before}", Alert::CertificateExpired)
      end
      if @time > certificate.not_after
        raise CertificateError.new("a certificate has expired on #{certificate.not_after}", Alert::CertificateExpired)
      end
      if oid = certificate.unsupported
        raise CertificateError.new("unsupported critical extension #{oid}", Alert::UnsupportedCertificate)
      end
      raise CertificateError.new("a certificate is not for servers") unless certificate.for_servers?
    end

    private def check_authority(issuer : Certificate, chain : Array(Certificate)) : Nil
      unless issuer.ca? && issuer.key_usage?(SIGN_CERTIFICATES)
        raise CertificateError.new("an issuer is not a certificate authority")
      end
      # Those with the same subject and issuer do not count.
      intermediates = chain[1..].count { |certificate| certificate.subject != certificate.issuer }
      if (max = issuer.max_path) && intermediates > max
        raise CertificateError.new("too many intermediate certificates")
      end
    end

    private def check_name_constraints(issuer : Certificate, leaf : Certificate) : Nil
      return unless (permitted = issuer.permitted) && (excluded = issuer.excluded)

      # The host too, because a wildcard may stand for an excluded name.
      names = leaf.dns_names.map(&.downcase)
      @host.name.try { |name| names << name }
      addresses = leaf.ip_addresses

      valid = names.all? do |name|
        (permitted.names.empty? || permitted.names.any? { |base| below?(name, base) }) &&
          excluded.names.none? { |base| below?(name, base) }
      end
      valid &&= addresses.all? do |address|
        (permitted.addresses.empty? || permitted.addresses.any? { |range| in_range?(address, range) }) &&
          excluded.addresses.none? { |range| in_range?(address, range) }
      end
      raise CertificateError.new("an issuer is not allowed to issue for this host") unless valid
    end

    # Whether *name* is *base* or below it. An empty *base* stands for all names,
    # and one with a dot at the start only for names below it.
    private def below?(name : String, base : String) : Bool
      base.empty? || name == base || name.ends_with?(base.starts_with?('.') ? base : ".#{base}")
    end

    # Whether *address* is in *range*, an address followed by a mask.
    private def in_range?(address : Bytes, range : Bytes) : Bool
      return false unless range.size == 2 * address.size
      address.each_with_index.all? do |byte, i|
        mask = range[address.size + i]
        byte & mask == range[i] & mask
      end
    end
  end
end
