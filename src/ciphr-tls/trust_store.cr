require "./certificate"
require "./mtc"

module Ciphr::TLS
  # The certificates of the authorities to trust.
  class TrustStore
    # Where systems have them, in the order of preference.
    private PATHS = {
      "/etc/ssl/certs/ca-certificates.crt", # Debian, Ubuntu, Arch Linux
      "/etc/pki/tls/certs/ca-bundle.crt",   # Fedora, Red Hat
      "/etc/ssl/ca-bundle.pem",             # openSUSE

      # Homebrew. The file of macOS itself lacks newer authorities.
      "/opt/homebrew/etc/ca-certificates/cert.pem",
      "/usr/local/etc/ca-certificates/cert.pem",

      "/etc/ssl/cert.pem", # Alpine Linux, BSD, macOS
    }

    @@system : TrustStore?

    @certificates = Hash(Bytes, Array(Certificate)).new { |hash, key| hash[key] = [] of Certificate }
    @authorities = {} of Bytes => MTC::Authority

    # The certificates of the operating system, loaded on first use.
    #
    # Those that are not supported are left out. Raises `CertificateError` if
    # there are none.
    def self.system : TrustStore
      @@system ||= begin
        path = PATHS.find { |file| File.exists?(file) }
        raise CertificateError.new("no trusted certificates found on this system", Alert::UnknownCA) unless path
        store = new
        Certificate.each_pem(File.read(path)).each do |der|
          store << Certificate.new(der)
        rescue CertificateError
        end
        raise CertificateError.new("no trusted certificates in #{path}", Alert::UnknownCA) if store.empty?
        store
      end
    end

    # Loads a file with PEM certificates. Raises `CertificateError` if there are
    # none, or if one is malformed.
    def self.load(path : Path | String) : TrustStore
      certificates = Certificate.from_pem(File.read(path))
      raise CertificateError.new("no certificates in #{path}") if certificates.empty?
      new(certificates)
    end

    def initialize(certificates : Enumerable(Certificate) = [] of Certificate)
      certificates.each { |certificate| self << certificate }
    end

    # Adds a certificate to trust.
    def <<(certificate : Certificate) : self
      @certificates[certificate.subject] << certificate
      self
    end

    # Adds an authority with its landmarks, to trust its Merkle Tree
    # Certificates. It takes the place of one with the same identifier.
    def <<(authority : MTC::Authority) : self
      @authorities[authority.name] = authority
      self
    end

    def empty? : Bool
      @certificates.empty? && @authorities.empty?
    end

    # The authority with the name *issuer*, if there is one.
    #
    # :nodoc:
    def authorities(issuer : Bytes) : Array(MTC::Authority)
      @authorities.has_key?(issuer) ? [@authorities[issuer]] : [] of MTC::Authority
    end

    # The identifiers to tell a server which Merkle Tree Certificates can be
    # verified at *time*.
    #
    # :nodoc:
    def trust_anchors(time : Time) : Array(Bytes)
      @authorities.values.flat_map(&.trust_anchors(time))
    end

    # The certificates of the owner *subject*.
    #
    # :nodoc:
    def find(subject : Bytes) : Array(Certificate)
      @certificates.fetch(subject) { [] of Certificate }
    end
  end
end
