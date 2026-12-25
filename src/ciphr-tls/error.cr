module Ciphr::TLS
  # Descriptions of alerts (RFC 8446, section 6).
  #
  # :nodoc:
  enum Alert : UInt8
    CloseNotify                  =   0
    UnexpectedMessage            =  10
    BadRecordMac                 =  20
    RecordOverflow               =  22
    HandshakeFailure             =  40
    BadCertificate               =  42
    UnsupportedCertificate       =  43
    CertificateRevoked           =  44
    CertificateExpired           =  45
    CertificateUnknown           =  46
    IllegalParameter             =  47
    UnknownCA                    =  48
    AccessDenied                 =  49
    DecodeError                  =  50
    DecryptError                 =  51
    ProtocolVersion              =  70
    InsufficientSecurity         =  71
    InternalError                =  80
    InappropriateFallback        =  86
    UserCanceled                 =  90
    MissingExtension             = 109
    UnsupportedExtension         = 110
    UnrecognizedName             = 112
    BadCertificateStatusResponse = 113
    UnknownPskIdentity           = 115
    CertificateRequired          = 116
    NoApplicationProtocol        = 120
  end

  # Raised when a connection fails, for example because the server violates the
  # protocol or has no TLS 1.3.
  class Error < IO::Error
    # What to tell the server, unless it ended the connection itself.
    #
    # :nodoc:
    getter alert : Alert?

    def initialize(message : String, @alert : Alert? = Alert::IllegalParameter)
      super(message)
    end
  end

  # Raised when the certificate of a server is not trusted or not valid for it.
  class CertificateError < Error
    def initialize(message : String, alert : Alert = Alert::BadCertificate)
      super(message, alert)
    end
  end
end
