require "./spec_helper"

describe Ciphr::TLS::KeySchedule do
  it "derives the keys of the server in RFC 8448, section 3" do
    secret = "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38".hexbytes
    {"key" => "3fce516009c21727d0f2e4e86ee403bc", "iv" => "5d313eb2671276ee13000b30"}.each do |label, expected|
      Ciphr::TLS::KeySchedule.expand_label(Ciphr::Algorithm::SHA256, secret, label, Bytes.empty, expected.size // 2)
        .hexstring.should eq(expected)
    end
  end
end
