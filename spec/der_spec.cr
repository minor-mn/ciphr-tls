require "./spec_helper"

private def der(hex : String)
  Ciphr::TLS::DER.new(hex.hexbytes)
end

private def malformed(&)
  expect_raises(Ciphr::TLS::CertificateError, "malformed") { yield }
end

describe Ciphr::TLS::DER do
  it "reads object identifiers" do
    der("0603551d11").oid.should eq("2.5.29.17")
    der("06092a864886f70d01010b").oid.should eq("1.2.840.113549.1.1.11")
    der("06022b65").oid.should eq("1.3.101")
    ["0600", "060180", "0602558f", "0603558001", "060b55ffffffffffffffffff7f"].each do |hex|
      malformed { der(hex).oid }
    end
  end

  it "reads non-negative integers" do
    der("020100").integer.should be_empty
    der("02017f").integer.hexstring.should eq("7f")
    der("02020080").integer.hexstring.should eq("80")
    der("0202012c").small_integer.should eq(300)
    ["0200", "020180", "0202007f", "02020000"].each { |hex| malformed { der(hex).integer } }
    malformed { der("02050080000000").small_integer }
  end

  it "reads times" do
    der("170d3439313233313233353935395a").time.should eq(Time.utc(2049, 12, 31, 23, 59, 59))
    der("170d3530303130313030303030305a").time.should eq(Time.utc(1950, 1, 1))
    der("180f32303530303130313030303030305a").time.should eq(Time.utc(2050, 1, 1))
    # No Z, a month of 13, a sign
    malformed { der("170d34393132333132333539353930").time }
    malformed { der("170d3439313333313233353935395a").time }
    malformed { der("170d2b39313233313233353935395a").time }
  end

  it "reads booleans" do
    der("0101ff").bool.should be_true
    der("010100").bool.should be_false
    malformed { der("010101").bool }
  end

  it "rejects other encodings of lengths than the shortest" do
    malformed { der("0481017f").content(0x04_u8) }
    malformed { der("0482007f").content(0x04_u8) }
    malformed { der("0480").content(0x04_u8) }
    malformed { der("0484ffffffff").content(0x04_u8) }
  end

  it "rejects missing and additional data" do
    ["", "04", "0401", "048201", "0403ffff"].each { |hex| malformed { der(hex).content(0x04_u8) } }
    malformed { der("3003010100").read { } }
    malformed { der("0401ff").content(0x05_u8) }
    malformed { der("1f0100").content(0x1f_u8) }
  end
end
