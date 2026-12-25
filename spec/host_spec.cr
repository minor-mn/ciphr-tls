require "./spec_helper"

private def host(text)
  Ciphr::TLS::Host.new(text)
end

describe Ciphr::TLS::Host do
  it "matches names" do
    host("Example.com.").matches?("example.COM").should be_true
    host("example.com").matches?("www.example.com").should be_false
    host("www.example.com").matches?("example.com").should be_false
  end

  it "matches wildcards for one whole label" do
    host("www.example.com").matches?("*.example.com").should be_true
    host("a.b.example.com").matches?("*.example.com").should be_false
    host("example.com").matches?("*.example.com").should be_false
    host("example.com").matches?("*.com").should be_false
    host("www.example.com").matches?("w*.example.com").should be_false
    host("www.example.com").matches?("www.*.com").should be_false
    host("www.example.com").matches?("*").should be_false
  end

  it "tells addresses from names" do
    host("192.0.2.1").address.should eq(Bytes[192, 0, 2, 1])
    host("2001:db8::1").address.try(&.hexstring).should eq("20010db8000000000000000000000001")
    host("192.0.2.1").name.should be_nil
    host("192.0.2.1").matches?("192.0.2.1").should be_false
    host("example.com").address.should be_nil
  end

  it "rejects invalid names" do
    ["", ".", "a..b", "a b", "exämple.com", "*.example.com", "a\0b", "999.999.999.999", "192.0.2.1.", "127.1", "example.1", "a" * 64, (["a" * 60] * 5).join('.')].each do |text|
      expect_raises(ArgumentError, "invalid host name") { host(text) }
    end
  end
end
