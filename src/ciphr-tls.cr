require "./ciphr-tls/client"

# A TLS 1.3 client (RFC 8446).
module Ciphr::TLS
  # Read from shard.yml at compile time.
  VERSION = {{ read_file("#{__DIR__}/../shard.yml").lines.find(&.starts_with?("version:")).split(":")[1].strip }}
end
