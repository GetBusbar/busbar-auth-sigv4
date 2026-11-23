# SPDX-License-Identifier: Apache-2.0
# Generate eventstream.json with Ruby's OpenSSL and zlib, independently of the plugin.
require 'openssl'
require 'zlib'
require 'json'

def digest(bytes)
  OpenSSL::Digest::SHA256.hexdigest(bytes)
end

def signature(secret, scope, input)
  key = "AWS4#{secret}"
  scope.split('/').each { |part| key = OpenSSL::HMAC.digest('SHA256', key, part) }
  OpenSSL::HMAC.hexdigest('SHA256', key, input)
end

def message(headers, payload)
  prelude = [16 + headers.bytesize + payload.bytesize, headers.bytesize].pack('NN')
  body = prelude + [Zlib.crc32(prelude)].pack('N') + headers + payload
  body + [Zlib.crc32(body)].pack('N')
end

def header(name, type, value)
  [name.bytesize].pack('C') + name + [type].pack('C') + value
end

def frame_input(time, region, service, previous, date_header, payload)
  scope = "#{time.strftime('%Y%m%d')}/#{region}/#{service}/aws4_request"
  ['AWS4-HMAC-SHA256-PAYLOAD', time.strftime('%Y%m%dT%H%M%SZ'), scope, previous,
   digest(date_header), digest(payload)].join("\n")
end

# The inner event used in smithy-rs aws-sigv4/src/event_stream.rs::tests::string_to_sign.
inner = message(header('some-header', 7, [5].pack('n') + 'value'), 'test payload')
region = 'us-east-1'
service = 'testservice'
host = "#{service}.#{region}.amazonaws.com"
secret = 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY'
start = Time.utc(1973, 11, 29, 21, 33, 9)
marker = 'STREAMING-AWS4-HMAC-SHA256-EVENTS'
names = 'host;x-amz-content-sha256;x-amz-date'
stamp = start.strftime('%Y%m%dT%H%M%SZ')
headers = "host:#{host}\nx-amz-content-sha256:#{marker}\nx-amz-date:#{stamp}\n"
scope = "#{stamp[0, 8]}/#{region}/#{service}/aws4_request"
canonical = ["POST", "/", "", headers, names, marker].join("\n")
seed = signature(secret, scope, ["AWS4-HMAC-SHA256", stamp, scope, digest(canonical)].join("\n"))

prior = seed
frames = [[start, inner], [Time.utc(1973, 11, 29, 23, 59, 59), "\x00\xff".b],
          [Time.utc(1973, 11, 30), inner], [Time.utc(1973, 11, 30, 0, 0, 1), ''.b]].map do |time, payload|
  date_header = header(':date', 8, [time.to_i * 1000].pack('q>'))
  scope = "#{time.strftime('%Y%m%d')}/#{region}/#{service}/aws4_request"
  input = frame_input(time, region, service, prior, date_header, payload)
  prior = signature(secret, scope, input)
  signed = header(':chunk-signature', 6, [32].pack('n') + [prior].pack('H*'))
  { now: time.to_i, last: payload.empty?, payload: payload.unpack1('H*'), signature: prior,
    wire: message(signed + date_header, payload).unpack1('H*') }
end
smithy_date = header(':date', 8, [start.to_i * 1000].pack('q>'))
smithy_input = frame_input(start, region, service, digest('last message sts'), smithy_date, inner)
puts JSON.pretty_generate({ smithy_string_to_sign: smithy_input, host: host, now: start.to_i,
                            seed: seed, frames: frames })
