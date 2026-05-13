# frozen_string_literal: true

require "digest"

# CT5 protocol primitives: sum8 checksum, outbound request builders,
# inbound frame classification, session-material derivation. SPEC.md §8,
# §9, §10, §11.
module CgmCollector
  module CT5
    module Protocol
      module_function

      def sum8(bytes)
        bytes.sum & 0xff
      end

      def append_checksum(bytes)
        bytes + [sum8(bytes)]
      end

      def checksum_ok?(frame)
        return false if frame.nil? || frame.length < 2
        sum8(frame[0..-2]) == frame[-1]
      end

      CHECK_REQUEST     = [0x05, 0x55, 0xaa, 0x04].freeze
      DATE_REQUEST      = [0x04, 0x55, 0xaa, 0x03].freeze
      QUERY_SSN_REQUEST = [0x3f, 0x55, 0xaa, 0x3e].freeze
      LIVE_PUSH_ACK     = [0x35, 0x55, 0xaa, 0x34].freeze

      def build_history_pull(start_id:, count:)
        unless (0..0xffff).cover?(start_id)
          raise ArgumentError, "start_id #{start_id} out of u16 range"
        end
        unless (0..0xff).cover?(count)
          raise ArgumentError, "count #{count} out of u8 range"
        end
        count = 1 if count.zero?
        append_checksum([
          0x37,
          start_id & 0xff,
          (start_id >> 8) & 0xff,
          count
        ])
      end

      def build_check_id(id_bytes)
        validate_four_bytes!(id_bytes, "id_bytes")
        append_checksum([0x31] + id_bytes)
      end

      def build_cipher_check(id_bytes)
        validate_four_bytes!(id_bytes, "id_bytes")
        append_checksum([0x41] + id_bytes)
      end

      # SPEC §9.5 — commands that mutate sensor/session state. Documented for
      # the classifier; no builders exposed in normal mode. Any future
      # experimental-mode wrapper must require explicit opt-in flags.
      DANGEROUS_COMMAND_BYTES = {
        0x09 => :calibration,
        0x0a => :unbind,
        0x11 => :reset,
        0x30 => :set_id,
        0x38 => :set_parameters
      }.freeze

      INBOUND_KIND = {
        0x01 => :version_response,
        0x02 => :bsn_check_response,
        0x03 => :date_response,
        0x05 => :check_response,
        0x06 => :init_response,
        0x07 => :pushed_live_glucose,
        0x0a => :unbind_response,
        0x0f => :low_power_response,
        0x11 => :reset_response,
        0x30 => :set_id_response,
        0x31 => :check_id_response,
        0x36 => :fast_pull_data,
        0x37 => :history_data,
        0x38 => :config_response,
        0x3f => :ssn_response
      }.freeze

      # Opcode 0x35 is overloaded: a bare [0x35, 0x55, 0xaa, sum] is the
      # host→sensor push-ack echo, while a longer 0x35-prefixed frame is the
      # sensor→host live glucose push ("ct5_voltage" variant, 19 bytes, with
      # glucose_id at [1..2] little-endian).
      def classify_inbound(frame)
        return :empty if frame.nil? || frame.empty?
        if frame.first == 0x35
          return :push_ack_response if frame[1] == 0x55 && frame[2] == 0xaa && frame.length == 4
          return :pushed_live_glucose
        end
        INBOUND_KIND.fetch(frame.first, :unknown)
      end

      def build_push_ack
        append_checksum([0x35, 0x55, 0xaa])
      end

      # SPEC §9 / first-time bootstrap (HACS-confirmed sequence).
      # Transmitter Version request: bare opcode, NO checksum byte appended.
      def build_version_request
        [0x01]
      end

      # Set-date request: `[0x03, year-1900, mon, day, hr, min, sec, sum8]`.
      def build_set_date_request(moment = Time.now)
        year = moment.year - 1900
        raise ArgumentError, "year #{moment.year} out of u8 range" unless (0..0xff).cover?(year)
        append_checksum([0x03, year, moment.month, moment.day, moment.hour, moment.min, moment.sec])
      end

      # Set-ID request: `[0x30, *random_b, *(convolve(random_b, random_a) & 0xff each), sum8]`.
      def build_set_id_request(random_a, random_b)
        validate_four_bytes!(random_a, "random_a")
        validate_four_bytes!(random_b, "random_b")
        convolved = convolve(random_b, random_a).map { |v| v & 0xff }
        append_checksum([0x30] + random_b + convolved)
      end

      # Discrete linear convolution truncated to `len(lhs)`:
      #   out[k] = sum(lhs[j] * rhs[k - j] for j = 0..k)
      # Used for CT5 set-id payload generation and cipher derivation.
      def convolve(lhs, rhs)
        out = Array.new(lhs.length, 0)
        (0...lhs.length).each do |k|
          (0..k).each do |j|
            out[k] += lhs[j] * rhs[k - j]
          end
        end
        out
      end

      # Fold a byte sequence with XOR and mask to u8 — used to derive the
      # session cipher from the convolved SET_ID response window.
      def folded_xor(values)
        values.reduce(0) { |acc, v| acc ^ v } & 0xff
      end

      # Extract the session cipher from a 0x30 (set-id) response frame:
      # take the 4-byte window at `frame[5..-2]` (the "convolved response"
      # bytes after the random_b echo and before the trailing checksum),
      # convolve with `random_a`, then fold all bytes with XOR.
      def derive_cipher_from_set_id_response(frame, random_a)
        return nil if frame.nil? || frame.length < 7 || frame.first != 0x30
        return nil unless checksum_ok?(frame)
        window = frame[5..-2]
        return nil if window.length < 4
        folded_xor(convolve(window.first(4), random_a))
      end

      # Parse a CHECK response (opcode 0x05). HACS treats this as a 20-byte
      # frame with three numeric fields at deliberately-generic names —
      # they may turn out to be sensor-specific calibration constants
      # (candidate K / R). We expose all three plus the raw frame.
      def parse_check_response(frame)
        return nil unless frame.is_a?(Array) && frame.length == 20
        return nil unless frame.first == 0x05 && checksum_ok?(frame)
        {
          field_a: ((frame[2] << 8) | frame[3]) / 100.0,
          field_b: ((frame[5] << 8) | frame[6]) / 100.0,
          field_c: frame[8] / 100.0,
          raw:     frame
        }
      end

      # SPEC §11 session-material derivation, per HACS reference impl.
      # Deterministic from public-ish inputs:
      #   seed = "{sensor_code}|{raw_udi}|{addr_no_colons}|{name}"  (empty parts skipped)
      #   digest = SHA1(seed).hex
      #   digits = [int(c,16) % 10 for c in digest]
      #   device_id = digits[0..11], with leading '0' bumped to '1'
      #   auth_id    = device_id[0..3]  (4-ASCII)
      #   random_a   = digits in device_id[4..7]
      #   random_b   = digits in device_id[8..11]
      def derive_session_material(sensor_code:, address: nil, name: nil, raw_udi: nil)
        raise ArgumentError, "sensor_code required" if sensor_code.nil? || sensor_code.empty?
        addr = address.to_s.delete(":") if address
        parts = [sensor_code, raw_udi, addr, name].compact.reject(&:empty?)
        seed = parts.join("|")
        digest = Digest::SHA1.hexdigest(seed)
        digits = digest.each_char.map { |c| Integer(c, 16) % 10 }
        device_id = digits.first(12).join
        device_id = "1" + device_id[1..] if device_id.start_with?("0")
        {
          seed:                  seed,
          sha1_hex:              digest,
          device_communicate_id: device_id,
          auth_id:               device_id[0, 4],
          random_a:              device_id[4, 4].each_char.map(&:to_i),
          random_b:              device_id[8, 4].each_char.map(&:to_i)
        }
      end

      # SPEC §9.5 EXPERIMENTAL: SET_PARAMETERS (0x38) — programs sensor with K/R
      # calibration values and runtime settings. Encrypted with the session
      # cipher; auth_id is the bound device's identifier (ASCII 4-char).
      #
      # Plaintext payload (12 bytes):
      #   [k_int, k_frac, r_int, r_frac, interval_t, cycle, switch_magnetic, diabetic, *auth(4)]
      # where K = k_int + k_frac/100 and R = r_int + r_frac/100 (both /100 to
      # match the response decoder format we observe in the wild). Encrypted
      # via Codec.reverse, then wrapped with opcode + checksum.
      def experimental_build_set_parameters_request(k:, r:, cipher:, auth_id:,
                                                    interval_t: 3, cycle: 16,
                                                    switch_magnetic_state: 0x55,
                                                    diabetic_type: 0)
        unless k.is_a?(Numeric) && k >= 0 && k < 256
          raise ArgumentError, "k must be a non-negative number < 256"
        end
        unless r.is_a?(Numeric) && r >= 0 && r < 256
          raise ArgumentError, "r must be a non-negative number < 256"
        end
        unless cipher.is_a?(Integer) && (0..0xff).cover?(cipher)
          raise ArgumentError, "cipher must be 0..255"
        end
        auth = auth_id.is_a?(String) ? auth_id.bytes : auth_id
        raise ArgumentError, "auth_id must be 4 bytes/chars" unless auth.length == 4
        [interval_t, cycle, switch_magnetic_state, diabetic_type].each do |v|
          raise ArgumentError, "param byte out of u8 range" unless (0..0xff).cover?(v)
        end

        k_int  = k.to_i & 0xff
        k_frac = ((k - k.to_i) * 100).round & 0xff
        r_int  = r.to_i & 0xff
        r_frac = ((r - r.to_i) * 100).round & 0xff

        plain = [k_int, k_frac, r_int, r_frac,
                 interval_t, cycle, switch_magnetic_state, diabetic_type] + auth.to_a
        encrypted = CgmCollector::CT5::Codec.reverse(plain, cipher)
        append_checksum([0x38] + encrypted)
      end

      # Parse a SET_PARAMETERS response (opcode 0x38). 14-byte frame:
      # opcode + 12 encrypted bytes + checksum. Decrypts payload with the
      # session cipher and reads echoed K/R + parameters.
      def parse_set_parameters_response(frame, cipher)
        return nil unless frame.is_a?(Array) && frame.length == 14
        return nil unless frame.first == 0x38 && checksum_ok?(frame)
        plain = CgmCollector::CT5::Codec.forward(frame[1..-2], cipher)
        return nil unless plain.length == 12
        {
          k:                     plain[0] + (plain[1] / 100.0),
          r:                     plain[2] + (plain[3] / 100.0),
          interval_t:            plain[4],
          cycle:                 plain[5],
          switch_magnetic_state: plain[6],
          diabetic_type:         plain[7],
          echoed_auth_id:        plain[8, 4].pack("C*"),
          plaintext_hex:         plain.map { |b| format("%02x", b) }.join
        }
      end

      # SPEC §9 simple two-marker requests.
      def build_init_request
        append_checksum([0x06, 0x55, 0xaa])
      end

      def build_low_power_request
        append_checksum([0x0f, 0x55, 0xaa])
      end

      def validate_four_bytes!(bytes, name)
        unless bytes.is_a?(Array) && bytes.length == 4 && bytes.all? { |b| (0..0xff).cover?(b) }
          raise ArgumentError, "#{name} must be a 4-element array of 0..255 bytes"
        end
      end
      private_class_method :validate_four_bytes!
    end
  end
end
