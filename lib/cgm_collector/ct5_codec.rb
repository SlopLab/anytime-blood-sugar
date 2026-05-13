# frozen_string_literal: true

# CT5 payload obfuscation codec (SPEC §12) and current glucose frame parser
# (SPEC §13). The codec transform is application-layer obfuscation, not
# BLE link-layer encryption.
module CgmCollector
  module CT5
    module Codec
      module_function

      def byte_to_bits_msb(byte)
        [
          (byte >> 7) & 1,
          (byte >> 6) & 1,
          (byte >> 5) & 1,
          (byte >> 4) & 1,
          (byte >> 3) & 1,
          (byte >> 2) & 1,
          (byte >> 1) & 1,
          byte & 1
        ]
      end

      def bits_to_bytes_msb(bits)
        unless (bits.length % 8).zero?
          raise ArgumentError, "bit count #{bits.length} is not a multiple of 8"
        end
        bits.each_slice(8).map { |b| b.inject(0) { |acc, bit| (acc << 1) | bit } }
      end

      # Forward transform (incoming ciphertext → plaintext, used on
      # `frame[3..n-2]` of received CT5 frames). SPEC.md §12.2 had the
      # bit-flip condition wrong (it said "if S[i+1] == 1"); the actual CT5
      # algorithm flips when the next bit is 0. Verified against a known
      # working third-party reference implementation.
      def forward(data, cipher)
        validate_cipher!(cipher)
        bits = data.flat_map { |b| byte_to_bits_msb(b ^ cipher) }
        (0..(bits.length - 2)).each do |i|
          bits[i] = 1 - bits[i] if bits[i + 1] == 0
        end
        bits_to_bytes_msb(bits)
      end

      # Reverse transform (outgoing plaintext → ciphertext, used on
      # encrypted config payloads such as `0x38 set_parameters`). Inverse
      # of `forward` with the same flip-when-next-is-0 condition.
      def reverse(data, cipher)
        validate_cipher!(cipher)
        bits = data.flat_map { |b| byte_to_bits_msb(b) }
        (bits.length - 2).downto(0) do |i|
          bits[i] = 1 - bits[i] if bits[i + 1] == 0
        end
        bits_to_bytes_msb(bits).map { |b| b ^ cipher }
      end

      TREND_TEXT = {
        0 => :none,
        1 => :rising_fast,
        2 => :rising_slowly,
        3 => :steady,
        4 => :dropping_slowly,
        5 => :dropping_fast,
        6 => :dropping_fast_low,
        7 => :none
      }.freeze

      STATUS_TEXT = {
        0   => :no_error,
        1   => :data_error,
        2   => :algorithm_data_error,
        4   => :initialization_complete,
        5   => :sensor_session_complete,
        11  => :flooding_error,
        12  => :touch_contact_error,
        13  => :breakage,
        14  => :take_off,
        15  => :sensitivity_attenuation,
        16  => :noise,
        102 => :current_too_large,
        103 => :current_too_small,
        105 => :recovery
      }.freeze

      PLAUSIBLE_MGDL_RANGE = (40..400).freeze

      # Parse a CT5 current-glucose logical frame. Supports both:
      #   - 15-byte legacy variant (opcode 0x07 series, no voltage block)
      #   - 19-byte "ct5_voltage" variant (opcode 0x35 push_data series,
      #     adds 4 electrode-voltage bytes ×6 mV and a 16-bit battery mV).
      def parse_current_glucose(frame)
        unless frame.is_a?(Array) && (frame.length == 15 || frame.length == 19)
          raise ArgumentError, "frame must be 15 or 19 bytes (got #{frame.respond_to?(:length) ? frame.length : 'non-array'})"
        end
        checksum_byte = frame.last
        computed_checksum = frame[0..-2].sum & 0xff
        glucose_mgdl = ((frame[9] & 0x0f) << 8) | frame[10]
        trend_code = (frame[9] >> 4) & 0x0f
        status_code = frame[11]

        base = {
          variant:        frame.length == 19 ? :ct5_voltage : :ct5,
          glucose_id:     frame[1] | (frame[2] << 8),
          ib:             ((frame[3] << 8) | frame[4]) / 100.0,
          iw:             ((frame[5] << 8) | frame[6]) / 100.0,
          temperature_c:  frame[7] - 40 + (frame[8] / 100.0),
          trend_code:     trend_code,
          trend_text:     TREND_TEXT.fetch(trend_code, :unknown),
          glucose_mgdl:   glucose_mgdl,
          glucose_mmol_l: glucose_mgdl / 18.0,
          status_code:    status_code,
          status_text:    STATUS_TEXT.fetch(status_code, :unknown),
          checksum_byte:  checksum_byte,
          checksum_ok:    checksum_byte == computed_checksum
        }

        if frame.length == 19
          base.merge(
            be_voltage_mv: frame[12] * 6,
            we_voltage_mv: frame[13] * 6,
            re_voltage_mv: frame[14] * 6,
            ce_voltage_mv: frame[15] * 6,
            battery_mv:    (frame[16] << 8) | frame[17]
          )
        else
          base.merge(reserved: [frame[12], frame[13]])
        end
      end

      def plausible_glucose_mgdl?(mgdl)
        PLAUSIBLE_MGDL_RANGE.cover?(mgdl)
      end

      def validate_cipher!(cipher)
        return if cipher.is_a?(Integer) && (0..0xff).cover?(cipher)
        raise ArgumentError, "cipher must be an integer 0..255 (got #{cipher.inspect})"
      end
      private_class_method :validate_cipher!
    end
  end
end
