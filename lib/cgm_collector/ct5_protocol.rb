# frozen_string_literal: true

# CT5 protocol primitives: sum8 checksum, outbound request builders,
# inbound frame classification. See SPEC.md §8, §9, §10.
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
        0x35 => :push_ack_response,
        0x36 => :fast_pull_data,
        0x37 => :history_data,
        0x38 => :config_response,
        0x3f => :ssn_response
      }.freeze

      def classify_inbound(frame)
        return :empty if frame.nil? || frame.empty?
        INBOUND_KIND.fetch(frame.first, :unknown)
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
