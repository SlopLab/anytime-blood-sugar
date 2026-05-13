# frozen_string_literal: true

require_relative "l2cap_att"

# GATT client over an ATT bearer. SPEC §6.
# The client is bearer-agnostic; tests inject a mock bearer that responds to
# `send_pdu(String)` and `recv_pdu(timeout:)`.
module CgmCollector
  module Gatt
    Service        = Struct.new(:handle, :end_handle, :uuid)
    Characteristic = Struct.new(:handle, :end_handle, :properties, :value_handle, :uuid)
    Descriptor     = Struct.new(:handle, :uuid)

    PROP_BROADCAST    = 0x01
    PROP_READ         = 0x02
    PROP_WRITE_NO_RES = 0x04
    PROP_WRITE        = 0x08
    PROP_NOTIFY       = 0x10
    PROP_INDICATE     = 0x20
    PROP_AUTH_WRITES  = 0x40
    PROP_EXT_PROPS    = 0x80

    class ProtocolError < StandardError; end

    class Client
      attr_reader :mtu

      def initialize(bearer, default_timeout: 5.0)
        @bearer = bearer
        @mtu = 23
        @default_timeout = default_timeout
      end

      def exchange_mtu(client_mtu: 247)
        @bearer.send_pdu(Att.exchange_mtu_req(client_mtu))
        pdu = expect_pdu
        server_mtu = Att.parse_exchange_mtu_res(pdu)
        raise ProtocolError, "expected Exchange MTU Response, got #{pdu&.bytes&.first&.to_s(16)}" unless server_mtu
        @mtu = [client_mtu, server_mtu].min
        @mtu
      end

      def discover_primary_services
        services = []
        start_handle = 0x0001
        while start_handle <= 0xffff
          @bearer.send_pdu(Att.read_by_group_type_req(start_handle, 0xffff, Att::UUID_PRIMARY_SERVICE))
          pdu = expect_pdu
          if pdu.bytes[0] == Att::OP_ERROR_RESPONSE
            err = Att.parse_error_res(pdu)
            break if err && err[:error_code] == Att::ERR_ATTRIBUTE_NOT_FOUND
            raise ProtocolError, "primary service discovery error: #{err.inspect}"
          end
          entries = Att.parse_read_by_group_res(pdu)
          raise ProtocolError, "malformed Read By Group Type Response" if entries.nil?
          break if entries.empty?
          entries.each do |e|
            services << Service.new(e[:handle], e[:end_group_handle], Att.decode_uuid(e[:value]))
          end
          last_end = entries.last[:end_group_handle]
          break if last_end >= 0xffff
          start_handle = last_end + 1
        end
        services
      end

      def discover_characteristics(service)
        chars = []
        start_handle = service.handle
        while start_handle <= service.end_handle
          @bearer.send_pdu(Att.read_by_type_req(start_handle, service.end_handle, Att::UUID_CHARACTERISTIC))
          pdu = expect_pdu
          if pdu.bytes[0] == Att::OP_ERROR_RESPONSE
            err = Att.parse_error_res(pdu)
            break if err && err[:error_code] == Att::ERR_ATTRIBUTE_NOT_FOUND
            raise ProtocolError, "characteristic discovery error: #{err.inspect}"
          end
          entries = Att.parse_read_by_type_res(pdu)
          raise ProtocolError, "malformed Read By Type Response" if entries.nil?
          break if entries.empty?
          entries.each do |e|
            val = e[:value]
            chars << Characteristic.new(
              e[:handle], nil,
              val[0],
              val[1] | (val[2] << 8),
              Att.decode_uuid(val[3..])
            )
          end
          start_handle = entries.last[:handle] + 1
        end
        # Compute end_handle for each characteristic.
        chars.each_with_index do |c, i|
          c.end_handle = i + 1 < chars.length ? chars[i + 1].handle - 1 : service.end_handle
        end
        chars
      end

      def discover_descriptors(characteristic)
        descs = []
        start_handle = characteristic.value_handle + 1
        end_handle   = characteristic.end_handle
        return descs if start_handle > end_handle
        while start_handle <= end_handle
          @bearer.send_pdu(Att.find_information_req(start_handle, end_handle))
          pdu = expect_pdu
          if pdu.bytes[0] == Att::OP_ERROR_RESPONSE
            err = Att.parse_error_res(pdu)
            break if err && err[:error_code] == Att::ERR_ATTRIBUTE_NOT_FOUND
            raise ProtocolError, "descriptor discovery error: #{err.inspect}"
          end
          entries = Att.parse_find_info_res(pdu)
          raise ProtocolError, "malformed Find Information Response" if entries.nil?
          break if entries.empty?
          entries.each { |e| descs << Descriptor.new(e[:handle], e[:uuid]) }
          start_handle = entries.last[:handle] + 1
        end
        descs
      end

      def write_handle(handle, value_bytes)
        @bearer.send_pdu(Att.write_req(handle, value_bytes))
        pdu = expect_pdu
        return true if Att.parse_write_res(pdu)
        err = Att.parse_error_res(pdu)
        raise ProtocolError, "write to handle 0x#{format('%04x', handle)} failed: #{err.inspect}"
      end

      # Fire-and-forget Write Command (ATT op 0x52). Use for characteristics
      # whose properties declare only WRITE_WITHOUT_RESPONSE — a Write Request
      # to such a handle returns ATT error "Write Not Permitted".
      def write_command(handle, value_bytes)
        @bearer.send_pdu(Att.write_command(handle, value_bytes))
        true
      end

      def enable_notifications(cccd_handle)
        write_handle(cccd_handle, [0x01, 0x00])
      end

      def enable_indications(cccd_handle)
        write_handle(cccd_handle, [0x02, 0x00])
      end

      def disable_notifications(cccd_handle)
        write_handle(cccd_handle, [0x00, 0x00])
      end

      # Find the CCCD descriptor for a characteristic.
      def find_cccd(characteristic)
        discover_descriptors(characteristic).find { |d| d.uuid == Att::UUID_CCCD }
      end

      # Yield each Handle Value Notification / Indication until the bearer
      # times out or the block returns :stop. Indications are auto-confirmed.
      def listen_for_notifications(timeout: nil)
        loop do
          pdu = @bearer.recv_pdu(timeout: timeout)
          break if pdu.nil?
          op = pdu.bytes[0]
          case op
          when Att::OP_HANDLE_VALUE_NOTIF, Att::OP_HANDLE_VALUE_IND
            parsed = Att.parse_handle_value_notif(pdu)
            @bearer.send_pdu(Att.handle_value_confirmation) if op == Att::OP_HANDLE_VALUE_IND
            ret = yield parsed
            break if ret == :stop
          else
            # Unexpected PDU during notification phase. Surface for the caller
            # rather than silently swallowing — debug visibility matters more
            # than smoothness here.
            yield({ unexpected: pdu.bytes })
          end
        end
      end

      private

      def expect_pdu
        pdu = @bearer.recv_pdu(timeout: @default_timeout)
        raise ProtocolError, "no response within #{@default_timeout}s" if pdu.nil?
        pdu
      end
    end
  end
end
