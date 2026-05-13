# frozen_string_literal: true

require "socket"

# ATT PDU encoding/decoding (SPEC §7) and the L2CAP ATT bearer (SPEC §6).
# All ATT multi-byte fields are little-endian. The bearer uses
# AF_BLUETOOTH + BTPROTO_L2CAP + SOCK_SEQPACKET on the ATT fixed CID 0x0004.
module CgmCollector
  module Att
    OP_ERROR_RESPONSE     = 0x01
    OP_EXCHANGE_MTU_REQ   = 0x02
    OP_EXCHANGE_MTU_RES   = 0x03
    OP_FIND_INFO_REQ      = 0x04
    OP_FIND_INFO_RES      = 0x05
    OP_READ_BY_TYPE_REQ   = 0x08
    OP_READ_BY_TYPE_RES   = 0x09
    OP_READ_REQ           = 0x0a
    OP_READ_RES           = 0x0b
    OP_READ_BY_GROUP_REQ  = 0x10
    OP_READ_BY_GROUP_RES  = 0x11
    OP_WRITE_REQ          = 0x12
    OP_WRITE_RES          = 0x13
    OP_HANDLE_VALUE_NOTIF = 0x1b
    OP_HANDLE_VALUE_IND   = 0x1d
    OP_HANDLE_VALUE_CONF  = 0x1e
    OP_WRITE_COMMAND      = 0x52   # Write Without Response (no Write Response expected)

    # Common SIG-assigned UUIDs.
    UUID_PRIMARY_SERVICE = 0x2800
    UUID_CHARACTERISTIC  = 0x2803
    UUID_CCCD            = 0x2902

    # Subset of the ATT error codes we recognize. Full list in Core BT Spec.
    ERR_INVALID_HANDLE          = 0x01
    ERR_READ_NOT_PERMITTED      = 0x02
    ERR_WRITE_NOT_PERMITTED     = 0x03
    ERR_INVALID_PDU             = 0x04
    ERR_INSUFFICIENT_AUTHN      = 0x05
    ERR_REQUEST_NOT_SUPPORTED   = 0x06
    ERR_INVALID_OFFSET          = 0x07
    ERR_INSUFFICIENT_AUTHZ      = 0x08
    ERR_PREPARE_QUEUE_FULL      = 0x09
    ERR_ATTRIBUTE_NOT_FOUND     = 0x0a
    ERR_ATTRIBUTE_NOT_LONG      = 0x0b
    ERR_INSUFFICIENT_ENC_KEYSZ  = 0x0c
    ERR_INVALID_ATTR_VALUE_LEN  = 0x0d
    ERR_UNLIKELY_ERROR          = 0x0e
    ERR_INSUFFICIENT_ENCRYPTION = 0x0f

    module_function

    def exchange_mtu_req(mtu)
      raise ArgumentError, "mtu out of u16 range" unless (0..0xffff).cover?(mtu)
      [OP_EXCHANGE_MTU_REQ, mtu & 0xff, (mtu >> 8) & 0xff].pack("C*")
    end

    def find_information_req(start_handle, end_handle)
      validate_handle_range!(start_handle, end_handle)
      [OP_FIND_INFO_REQ,
       start_handle & 0xff, (start_handle >> 8) & 0xff,
       end_handle   & 0xff, (end_handle   >> 8) & 0xff].pack("C*")
    end

    def read_by_type_req(start_handle, end_handle, uuid)
      validate_handle_range!(start_handle, end_handle)
      ([OP_READ_BY_TYPE_REQ,
        start_handle & 0xff, (start_handle >> 8) & 0xff,
        end_handle   & 0xff, (end_handle   >> 8) & 0xff] + encode_uuid(uuid)).pack("C*")
    end

    def read_by_group_type_req(start_handle, end_handle, uuid)
      validate_handle_range!(start_handle, end_handle)
      ([OP_READ_BY_GROUP_REQ,
        start_handle & 0xff, (start_handle >> 8) & 0xff,
        end_handle   & 0xff, (end_handle   >> 8) & 0xff] + encode_uuid(uuid)).pack("C*")
    end

    def read_req(handle)
      validate_handle!(handle)
      [OP_READ_REQ, handle & 0xff, (handle >> 8) & 0xff].pack("C*")
    end

    def write_req(handle, value_bytes)
      validate_handle!(handle)
      raise ArgumentError, "value_bytes must be an Array" unless value_bytes.is_a?(Array)
      ([OP_WRITE_REQ, handle & 0xff, (handle >> 8) & 0xff] + value_bytes).pack("C*")
    end

    # ATT Write Command (op 0x52) — fire-and-forget; no Write Response is
    # returned by the peer. Required for characteristics whose properties
    # declare WRITE_WITHOUT_RESPONSE (0x04) only.
    def write_command(handle, value_bytes)
      validate_handle!(handle)
      raise ArgumentError, "value_bytes must be an Array" unless value_bytes.is_a?(Array)
      ([OP_WRITE_COMMAND, handle & 0xff, (handle >> 8) & 0xff] + value_bytes).pack("C*")
    end

    def handle_value_confirmation
      [OP_HANDLE_VALUE_CONF].pack("C")
    end

    def encode_uuid(uuid)
      case uuid
      when Integer
        raise ArgumentError, "16-bit UUID out of range" unless (0..0xffff).cover?(uuid)
        [uuid & 0xff, (uuid >> 8) & 0xff]
      when String
        hex = uuid.delete("-")
        raise ArgumentError, "UUID string must be 32 hex digits" unless hex.length == 32
        [hex].pack("H*").bytes.reverse
      else
        raise ArgumentError, "UUID must be Integer (16-bit) or canonical String"
      end
    end

    def decode_uuid(bytes)
      bytes = bytes.to_a
      case bytes.length
      when 2
        bytes[0] | (bytes[1] << 8)
      when 16
        hex = bytes.reverse.map { |b| format("%02x", b) }.join
        "#{hex[0, 8]}-#{hex[8, 4]}-#{hex[12, 4]}-#{hex[16, 4]}-#{hex[20, 12]}"
      else
        raise ArgumentError, "UUID bytes must be 2 or 16, got #{bytes.length}"
      end
    end

    def parse_exchange_mtu_res(pdu)
      bytes = pdu&.bytes
      return nil unless bytes && bytes.length >= 3 && bytes[0] == OP_EXCHANGE_MTU_RES
      bytes[1] | (bytes[2] << 8)
    end

    # Read By Group Type Response. Each entry: handle (u16 LE), end_group (u16 LE), value bytes.
    def parse_read_by_group_res(pdu)
      bytes = pdu&.bytes
      return nil unless bytes && bytes[0] == OP_READ_BY_GROUP_RES && bytes.length >= 2
      len_per_entry = bytes[1]
      return [] if len_per_entry < 4
      entries = []
      i = 2
      while i + len_per_entry <= bytes.length
        e = bytes[i, len_per_entry]
        entries << {
          handle:           e[0] | (e[1] << 8),
          end_group_handle: e[2] | (e[3] << 8),
          value:            e[4..]
        }
        i += len_per_entry
      end
      entries
    end

    # Read By Type Response. Each entry: handle (u16 LE), then value bytes.
    def parse_read_by_type_res(pdu)
      bytes = pdu&.bytes
      return nil unless bytes && bytes[0] == OP_READ_BY_TYPE_RES && bytes.length >= 2
      len_per_entry = bytes[1]
      return [] if len_per_entry < 2
      entries = []
      i = 2
      while i + len_per_entry <= bytes.length
        e = bytes[i, len_per_entry]
        entries << { handle: e[0] | (e[1] << 8), value: e[2..] }
        i += len_per_entry
      end
      entries
    end

    # Find Information Response. Format 0x01 = 16-bit UUIDs, 0x02 = 128-bit UUIDs.
    def parse_find_info_res(pdu)
      bytes = pdu&.bytes
      return nil unless bytes && bytes[0] == OP_FIND_INFO_RES && bytes.length >= 2
      format = bytes[1]
      uuid_size = format == 0x01 ? 2 : format == 0x02 ? 16 : (return nil)
      entry_size = 2 + uuid_size
      entries = []
      i = 2
      while i + entry_size <= bytes.length
        h = bytes[i] | (bytes[i + 1] << 8)
        entries << { handle: h, uuid: decode_uuid(bytes[i + 2, uuid_size]) }
        i += entry_size
      end
      entries
    end

    def parse_error_res(pdu)
      bytes = pdu&.bytes
      return nil unless bytes && bytes[0] == OP_ERROR_RESPONSE && bytes.length >= 5
      {
        request:    bytes[1],
        handle:     bytes[2] | (bytes[3] << 8),
        error_code: bytes[4]
      }
    end

    def parse_handle_value_notif(pdu)
      bytes = pdu&.bytes
      return nil unless bytes && (bytes[0] == OP_HANDLE_VALUE_NOTIF || bytes[0] == OP_HANDLE_VALUE_IND) && bytes.length >= 3
      {
        opcode: bytes[0],
        handle: bytes[1] | (bytes[2] << 8),
        value:  bytes[3..]
      }
    end

    def parse_write_res(pdu)
      pdu&.bytes&.first == OP_WRITE_RES
    end

    def validate_handle!(h)
      raise ArgumentError, "handle out of u16 range" unless (0..0xffff).cover?(h)
    end
    private_class_method :validate_handle!

    def validate_handle_range!(s, e)
      validate_handle!(s)
      validate_handle!(e)
      raise ArgumentError, "start_handle (#{s}) > end_handle (#{e})" if s > e
    end
    private_class_method :validate_handle_range!
  end

  module L2cap
    AF_BLUETOOTH      = 31
    BTPROTO_L2CAP     = 0
    BDADDR_BREDR      = 0
    BDADDR_LE_PUBLIC  = 1
    BDADDR_LE_RANDOM  = 2
    ATT_CID           = 0x0004
    BDADDR_ANY_BYTES  = [0, 0, 0, 0, 0, 0].freeze

    SOL_BLUETOOTH     = 274
    BT_SECURITY       = 4
    BT_SECURITY_SDP   = 0
    BT_SECURITY_LOW   = 1
    BT_SECURITY_MEDIUM = 2
    BT_SECURITY_HIGH  = 3

    class ConnectionError < StandardError; end

    module_function

    # Parse "XX:XX:XX:XX:XX:XX" → 6 LE bytes (lowest byte on the wire first).
    def parse_bd_addr(s)
      raise ArgumentError, "BD address must be a string" unless s.is_a?(String)
      parts = s.split(":")
      raise ArgumentError, "BD address must be 6 hex pairs" unless parts.length == 6
      parts.reverse.map { |h| Integer(h, 16) & 0xff }
    end

    # sockaddr_l2 — 14 bytes:
    #   u16 family, u16 psm (LE), 6 bytes bdaddr (LE), u16 cid (LE), u8 bdaddr_type, 1 byte pad.
    def sockaddr_l2(bdaddr:, bdaddr_type: BDADDR_LE_PUBLIC, psm: 0, cid: ATT_CID)
      addr_bytes = bdaddr.is_a?(Array) ? bdaddr.dup : parse_bd_addr(bdaddr)
      raise ArgumentError, "bdaddr must produce 6 bytes" unless addr_bytes.length == 6
      [AF_BLUETOOTH, psm, *addr_bytes, cid, bdaddr_type, 0].pack("S<S<C6S<CC")
    end

    class AttBearer
      attr_reader :socket, :peer_bdaddr

      def initialize
        @socket = nil
        @peer_bdaddr = nil
      end

      # `local_bdaddr_type` must match what the adapter actually has — our
      # Zephyr-firmware hci1 only has a random-static address (top BD-addr
      # bits = 11), so the kernel refuses LE connects sourced from a claimed
      # PUBLIC type. Default to RANDOM; override for adapters that have a
      # real public BD address (e.g. an Intel internal radio).
      def connect(peer_bdaddr:, peer_bdaddr_type:,
                  local_bdaddr: BDADDR_ANY_BYTES, local_bdaddr_type: BDADDR_LE_RANDOM,
                  security: BT_SECURITY_LOW)
        @socket = Socket.new(AF_BLUETOOTH, Socket::SOCK_SEQPACKET, BTPROTO_L2CAP)
        set_security_level(security) if security
        @socket.bind(L2cap.sockaddr_l2(bdaddr: local_bdaddr, bdaddr_type: local_bdaddr_type))
        @socket.connect(L2cap.sockaddr_l2(bdaddr: peer_bdaddr, bdaddr_type: peer_bdaddr_type))
        @peer_bdaddr = peer_bdaddr
        self
      rescue Errno::EPERM, Errno::EACCES => e
        teardown
        raise ConnectionError, "L2CAP connect needs CAP_NET_RAW (run under sudo): #{e.class}: #{e.message}"
      rescue Errno::EHOSTUNREACH, Errno::EHOSTDOWN, Errno::ECONNREFUSED,
             Errno::ETIMEDOUT, Errno::ENETUNREACH => e
        teardown
        raise ConnectionError, "L2CAP connect to #{peer_bdaddr} failed: #{e.class}: #{e.message}"
      end

      def send_pdu(pdu)
        raise ConnectionError, "bearer not connected" unless @socket
        @socket.send(pdu, 0)
      end

      def recv_pdu(timeout: 5.0)
        raise ConnectionError, "bearer not connected" unless @socket
        pdu =
          if timeout.nil?
            @socket.recv(1024, 0)
          else
            readable, = IO.select([@socket], nil, nil, timeout)
            return nil unless readable
            @socket.recv(1024, 0)
          end
        # SEQPACKET returns "" on peer disconnect / link drop. Surface as
        # nil so the listen loop can exit cleanly instead of spinning on a
        # dead socket.
        return nil if pdu.nil? || pdu.empty?
        pdu
      rescue Errno::ENOTCONN, Errno::EPIPE, Errno::ECONNRESET
        nil
      end

      def close
        teardown
      end

      private

      def set_security_level(level)
        # struct bt_security { u8 level; u8 key_size; }
        @socket.setsockopt(SOL_BLUETOOTH, BT_SECURITY, [level, 0].pack("CC"))
      end

      def teardown
        @socket&.close
      rescue StandardError
        # already closed
      ensure
        @socket = nil
      end
    end
  end
end
