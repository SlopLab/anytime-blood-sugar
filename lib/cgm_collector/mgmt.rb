# frozen_string_literal: true

require "socket"
require_relative "l2cap_att"

# BlueZ kernel mgmt API client. We use this only to add the peer to the
# kernel's accept list before an L2CAP LE connect, because on current
# Linux kernels the L2CAP `connect()` syscall sits idle (no HCI commands)
# until the kernel sees an advertisement from a device on the accept list.
module CgmCollector
  module Mgmt
    AF_BLUETOOTH        = 31
    BTPROTO_HCI         = 1
    HCI_CHANNEL_CONTROL = 3
    HCI_DEV_NONE        = 0xffff

    MGMT_OP_READ_INFO     = 0x0004
    MGMT_OP_ADD_DEVICE    = 0x0033
    MGMT_OP_REMOVE_DEVICE = 0x0034
    MGMT_EV_CMD_COMPLETE  = 0x0001
    MGMT_EV_CMD_STATUS    = 0x0002

    ADDR_BREDR     = 0x00
    ADDR_LE_PUBLIC = 0x01
    ADDR_LE_RANDOM = 0x02

    # MGMT_AUTO_CONNECT_* — see include/net/bluetooth/mgmt.h.
    ACTION_DISABLED  = 0x00 # known device, no auto-connect
    ACTION_ALLOWLIST = 0x01 # passive-scan accept list
    ACTION_LINK_LOSS = 0x02 # reconnect on link loss only
    ACTION_REPORT    = 0x03 # report on advertise, no connect
    ACTION_ALWAYS    = 0x04 # active-scan auto-connect

    class Error < StandardError; end

    module_function

    # LE devices: only actions 0x00, 0x01, 0x02 are accepted by the kernel
    # (verified empirically on Linux 6.17 — 0x03/0x04 return MGMT_STATUS_INVALID_PARAMS).
    # ALLOWLIST (0x01) means: device on passive-scan accept list; kernel
    # will issue LE Create Connection when it sees an advertisement.
    def add_device(hci_index, bd_addr, addr_type, action: ACTION_ALLOWLIST)
      payload = encode_addr(bd_addr) + [addr_type, action].pack("CC")
      send_command(hci_index, MGMT_OP_ADD_DEVICE, payload)
    end

    # Read the kernel's view of an adapter's BD address. Authoritative —
    # works on systems where sysfs `/sys/class/bluetooth/hciN/address` is
    # missing (e.g. this user's kernel). Returns the address as a string
    # in MSB display form and the inferred LE address type, using the
    # top-2-bits-of-MSB rule (11 = random static, anything else = public).
    def read_info(hci_index)
      data = send_command(hci_index, MGMT_OP_READ_INFO, +"")
      return nil if data.nil? || data.bytesize < 6
      le_bytes = data.byteslice(0, 6).bytes
      msb      = le_bytes.last
      type     = ((msb >> 6) & 0b11) == 0b11 ? ADDR_LE_RANDOM : ADDR_LE_PUBLIC
      {
        bdaddr:      le_bytes.reverse.map { |b| format("%02X", b) }.join(":"),
        bdaddr_type: type
      }
    end

    def remove_device(hci_index, bd_addr, addr_type)
      payload = encode_addr(bd_addr) + [addr_type].pack("C")
      send_command(hci_index, MGMT_OP_REMOVE_DEVICE, payload)
    end

    def send_command(hci_index, opcode, payload, timeout: 5.0)
      sock = Socket.new(AF_BLUETOOTH, Socket::SOCK_RAW, BTPROTO_HCI)
      sock.bind([AF_BLUETOOTH, HCI_DEV_NONE, HCI_CHANNEL_CONTROL].pack("S!S!S!"))
      header = [opcode, hci_index, payload.bytesize].pack("S<S<S<")
      sock.send(header + payload, 0)
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
      loop do
        remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        raise Error, "MGMT response timeout" if remaining <= 0
        readable, = IO.select([sock], nil, nil, remaining)
        raise Error, "MGMT response timeout" unless readable
        buf = sock.recv(1024, 0)
        next if buf.bytesize < 6
        ev_opcode, _ev_index, ev_len = buf.unpack("S<S<S<")
        ev_payload = buf.byteslice(6, ev_len) || +""
        case ev_opcode
        when MGMT_EV_CMD_COMPLETE
          cmd_opcode = ev_payload.unpack1("S<")
          status     = ev_payload.bytes[2] || 0xff
          next unless cmd_opcode == opcode
          raise Error, "MGMT 0x#{format('%04x', opcode)} status=0x#{format('%02x', status)}" unless status.zero?
          return ev_payload.byteslice(3..) || +""
        when MGMT_EV_CMD_STATUS
          cmd_opcode = ev_payload.unpack1("S<")
          status     = ev_payload.bytes[2] || 0xff
          next unless cmd_opcode == opcode
          raise Error, "MGMT 0x#{format('%04x', opcode)} status=0x#{format('%02x', status)}"
        end
      end
    rescue Errno::EPERM, Errno::EACCES => e
      raise Error, "MGMT requires CAP_NET_ADMIN (#{e.class}: #{e.message})"
    ensure
      sock&.close
    end

    def encode_addr(addr)
      bytes = addr.is_a?(String) ? L2cap.parse_bd_addr(addr) : addr.dup
      raise ArgumentError, "BD address must be 6 bytes" unless bytes.length == 6
      bytes.pack("C6")
    end
    private_class_method :encode_addr
  end
end
