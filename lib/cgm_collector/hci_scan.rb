# frozen_string_literal: true

require "socket"
require "stringio"

# BLE scanner over raw HCI sockets on Linux + BlueZ. SPEC §5, §6, §7.
#
# Uses `AF_BLUETOOTH` + `BTPROTO_HCI` + `HCI_CHANNEL_RAW` directly from
# Ruby's stdlib `Socket` (no external BLE client gems, per SPEC §4).
#
# Opening a raw HCI socket requires `CAP_NET_RAW` + `CAP_NET_ADMIN`, so the
# Scanner must run under sudo, or the launcher must hold those capabilities.
module CgmCollector
  module HciScan
    AF_BLUETOOTH       = 31
    BTPROTO_HCI        = 1
    SOL_HCI            = 0
    HCI_FILTER         = 2
    HCI_CHANNEL_RAW    = 0
    HCI_CHANNEL_USER   = 1
    HCI_DEV_NONE       = 0xffff

    HCI_COMMAND_PKT = 0x01
    HCI_EVENT_PKT   = 0x04

    EVT_CMD_COMPLETE = 0x0e
    EVT_CMD_STATUS   = 0x0f
    EVT_LE_META      = 0x3e

    SUBEVT_LE_ADVERTISING_REPORT = 0x02

    OGF_LE                     = 0x08
    OCF_LE_SET_SCAN_PARAMETERS = 0x000b
    OCF_LE_SET_SCAN_ENABLE     = 0x000c
    OCF_LE_CREATE_CONNECTION   = 0x000d

    SUBEVT_LE_CONNECTION_COMPLETE          = 0x01
    SUBEVT_LE_ENHANCED_CONNECTION_COMPLETE = 0x0a

    EVT_COMMAND_STATUS = 0x0f

    SCAN_TYPE_PASSIVE = 0x00
    SCAN_TYPE_ACTIVE  = 0x01

    ADDR_TYPE_PUBLIC = 0x00
    ADDR_TYPE_RANDOM = 0x01

    CT5_SERVICE_UUID = "00001000-1212-efde-1523-785feabcd123"

    class PermissionDenied < StandardError; end
    class HciError < StandardError; end

    module_function

    # SPEC §5.2 — expected BLE advertising name = "Anytime" + sensor_code[2..].
    def expected_name(sensor_code)
      unless sensor_code.is_a?(String) && sensor_code.length >= 3
        raise ArgumentError, "sensor_code must be a string of at least 3 characters"
      end
      "Anytime#{sensor_code[2..]}"
    end

    def sockaddr_hci(dev, channel = HCI_CHANNEL_RAW)
      [AF_BLUETOOTH, dev, channel].pack("S!S!S!")
    end

    def build_hci_command(ogf, ocf, params = [])
      opcode = ((ogf & 0x3f) << 10) | (ocf & 0x3ff)
      ([HCI_COMMAND_PKT, opcode & 0xff, (opcode >> 8) & 0xff, params.length & 0xff] + params).pack("C*")
    end

    def le_set_scan_parameters_cmd(scan_type:, interval_ms:, window_ms:,
                                   own_addr_type: ADDR_TYPE_PUBLIC, filter_policy: 0)
      interval_units = (interval_ms / 0.625).to_i
      window_units   = (window_ms   / 0.625).to_i
      params = [
        scan_type,
        interval_units & 0xff, (interval_units >> 8) & 0xff,
        window_units   & 0xff, (window_units   >> 8) & 0xff,
        own_addr_type,
        filter_policy
      ]
      build_hci_command(OGF_LE, OCF_LE_SET_SCAN_PARAMETERS, params)
    end

    def le_set_scan_enable_cmd(enable:, filter_duplicates: 0)
      build_hci_command(OGF_LE, OCF_LE_SET_SCAN_ENABLE, [enable ? 1 : 0, filter_duplicates])
    end

    # LE Create Connection HCI command parameters. Conversion factors:
    #   scan interval/window:    0.625 ms units
    #   connection interval:     1.25  ms units
    #   supervision timeout:     10    ms units
    def le_create_connection_cmd(peer_bdaddr_le:, peer_bdaddr_type:, own_bdaddr_type: ADDR_TYPE_PUBLIC,
                                 scan_interval_ms: 60, scan_window_ms: 60,
                                 conn_interval_min_ms: 30.0, conn_interval_max_ms: 50.0,
                                 conn_latency: 0, supervision_timeout_ms: 6000,
                                 min_ce_length: 0, max_ce_length: 0)
      raise ArgumentError, "peer_bdaddr_le must be 6 bytes" unless peer_bdaddr_le.length == 6
      si  = (scan_interval_ms / 0.625).to_i
      sw  = (scan_window_ms   / 0.625).to_i
      cim = (conn_interval_min_ms / 1.25).to_i
      cax = (conn_interval_max_ms / 1.25).to_i
      sto = (supervision_timeout_ms / 10).to_i
      params = [
        si  & 0xff, (si  >> 8) & 0xff,
        sw  & 0xff, (sw  >> 8) & 0xff,
        0x00,                          # Initiator filter policy: peer addr explicit
        peer_bdaddr_type & 0xff,
        *peer_bdaddr_le,
        own_bdaddr_type & 0xff,
        cim & 0xff, (cim >> 8) & 0xff,
        cax & 0xff, (cax >> 8) & 0xff,
        conn_latency & 0xff, (conn_latency >> 8) & 0xff,
        sto & 0xff, (sto >> 8) & 0xff,
        min_ce_length & 0xff, (min_ce_length >> 8) & 0xff,
        max_ce_length & 0xff, (max_ce_length >> 8) & 0xff
      ]
      build_hci_command(OGF_LE, OCF_LE_CREATE_CONNECTION, params)
    end

    # Issue LE Create Connection HCI command via a raw HCI socket and wait
    # for the resulting LE Connection Complete (or Enhanced) meta-event.
    # Modern Linux kernels don't auto-issue this from L2CAP socket connect(),
    # so we drive the link creation ourselves (mirroring what bluetoothd does).
    #
    # IMPORTANT: closing the returned raw HCI socket causes the kernel to
    # orphan-disconnect the alien connection after ~5–15 s. The caller MUST
    # keep `:socket` open for as long as the L2CAP session is in use, and
    # close it last during teardown.
    #
    # Returns { handle: u16, subevent: symbol, socket: Socket }.
    def le_create_connection(hci_dev:, peer_bdaddr:, peer_bdaddr_type:,
                             own_bdaddr_type: ADDR_TYPE_PUBLIC, timeout: 15.0)
      socket = Socket.new(AF_BLUETOOTH, Socket::SOCK_RAW, BTPROTO_HCI)
      accept_all = [0xffffffff, 0xffffffff, 0xffffffff, 0x0000, 0x0000].pack("L<L<L<S<S<")
      socket.setsockopt(SOL_HCI, HCI_FILTER, accept_all)
      socket.bind(sockaddr_hci(hci_dev, HCI_CHANNEL_RAW))

      peer_le = peer_bdaddr.split(":").reverse.map { |h| Integer(h, 16) & 0xff }
      cmd = le_create_connection_cmd(
        peer_bdaddr_le:   peer_le,
        peer_bdaddr_type: peer_bdaddr_type,
        own_bdaddr_type:  own_bdaddr_type
      )
      socket.send(cmd, 0)

      expected_opcode = ((OGF_LE & 0x3f) << 10) | (OCF_LE_CREATE_CONNECTION & 0x3ff)
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
      loop do
        remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        if remaining <= 0
          socket.close
          raise HciError, "LE Create Connection timed out after #{timeout}s"
        end
        readable, = IO.select([socket], nil, nil, remaining)
        unless readable
          socket.close
          raise HciError, "LE Create Connection timed out"
        end
        buf = socket.recv(1024, 0)
        bytes = buf.bytes
        next unless bytes[0] == HCI_EVENT_PKT

        evt_code = bytes[1]
        case evt_code
        when EVT_COMMAND_STATUS
          status = bytes[3]
          op     = bytes[5] | (bytes[6] << 8)
          if op == expected_opcode && status != 0
            socket.close
            raise HciError, "LE Create Connection Command Status 0x#{format('%02x', status)}"
          end
        when EVT_LE_META
          subevent = bytes[3]
          case subevent
          when SUBEVT_LE_CONNECTION_COMPLETE, SUBEVT_LE_ENHANCED_CONNECTION_COMPLETE
            status = bytes[4]
            if status != 0
              socket.close
              raise HciError, "LE #{subevent == SUBEVT_LE_CONNECTION_COMPLETE ? '' : 'Enhanced '}Connection Complete status 0x#{format('%02x', status)}"
            end
            handle = bytes[5] | ((bytes[6] & 0x0f) << 8)
            return {
              handle:   handle,
              subevent: subevent == SUBEVT_LE_CONNECTION_COMPLETE ? :connection_complete : :enhanced_connection_complete,
              socket:   socket
            }
          end
        end
      end
    end

    # BD_ADDR on the wire is little-endian (LSB first); display is MSB first.
    def format_bd_addr(le_bytes)
      raise ArgumentError, "BD_ADDR must be 6 bytes" unless le_bytes.length == 6
      le_bytes.reverse.map { |b| format("%02X", b) }.join(":")
    end

    # 16 LE bytes → canonical 8-4-4-4-12 hex string.
    def uuid128_from_le(le_bytes)
      raise ArgumentError, "128-bit UUID must be 16 bytes" unless le_bytes.length == 16
      hex = le_bytes.reverse.map { |b| format("%02x", b) }.join
      [hex[0, 8], hex[8, 4], hex[12, 4], hex[16, 4], hex[20, 12]].join("-")
    end

    # AD data — sequence of (length, type, data...) per Core BT Vol 3 Part C §11.
    def parse_ad_data(bytes)
      result = { service_uuids: [], manufacturer_data: [], service_data: [], raw_ad: [] }
      i = 0
      while i < bytes.length
        len = bytes[i]
        break if len.nil? || len.zero?
        break if (i + len) >= bytes.length + 1
        ad_type = bytes[i + 1]
        data    = bytes[(i + 2), len - 1] || []
        result[:raw_ad] << { type: ad_type, data: data }
        case ad_type
        when 0x08, 0x09
          result[:name] = data.pack("C*").force_encoding("UTF-8")
        when 0x02, 0x03
          data.each_slice(2) { |u16| result[:service_uuids] << format("%04x", (u16[1] << 8) | u16[0]) if u16.length == 2 }
        when 0x06, 0x07
          data.each_slice(16) { |u128| result[:service_uuids] << uuid128_from_le(u128) if u128.length == 16 }
        when 0xff
          result[:manufacturer_data] << data
        when 0x16, 0x20, 0x21
          result[:service_data] << data
        end
        i += len + 1
      end
      result
    end

    # Parse LE Advertising Report subevent payload (after the LE Meta event
    # header byte and subevent code). Core BT Spec Vol 4 Part E §7.7.65.2.
    def parse_advertising_report(payload)
      io = StringIO.new(payload)
      num_reports = io.read(1)&.bytes&.first || 0
      reports = []
      num_reports.times do
        et   = io.read(1).bytes.first
        at   = io.read(1).bytes.first
        addr = io.read(6).bytes
        dlen = io.read(1).bytes.first
        data = io.read(dlen).bytes
        rssi = io.read(1).unpack1("c")
        reports << {
          event_type:   et,
          address_type: at,
          address:      format_bd_addr(addr),
          rssi:         rssi,
          ad:           parse_ad_data(data)
        }
      end
      reports
    end

    # SPEC §5.2 match priority. Returns matched rule symbol or nil.
    def match(report, sensor_code: nil, address: nil)
      name  = report.dig(:ad, :name)
      uuids = (report.dig(:ad, :service_uuids) || []).map(&:downcase)
      return :exact_name   if sensor_code && name == expected_name(sensor_code)
      return :name_prefix  if name&.start_with?("Anytime")
      return :service_uuid if uuids.include?(CT5_SERVICE_UUID.downcase)
      return :address      if address && report[:address].to_s.casecmp?(address)
      nil
    end

    # Convenience wrapper: open scanner, scan, yield matched + unmatched reports.
    # Caller decides what to do with each. The block is invoked as
    # `block.call(report, match_symbol_or_nil)`.
    def scan(hci_dev: 1, timeout: 10, sensor_code: nil, address: nil,
             active: false, interval_ms: 10, window_ms: 10)
      scanner = Scanner.new(hci_dev: hci_dev).open
      begin
        scanner.start_scan(active: active, interval_ms: interval_ms, window_ms: window_ms)
        scanner.each_report(timeout: timeout) do |report|
          yield report, match(report, sensor_code: sensor_code, address: address)
        end
      ensure
        begin
          scanner.stop_scan
        rescue StandardError
          # best-effort cleanup; the kernel will tear down on close anyway
        end
        scanner.close
      end
    end

    class Scanner
      attr_reader :hci_dev

      def initialize(hci_dev: 1, channel: HCI_CHANNEL_RAW)
        @hci_dev = hci_dev
        @channel = channel
        @socket  = nil
      end

      def open
        @socket = Socket.new(AF_BLUETOOTH, Socket::SOCK_RAW, BTPROTO_HCI)
        # Filter MUST be set before bind. The kernel rejects HCI_FILTER updates
        # with EINVAL once the socket is bound to a specific hci device on
        # current Linux kernels. Matches bluez hcidump/hcitool ordering.
        set_event_filter_accept_all
        @socket.bind(HciScan.sockaddr_hci(@hci_dev, @channel))
        self
      rescue Errno::EPERM, Errno::EACCES => e
        @socket&.close
        @socket = nil
        raise PermissionDenied, "open hci#{@hci_dev}: #{e.class}: #{e.message} — " \
          "raw HCI sockets need CAP_NET_RAW + CAP_NET_ADMIN; run under sudo."
      end

      def close
        @socket&.close
        @socket = nil
      end

      def start_scan(active: false, interval_ms: 10, window_ms: 10)
        write(HciScan.le_set_scan_parameters_cmd(
          scan_type:   active ? SCAN_TYPE_ACTIVE : SCAN_TYPE_PASSIVE,
          interval_ms: interval_ms,
          window_ms:   window_ms
        ))
        drain_command_response
        write(HciScan.le_set_scan_enable_cmd(enable: true, filter_duplicates: 0))
        drain_command_response
      end

      def stop_scan
        return unless @socket
        write(HciScan.le_set_scan_enable_cmd(enable: false))
        drain_command_response
      end

      def each_report(timeout: nil)
        loop do
          remaining = timeout && [deadline_remaining(timeout), 0].max
          break if remaining == 0.0 && timeout
          readable, = IO.select([@socket], nil, nil, remaining)
          break unless readable
          buf = @socket.recv(1024, 0)
          decode_event_packet(buf).each { |report| yield report }
        end
      end

      def scan_once(timeout: 5)
        reports = []
        each_report(timeout: timeout) { |r| reports << r }
        reports
      end

      private

      def write(packet)
        @socket.send(packet, 0)
      end

      def drain_command_response(timeout: 1.0)
        loop do
          readable, = IO.select([@socket], nil, nil, timeout)
          raise HciError, "HCI command response timed out" unless readable
          buf = @socket.recv(1024, 0)
          bytes = buf.bytes
          next unless bytes[0] == HCI_EVENT_PKT
          evt_code = bytes[1]
          return if evt_code == EVT_CMD_COMPLETE || evt_code == EVT_CMD_STATUS
        end
      end

      def decode_event_packet(buf)
        return [] if buf.bytesize < 4
        bytes = buf.bytes
        return [] unless bytes[0] == HCI_EVENT_PKT
        return [] unless bytes[1] == EVT_LE_META
        param_len = bytes[2]
        return [] if bytes.length < 3 + param_len
        return [] unless bytes[3] == SUBEVT_LE_ADVERTISING_REPORT
        payload = bytes[4, param_len - 1].pack("C*")
        HciScan.parse_advertising_report(payload)
      end

      def set_event_filter_accept_all
        # struct hci_ufilter on Linux: u32 type_mask, u32 event_mask[2], u16 opcode.
        # Trailing padding aligns the struct to 4 bytes, so sizeof = 16 not 14.
        # Newer kernels' bt_copy_from_sockptr rejects short optvals with EINVAL.
        accept_all = [0xffffffff, 0xffffffff, 0xffffffff, 0x0000, 0x0000].pack("L<L<L<S<S<")
        @socket.setsockopt(SOL_HCI, HCI_FILTER, accept_all)
      end

      def deadline_remaining(timeout)
        @deadline ||= Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
        @deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      end
    end
  end
end
