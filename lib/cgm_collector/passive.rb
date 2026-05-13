# frozen_string_literal: true

require_relative "hci_scan"
require_relative "l2cap_att"
require_relative "gatt"
require_relative "ct5_protocol"
require_relative "ct5_codec"
require_relative "log"
require_relative "store"

# Passive collector — scanner → L2CAP ATT bearer → GATT discovery →
# CCCD enable → notification listener → CT5 frame classifier + decoder.
# All raw notifications are logged before any decode is attempted, per
# SPEC §16.4 ("preserve raw frames even when decoding succeeds").
#
# This class is hardware-touching for `run`, but its frame-processing core
# (`process_ct5_frame`) is pure and unit-tested.
module CgmCollector
  class Passive
    CT5_SVC_UUID    = "00001000-1212-efde-1523-785feabcd123"
    CT5_NOTIFY_UUID = "00001001-1212-efde-1523-785feabcd123"
    CT5_WRITE_UUID  = "00001002-1212-efde-1523-785feabcd123"

    class NotFound       < StandardError; end
    class SetupError     < StandardError; end

    attr_reader :store, :logger

    def initialize(hci_dev: 1, sensor_code: nil, address: nil,
                   logger: Logger.new, store: nil,
                   client_mtu: 247)
      @hci_dev     = hci_dev
      @sensor_code = sensor_code
      @address     = address
      @logger      = logger
      @store       = store || Store.new(logger: logger)
      @client_mtu  = client_mtu
      @bearer      = nil
      @gatt        = nil
      @notify_handle = nil
      @write_handle  = nil
      @cccd_handle   = nil
    end

    def run(scan_timeout: 30, listen_timeout: nil)
      @store.transition_to(:SCANNING)
      report = scan_for_target(timeout: scan_timeout)
      if report.nil?
        @logger.emit(event: "scan_timeout", scan_timeout: scan_timeout)
        @store.transition_to(:ERROR)
        return
      end
      @store.transition_to(:FOUND_SENSOR)
      @logger.emit(
        event:        "target_found",
        address:      report[:address],
        address_type: report[:address_type],
        rssi:         report[:rssi],
        name:         report.dig(:ad, :name)
      )

      @store.transition_to(:CONNECTING)
      connect(report)
      @store.transition_to(:ATT_CONNECTED)

      @store.transition_to(:GATT_DISCOVERING)
      discover_and_subscribe
      @store.transition_to(:SUBSCRIBED)

      @store.transition_to(:SESSION_UNKNOWN)
      listen(timeout: listen_timeout)
    ensure
      @bearer&.close
      # Keep raw HCI socket open until L2CAP is fully torn down, then close.
      # The kernel watches socket lifecycle and will orphan-disconnect the
      # alien LE link otherwise.
      @le_create_socket&.close
      if @added_address
        begin
          Mgmt.remove_device(@hci_dev, @added_address, @added_address_type)
          @logger.emit(event: "mgmt_remove_device", address: @added_address)
        rescue Mgmt::Error
          # best-effort cleanup
        end
      end
    end

    def scan_for_target(timeout:)
      # Active scan elicits Scan Responses, which is where the Yuwell sensor
      # carries its name (the ADV packet only carries the DFU service UUID).
      # SPEC §17 "passive" mode means no CT5 protocol writes; BLE-spec SCAN_REQ
      # is not a protocol write and is needed for name-based matching.
      found = nil
      catch(:found) do
        HciScan.scan(
          hci_dev:     @hci_dev,
          timeout:     timeout,
          sensor_code: @sensor_code,
          address:     @address,
          active:      true
        ) do |report, match|
          next if match.nil?
          found = report
          throw :found
        end
      end
      found
    end

    def connect(report)
      peer_type = report[:address_type] == 0 ? L2cap::BDADDR_LE_PUBLIC : L2cap::BDADDR_LE_RANDOM

      local_bdaddr_str, local_bdaddr_type = read_adapter_address(@hci_dev)
      own_hci_type = local_bdaddr_type == L2cap::BDADDR_LE_RANDOM ?
                       HciScan::ADDR_TYPE_RANDOM : HciScan::ADDR_TYPE_PUBLIC

      # Try to issue LE Create Connection ourselves. Modern Linux kernels
      # don't auto-issue it from L2CAP socket connect(). We keep the raw
      # HCI socket alive for the whole L2CAP session — closing it triggers
      # an orphan-disconnect of the alien connection ~5–15 s later.
      begin
        result = HciScan.le_create_connection(
          hci_dev:          @hci_dev,
          peer_bdaddr:      report[:address],
          peer_bdaddr_type: report[:address_type],
          own_bdaddr_type:  own_hci_type
        )
        @le_create_socket = result[:socket]
        @logger.emit(
          event:    "le_connection_complete",
          handle:   format("0x%04x", result[:handle]),
          subevent: result[:subevent]
        )
      rescue HciScan::HciError => e
        @logger.emit(event: "le_create_connection_warn", reason: e.message)
      end

      @bearer = L2cap::AttBearer.new
      @bearer.connect(
        peer_bdaddr:       report[:address],
        peer_bdaddr_type:  peer_type,
        local_bdaddr:      local_bdaddr_str || L2cap::BDADDR_ANY_BYTES,
        local_bdaddr_type: local_bdaddr_type || L2cap::BDADDR_LE_RANDOM
      )
      @logger.emit(
        event:          "att_connected",
        address:        report[:address],
        local_adapter:  "hci#{@hci_dev}",
        local_bdaddr:   local_bdaddr_str
      )
    end

    # Returns [bd_addr_str, bdaddr_type] for hciN. Tries sysfs first; if that
    # path doesn't exist on this kernel, falls back to MGMT_OP_READ_INFO which
    # is authoritative. LE address type is inferred from the top 2 bits of the
    # MSB (11 = random static, else public).
    def read_adapter_address(hci_index)
      path = "/sys/class/bluetooth/hci#{hci_index}/address"
      if File.readable?(path)
        addr = File.read(path).strip
        top  = Integer(addr.split(":").first, 16)
        type = ((top >> 6) & 0b11) == 0b11 ? L2cap::BDADDR_LE_RANDOM : L2cap::BDADDR_LE_PUBLIC
        return [addr, type]
      end

      begin
        info = Mgmt.read_info(hci_index)
        return [info[:bdaddr], info[:bdaddr_type]] if info
      rescue Mgmt::Error => e
        @logger&.emit(event: "read_info_failed", hci: "hci#{hci_index}", reason: e.message)
      end

      [nil, nil]
    rescue StandardError
      [nil, nil]
    end

    def discover_and_subscribe
      @gatt = Gatt::Client.new(@bearer)
      mtu = @gatt.exchange_mtu(client_mtu: @client_mtu)
      @logger.emit(event: "mtu", value: mtu)

      services = @gatt.discover_primary_services
      services.each do |svc|
        @logger.emit(event: "service", handle: svc.handle, end_handle: svc.end_handle, uuid: svc.uuid.to_s)
      end

      ct5 = services.find { |s| s.uuid.to_s.downcase == CT5_SVC_UUID }
      raise NotFound, "CT5 service #{CT5_SVC_UUID} not found on peer" if ct5.nil?

      chars = @gatt.discover_characteristics(ct5)
      chars.each do |c|
        @logger.emit(
          event:        "characteristic",
          handle:       c.handle,
          end_handle:   c.end_handle,
          value_handle: c.value_handle,
          properties:   format("0x%02x", c.properties),
          uuid:         c.uuid.to_s
        )
      end

      notify_char = chars.find { |c| c.uuid.to_s.downcase == CT5_NOTIFY_UUID }
      write_char  = chars.find { |c| c.uuid.to_s.downcase == CT5_WRITE_UUID }
      raise NotFound, "CT5 notify characteristic #{CT5_NOTIFY_UUID} not found" if notify_char.nil?
      raise NotFound, "CT5 write characteristic #{CT5_WRITE_UUID} not found"   if write_char.nil?

      @notify_handle = notify_char.value_handle
      @write_handle  = write_char.value_handle
      @store.transition_to(:GATT_READY)

      cccd = @gatt.find_cccd(notify_char)
      raise NotFound, "CCCD (0x2902) not found for notify characteristic" if cccd.nil?
      @cccd_handle = cccd.handle
      @logger.emit(event: "descriptor", handle: cccd.handle, uuid: cccd.uuid.to_s)

      @store.transition_to(:SUBSCRIBING)
      @gatt.enable_notifications(cccd.handle)
      @logger.emit(event: "cccd_enable", handle: format("0x%04x", cccd.handle))
    end

    def listen(timeout: nil)
      @gatt.listen_for_notifications(timeout: timeout) do |record|
        if record[:unexpected]
          @logger.emit(event: "unexpected_pdu", hex: hex(record[:unexpected]))
          next
        end
        kind = record[:opcode] == Att::OP_HANDLE_VALUE_NOTIF ? "raw_notify" : "raw_indicate"
        @logger.emit(
          event:  kind,
          handle: format("0x%04x", record[:handle]),
          hex:    hex(record[:value])
        )
        process_ct5_frame(record[:value])
      end
      @logger.emit(event: "listen_ended")
    end

    # Classify, validate, and (when possible) decode a CT5 frame received as
    # a notification value. Pure: no socket I/O, fully unit-testable.
    def process_ct5_frame(frame_bytes)
      kind = CT5::Protocol.classify_inbound(frame_bytes)
      wire_checksum_ok = CT5::Protocol.checksum_ok?(frame_bytes)
      @logger.emit(
        event:           "frame_classified",
        kind:            kind,
        checksum_ok:     wire_checksum_ok,
        hex:             hex(frame_bytes)
      )
      return unless wire_checksum_ok

      case kind
      when :pushed_live_glucose, :fast_pull_data
        try_decode_glucose(frame_bytes)
      end
    end

    private

    def try_decode_glucose(frame_bytes)
      cipher = @store.session_cipher
      if cipher.nil?
        @logger.emit(
          event:  "undecoded",
          reason: "session_cipher unavailable",
          hex:    hex(frame_bytes)
        )
        return
      end

      if frame_bytes.length < 5
        @logger.emit(event: "undecoded", reason: "frame too short", hex: hex(frame_bytes))
        return
      end

      # SPEC §12.1: only frame[3..n-2] is obfuscated. Apply forward transform
      # to recover the logical payload, then rebuild the 15-byte logical frame.
      payload_region = frame_bytes[3..-2]
      decoded_payload = CT5::Codec.forward(payload_region, cipher)
      logical = frame_bytes[0..2] + decoded_payload + [frame_bytes[-1]]

      unless logical.length == 15
        @logger.emit(
          event:  "undecoded",
          reason: "logical frame length #{logical.length} != 15",
          hex:    hex(frame_bytes)
        )
        return
      end

      parsed = CT5::Codec.parse_current_glucose(logical)
      @store.record_glucose(parsed)

      # Wire-level checksum was already verified in `process_ct5_frame` before
      # we got here, so `parsed[:checksum_ok]` (the logical-frame checksum) is
      # informational only — see SPEC §12.1's "verify/recompute as appropriate".
      # It will normally read false because the byte at logical[14] is the
      # wire checksum, not a re-derived logical checksum.
      validity =
        if !CT5::Codec.plausible_glucose_mgdl?(parsed[:glucose_mgdl]) then "error"
        elsif parsed[:status_code] != 0                                then "sensor_error"
        else                                                                "current"
        end

      @logger.emit(
        event:                "glucose",
        glucose_id:           parsed[:glucose_id],
        glucose_mgdl:         parsed[:glucose_mgdl],
        glucose_mmol_l:       parsed[:glucose_mmol_l],
        trend_code:           parsed[:trend_code],
        trend_text:           parsed[:trend_text],
        status_code:          parsed[:status_code],
        status_text:          parsed[:status_text],
        ib:                   parsed[:ib],
        iw:                   parsed[:iw],
        temperature_c:        parsed[:temperature_c],
        logical_checksum_ok:  parsed[:checksum_ok],
        wire_checksum_ok:     true,
        raw_frame_hex:        hex(frame_bytes),
        validity:             validity
      )
    end

    def hex(bytes)
      bytes.map { |b| format("%02x", b) }.join
    end
  end
end
