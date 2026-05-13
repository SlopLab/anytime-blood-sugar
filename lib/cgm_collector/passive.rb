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
                   client_mtu: 247,
                   send_check_id: false,
                   random_b: [0x00, 0x08, 0x08, 0x00],
                   bootstrap: false,
                   raw_udi: nil,
                   session_state: nil,
                   send_check: false,
                   experimental_complete_activation: nil)
      @hci_dev        = hci_dev
      @sensor_code    = sensor_code
      @address        = address
      @logger         = logger
      @store          = store || Store.new(logger: logger)
      @client_mtu     = client_mtu
      @send_check_id  = send_check_id
      @random_b       = random_b
      @bootstrap      = bootstrap
      @raw_udi        = raw_udi
      @session_state  = session_state
      @send_check     = send_check
      @experimental_complete_activation = experimental_complete_activation
      @bearer         = nil
      @gatt           = nil
      @notify_handle  = nil
      @write_handle   = nil
      @cccd_handle    = nil
      @target_address = nil
      @target_name    = nil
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
      @target_address = report[:address]
      @target_name    = report.dig(:ad, :name)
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

      # Resume mode: if we already have a saved cipher from a prior session
      # and no fresh bootstrap is requested, attach to the existing bound
      # session without re-issuing INIT (which would reset sensor warmup).
      if @store.session_cipher.nil? && @session_state&.cipher
        @store.session_cipher = @session_state.cipher
        @logger.emit(
          event:           "cipher_loaded_from_state",
          cipher:          format("0x%02x", @session_state.cipher),
          source_state:    @session_state.path,
          source_auth_id:  @session_state["auth_id"]
        )
      end

      send_check_id_handshake if @send_check_id
      run_partial_bootstrap if @bootstrap
    end

    # First-bind activation (partial). HACS reference: version → set_date →
    # set_id (derives cipher from response) → query_ssn (decrypted with the
    # derived cipher and logged for inspection). Stops before the
    # set_parameters step, which requires K/R calibration values we don't
    # have. The decrypted QUERY_SSN payload may surface those values.
    def run_partial_bootstrap
      session = CT5::Protocol.derive_session_material(
        sensor_code: @sensor_code,
        address:     @target_address,
        name:        @target_name,
        raw_udi:     @raw_udi
      )
      @logger.emit(
        event:                 "bootstrap_session_material",
        seed:                  session[:seed],
        sha1:                  session[:sha1_hex],
        device_communicate_id: session[:device_communicate_id],
        auth_id:               session[:auth_id],
        random_a:              session[:random_a],
        random_b:              session[:random_b]
      )
      @session_state&.update(
        sensor_code:           @sensor_code,
        peer_bdaddr:           @target_address,
        peer_name:             @target_name,
        raw_udi:               @raw_udi,
        seed:                  session[:seed],
        sha1_hex:              session[:sha1_hex],
        device_communicate_id: session[:device_communicate_id],
        auth_id:               session[:auth_id],
        random_a:              session[:random_a],
        random_b:              session[:random_b]
      )

      # Step 1 — Transmitter Version (no checksum byte).
      send_and_await(CT5::Protocol.build_version_request, 0x01, label: "version")

      # Step 2 — Set Date (current time).
      send_and_await(CT5::Protocol.build_set_date_request, 0x03, label: "set_date")

      # Step 3 — Set ID (sends random_b + convolution; response carries cipher seed).
      set_id_resp = send_and_await(
        CT5::Protocol.build_set_id_request(session[:random_a], session[:random_b]),
        0x30,
        label: "set_id"
      )
      @session_state&.update(set_id_response_hex: set_id_resp[:value].map { |b| format("%02x", b) }.join)
      cipher = CT5::Protocol.derive_cipher_from_set_id_response(set_id_resp[:value], session[:random_a])
      if cipher.nil?
        @logger.emit(event: "bootstrap_cipher_derivation_failed",
                     reason: "0x30 response too short or checksum invalid")
      else
        @store.session_cipher = cipher
        @logger.emit(event: "bootstrap_cipher_derived", cipher: format("0x%02x", cipher))
        @session_state&.update(cipher: cipher, sensor_bound_to_us: true)
      end

      # Step 4 — Query SSN; decrypt with cipher and log everything.
      ssn_resp = send_and_await(CT5::Protocol::QUERY_SSN_REQUEST, 0x3f, label: "query_ssn")
      @session_state&.update(query_ssn_response_hex: ssn_resp[:value].map { |b| format("%02x", b) }.join)
      if cipher
        encrypted_payload = ssn_resp[:value][1..] || []
        decrypted = CT5::Codec.forward(encrypted_payload, cipher)
        ascii = decrypted.pack("C*").force_encoding("UTF-8")
        plaintext_hex   = decrypted.map { |b| format("%02x", b) }.join
        plaintext_ascii = ascii.scrub("?")
        @logger.emit(
          event:           "query_ssn_decrypted",
          cipher:          format("0x%02x", cipher),
          ciphertext_hex:  encrypted_payload.map { |b| format("%02x", b) }.join,
          plaintext_hex:   plaintext_hex,
          plaintext_ascii: plaintext_ascii
        )
        @session_state&.update(
          query_ssn_plaintext_hex:   plaintext_hex,
          query_ssn_plaintext_ascii: plaintext_ascii
        )
      end

      # Optional Step 5 — diagnostic CHECK (0x05). HACS defines a parser but
      # never sends this in its bootstrap path; we send it to probe whether
      # the three response fields (field_a/b/c) look like the K/R calibration
      # constants the user can't find on the packaging. Logs both plaintext
      # and cipher-decoded interpretations so the data picks itself.
      send_check_probe(cipher) if @send_check

      # Optional experimental Steps 6/7/8 — SPEC §9.5 EXPERIMENTAL. Only fires
      # when the user supplies explicit K/R via --experimental-complete-activation.
      run_experimental_complete_activation(cipher, session[:auth_id]) if @experimental_complete_activation
    rescue StandardError => e
      @logger.emit(event: "bootstrap_failed", reason: "#{e.class}: #{e.message}")
    end

    # Sends SET_PARAMETERS → INIT → LOW_POWER to complete first-bind activation
    # and unblock live glucose streaming. Each step's response is parsed and
    # persisted to the state file. Bails on first failure rather than ploughing
    # ahead with a half-configured sensor.
    def run_experimental_complete_activation(cipher, auth_id)
      if cipher.nil?
        @logger.emit(event: "experimental_skipped", reason: "no cipher available")
        return
      end
      k = @experimental_complete_activation[:k]
      r = @experimental_complete_activation[:r]
      @logger.emit(
        event:   "experimental_complete_activation_begin",
        k:       k,
        r:       r,
        auth_id: auth_id,
        cipher:  format("0x%02x", cipher)
      )

      # Step 6: SET_PARAMETERS.
      set_params_req = CT5::Protocol.experimental_build_set_parameters_request(
        k: k, r: r, cipher: cipher, auth_id: auth_id
      )
      set_params_resp = send_and_await(set_params_req, 0x38, label: "set_parameters")
      parsed = CT5::Protocol.parse_set_parameters_response(set_params_resp[:value], cipher)
      @logger.emit(
        event:                "set_parameters_response",
        raw_hex:              set_params_resp[:value].map { |b| format("%02x", b) }.join,
        parsed:               parsed
      )
      @session_state&.update(
        set_parameters_request_k:        k,
        set_parameters_request_r:        r,
        set_parameters_response_hex:     set_params_resp[:value].map { |b| format("%02x", b) }.join,
        set_parameters_response_parsed:  parsed
      )
      if parsed.nil?
        @logger.emit(event: "experimental_halted", reason: "set_parameters response malformed")
        return
      end

      # Step 7: INIT.
      init_resp = send_and_await(CT5::Protocol.build_init_request, 0x06, label: "init")
      @session_state&.update(
        init_response_hex: init_resp[:value].map { |b| format("%02x", b) }.join
      )

      # Step 8: LOW_POWER. After this the sensor should begin pushing live
      # glucose every ~3 min via 0x07 frames on the notify characteristic.
      lp_resp = send_and_await(CT5::Protocol.build_low_power_request, 0x0f, label: "low_power")
      @session_state&.update(
        low_power_response_hex:           lp_resp[:value].map { |b| format("%02x", b) }.join,
        experimental_activation_complete: true
      )
      @logger.emit(event: "experimental_complete_activation_done")
    end

    def send_check_probe(cipher)
      check_resp = send_and_await(CT5::Protocol::CHECK_REQUEST, 0x05, label: "check")
      frame = check_resp[:value]
      frame_hex = frame.map { |b| format("%02x", b) }.join

      plaintext = CT5::Protocol.parse_check_response(frame)

      decoded_fields = nil
      if cipher && frame.length >= 5
        decoded_middle = CT5::Codec.forward(frame[3..-2], cipher)
        rebuilt = frame[0..2] + decoded_middle + [frame[-1]]
        decoded_fields = CT5::Protocol.parse_check_response(rebuilt)
        decoded_fields = decoded_fields&.merge(rebuilt_hex: rebuilt.map { |b| format("%02x", b) }.join)
      end

      @logger.emit(
        event:                "check_response",
        raw_frame_hex:        frame_hex,
        plaintext_parse:      plaintext && plaintext.reject { |k, _| k == :raw },
        cipher_decoded_parse: decoded_fields && decoded_fields.reject { |k, _| k == :raw },
        cipher_used:          cipher && format("0x%02x", cipher)
      )

      @session_state&.update(
        check_response_hex:           frame_hex,
        check_plaintext_field_a:      plaintext&.dig(:field_a),
        check_plaintext_field_b:      plaintext&.dig(:field_b),
        check_plaintext_field_c:      plaintext&.dig(:field_c),
        check_cipher_decoded_field_a: decoded_fields&.dig(:field_a),
        check_cipher_decoded_field_b: decoded_fields&.dig(:field_b),
        check_cipher_decoded_field_c: decoded_fields&.dig(:field_c)
      )
    end

    def send_and_await(payload, expected_opcode, label:, timeout: 10)
      payload_bytes = payload.is_a?(String) ? payload.bytes : payload
      @gatt.write_command(@write_handle, payload_bytes)
      @logger.emit(
        event:  "ct5_request_sent",
        label:  label,
        opcode: format("0x%02x", payload_bytes.first),
        hex:    payload_bytes.map { |b| format("%02x", b) }.join
      )
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
      loop do
        remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        raise "timeout awaiting opcode 0x#{format('%02x', expected_opcode)} for #{label}" if remaining <= 0
        pdu = @bearer.recv_pdu(timeout: remaining)
        raise "link dropped awaiting #{label}" if pdu.nil?
        bytes = pdu.bytes
        next unless bytes[0] == Att::OP_HANDLE_VALUE_NOTIF || bytes[0] == Att::OP_HANDLE_VALUE_IND
        parsed = Att.parse_handle_value_notif(pdu)
        @logger.emit(
          event:    "raw_notify",
          handle:   format("0x%04x", parsed[:handle]),
          hex:      parsed[:value].map { |b| format("%02x", b) }.join
        )
        @bearer.send_pdu(Att.handle_value_confirmation) if bytes[0] == Att::OP_HANDLE_VALUE_IND
        next unless parsed[:value].first == expected_opcode
        return parsed
      end
    end

    # SPEC §9.3 — sensor stays mute on the notify char until we initiate the
    # CT5 handshake. The minimal kick is a `0x31 <random_b…>` frame written
    # to the write characteristic. The sensor's response (success or
    # not-bound failure) arrives as a notification we'll log via raw_notify.
    def send_check_id_handshake
      frame = CT5::Protocol.build_check_id(@random_b)
      @gatt.write_command(@write_handle, frame)
      @logger.emit(
        event:    "check_id_sent",
        handle:   format("0x%04x", @write_handle),
        random_b: @random_b,
        hex:      frame.map { |b| format("%02x", b) }.join
      )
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
      # to recover the logical payload, then rebuild the logical frame (15
      # bytes for the legacy 0x07 variant, 19 bytes for the 0x35 push_data
      # voltage variant).
      payload_region = frame_bytes[3..-2]
      decoded_payload = CT5::Codec.forward(payload_region, cipher)
      logical = frame_bytes[0..2] + decoded_payload + [frame_bytes[-1]]

      unless logical.length == 15 || logical.length == 19
        @logger.emit(
          event:  "undecoded",
          reason: "logical frame length #{logical.length} not in {15,19}",
          hex:    hex(frame_bytes)
        )
        return
      end

      parsed = CT5::Codec.parse_current_glucose(logical)
      @store.record_glucose(parsed)

      validity =
        if !CT5::Codec.plausible_glucose_mgdl?(parsed[:glucose_mgdl]) then "error"
        elsif parsed[:status_code] != 0                                then "sensor_error"
        else                                                                "current"
        end

      @logger.emit(
        event:                "glucose",
        variant:              parsed[:variant],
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
        be_voltage_mv:        parsed[:be_voltage_mv],
        we_voltage_mv:        parsed[:we_voltage_mv],
        re_voltage_mv:        parsed[:re_voltage_mv],
        ce_voltage_mv:        parsed[:ce_voltage_mv],
        battery_mv:           parsed[:battery_mv],
        logical_checksum_ok:  parsed[:checksum_ok],
        wire_checksum_ok:     true,
        raw_frame_hex:        hex(frame_bytes),
        validity:             validity
      )

      if @write_handle
        send_push_ack
        send_low_power_courtesy
      end
    end

    # Ack the sensor's live push so it keeps streaming. Without this, some
    # firmware variants stop after a few unacked sends. Fire-and-forget on
    # the write characteristic; the sensor's echo arrives as 0x35 0x55 0xaa
    # and is classified as :push_ack_response.
    def send_push_ack
      frame = CT5::Protocol.build_push_ack
      @gatt.write_command(@write_handle, frame)
      @logger.emit(event: "push_ack_sent", hex: hex(frame))
    end

    # Send LOW_POWER after each push, matching the reference app's per-cycle
    # protocol: push → push_ack → low_power → sensor disconnects. The Yuwell
    # CT5 expects connect-per-burst rather than stay-connected; without this
    # message the sensor times out the link after ~2 push cycles, losing the
    # third push in each ~9-minute window. With it, the sensor cleanly drops
    # us after each push and the reconnect loop picks up the next one
    # without missed samples.
    def send_low_power_courtesy
      frame = CT5::Protocol.build_low_power_request
      @gatt.write_command(@write_handle, frame)
      @logger.emit(event: "low_power_sent", hex: hex(frame))
    end

    def hex(bytes)
      bytes.map { |b| format("%02x", b) }.join
    end
  end
end
