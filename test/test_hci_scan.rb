# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)

require "minitest/autorun"
require "cgm_collector/hci_scan"

class TestHciScan < Minitest::Test
  HciScan = CgmCollector::HciScan

  # SPEC §5.2: "Anytime" + sensor_code.substring(2)
  def test_expected_name_from_sensor_code
    assert_equal "Anytime5362010815", HciScan.expected_name("B25362010815")
    assert_equal "AnytimeZ",          HciScan.expected_name("XYZ")
  end

  def test_expected_name_validates_input
    assert_raises(ArgumentError) { HciScan.expected_name(nil) }
    assert_raises(ArgumentError) { HciScan.expected_name(123) }
    assert_raises(ArgumentError) { HciScan.expected_name("AB") }
  end

  def test_build_hci_command_wire_format
    cmd = HciScan.build_hci_command(0x08, 0x000b, [0, 1, 2, 3, 4, 5, 6])
    bytes = cmd.bytes
    assert_equal HciScan::HCI_COMMAND_PKT, bytes[0]
    assert_equal 0x0b, bytes[1]  # opcode LSB
    assert_equal 0x20, bytes[2]  # opcode MSB = (0x08 << 2)
    assert_equal 7,    bytes[3]  # param length
    assert_equal [0, 1, 2, 3, 4, 5, 6], bytes[4, 7]
    assert_equal 11, cmd.bytesize
  end

  def test_build_hci_command_no_params
    cmd = HciScan.build_hci_command(0x03, 0x0003)  # HCI Reset
    bytes = cmd.bytes
    assert_equal 0x01, bytes[0]
    assert_equal 0x03, bytes[1]
    assert_equal 0x0c, bytes[2]  # 0x03 << 2 = 0x0c
    assert_equal 0,    bytes[3]
    assert_equal 4, cmd.bytesize
  end

  def test_le_set_scan_parameters_passive_10ms
    cmd = HciScan.le_set_scan_parameters_cmd(scan_type: 0, interval_ms: 10, window_ms: 10)
    bytes = cmd.bytes
    assert_equal 0x0b, bytes[1]
    assert_equal 0x20, bytes[2]
    assert_equal 7,    bytes[3]
    assert_equal 0,    bytes[4]            # passive
    # 10 ms / 0.625 = 16 = 0x0010 (LE)
    assert_equal [0x10, 0x00], bytes[5, 2]
    assert_equal [0x10, 0x00], bytes[7, 2]
    assert_equal 0, bytes[9]
    assert_equal 0, bytes[10]
  end

  def test_le_set_scan_enable_cmd
    on  = HciScan.le_set_scan_enable_cmd(enable: true)
    off = HciScan.le_set_scan_enable_cmd(enable: false)
    assert_equal 0x0c, on.bytes[1]
    assert_equal 0x20, on.bytes[2]
    assert_equal 2,    on.bytes[3]
    assert_equal 1,    on.bytes[4]
    assert_equal 0,    on.bytes[5]
    assert_equal 0, off.bytes[4]
  end

  def test_sockaddr_hci_is_6_bytes
    sa = HciScan.sockaddr_hci(1, HciScan::HCI_CHANNEL_RAW)
    assert_equal 6, sa.bytesize
    # u16 family, u16 dev, u16 channel — host order. On x86_64 = little-endian.
    assert_equal [HciScan::AF_BLUETOOTH, 1, HciScan::HCI_CHANNEL_RAW], sa.unpack("S!S!S!")
  end

  def test_format_bd_addr_reverses_byte_order
    assert_equal "FF:1A:47:64:F6:11",
      HciScan.format_bd_addr([0x11, 0xf6, 0x64, 0x47, 0x1a, 0xff])
  end

  def test_uuid128_from_le_ct5_service
    canonical = HciScan::CT5_SERVICE_UUID
    le_bytes = [canonical.delete("-")].pack("H*").bytes.reverse
    assert_equal canonical, HciScan.uuid128_from_le(le_bytes)
  end

  def test_parse_ad_data_complete_local_name
    blob = [0x08, 0x09] + "Anytime".bytes
    assert_equal "Anytime", HciScan.parse_ad_data(blob)[:name]
  end

  def test_parse_ad_data_shortened_local_name
    blob = [0x05, 0x08] + "Any".bytes
    assert_equal "Any", HciScan.parse_ad_data(blob)[:name]
  end

  def test_parse_ad_data_128bit_uuid_list
    canonical = HciScan::CT5_SERVICE_UUID
    le_bytes  = [canonical.delete("-")].pack("H*").bytes.reverse
    blob = [17, 0x07] + le_bytes
    assert_includes HciScan.parse_ad_data(blob)[:service_uuids], canonical
  end

  def test_parse_ad_data_16bit_uuid_list
    blob = [0x05, 0x03, 0x00, 0x18, 0x0a, 0x18]
    ad = HciScan.parse_ad_data(blob)
    assert_includes ad[:service_uuids], "1800"
    assert_includes ad[:service_uuids], "180a"
  end

  def test_parse_ad_data_manufacturer_specific
    blob = [0x05, 0xff, 0x59, 0x00, 0xaa, 0xbb]
    ad = HciScan.parse_ad_data(blob)
    assert_equal [[0x59, 0x00, 0xaa, 0xbb]], ad[:manufacturer_data]
  end

  def test_parse_ad_data_chained_records
    blob = [0x02, 0x01, 0x06] + [0x08, 0x09] + "Anytime".bytes
    ad = HciScan.parse_ad_data(blob)
    assert_equal "Anytime", ad[:name]
    assert_equal 2, ad[:raw_ad].length
  end

  def test_parse_ad_data_handles_zero_length_terminator
    blob = [0x05, 0x09, *"abcd".bytes, 0x00, 0xff]
    ad = HciScan.parse_ad_data(blob)
    assert_equal "abcd", ad[:name]
  end

  def test_parse_advertising_report_single_record
    addr_le = [0x11, 0xf6, 0x64, 0x47, 0x1a, 0xff]
    ad_blob = [0x08, 0x09] + "Anytime".bytes
    payload = ([1, 0, 1] + addr_le + [ad_blob.length] + ad_blob + [0xbf]).pack("C*")
    reports = HciScan.parse_advertising_report(payload)
    assert_equal 1, reports.length
    r = reports.first
    assert_equal 0, r[:event_type]
    assert_equal 1, r[:address_type]
    assert_equal "FF:1A:47:64:F6:11", r[:address]
    assert_equal "Anytime", r[:ad][:name]
    assert_equal(-65, r[:rssi])
  end

  def test_match_exact_name_beats_prefix
    r = { address: "AA:BB:CC:DD:EE:FF",
          ad: { name: "Anytime5362010815", service_uuids: [HciScan::CT5_SERVICE_UUID] } }
    assert_equal :exact_name, HciScan.match(r, sensor_code: "B25362010815")
  end

  def test_match_prefix_when_code_doesnt_match
    r = { address: "AA:BB:CC:DD:EE:FF",
          ad: { name: "Anytime9999999999" } }
    assert_equal :name_prefix, HciScan.match(r, sensor_code: "B25362010815")
    assert_equal :name_prefix, HciScan.match(r)
  end

  def test_match_service_uuid_when_name_absent
    r = { address: "AA:BB:CC:DD:EE:FF",
          ad: { service_uuids: [HciScan::CT5_SERVICE_UUID.upcase] } }
    assert_equal :service_uuid, HciScan.match(r)
  end

  def test_match_address_as_last_resort
    r = { address: "AA:BB:CC:DD:EE:FF", ad: { name: "noise" } }
    assert_equal :address, HciScan.match(r, address: "aa:bb:cc:dd:ee:ff")
  end

  def test_match_returns_nil_when_nothing_matches
    r = { address: "00:11:22:33:44:55", ad: { name: "Random", service_uuids: [] } }
    assert_nil HciScan.match(r)
    assert_nil HciScan.match(r, sensor_code: "B25362010815")
    assert_nil HciScan.match(r, address: "FF:EE:DD:CC:BB:AA")
  end
end
