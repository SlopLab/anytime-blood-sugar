# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)

require "minitest/autorun"
require "cgm_collector"

class TestAtt < Minitest::Test
  Att = CgmCollector::Att

  CT5_UUID = "00001000-1212-efde-1523-785feabcd123"

  def test_exchange_mtu_req_wire_format
    assert_equal [0x02, 0x17, 0x00].pack("C*"), Att.exchange_mtu_req(23)
    assert_equal [0x02, 0xf7, 0x00].pack("C*"), Att.exchange_mtu_req(247)
  end

  def test_exchange_mtu_req_validates_range
    assert_raises(ArgumentError) { Att.exchange_mtu_req(0x10000) }
    assert_raises(ArgumentError) { Att.exchange_mtu_req(-1) }
  end

  def test_find_information_req_wire_format
    pdu = Att.find_information_req(0x0001, 0xffff)
    assert_equal [0x04, 0x01, 0x00, 0xff, 0xff].pack("C*"), pdu
  end

  def test_read_by_type_req_with_16bit_uuid
    pdu = Att.read_by_type_req(0x0010, 0x001f, Att::UUID_CHARACTERISTIC)
    assert_equal [0x08, 0x10, 0x00, 0x1f, 0x00, 0x03, 0x28].pack("C*"), pdu
  end

  def test_read_by_group_type_req_with_16bit_uuid
    pdu = Att.read_by_group_type_req(0x0001, 0xffff, Att::UUID_PRIMARY_SERVICE)
    assert_equal [0x10, 0x01, 0x00, 0xff, 0xff, 0x00, 0x28].pack("C*"), pdu
  end

  def test_read_by_group_type_req_with_128bit_uuid
    pdu = Att.read_by_group_type_req(0x0001, 0xffff, CT5_UUID)
    bytes = pdu.bytes
    assert_equal 0x10, bytes[0]
    assert_equal [0x01, 0x00, 0xff, 0xff], bytes[1, 4]
    le_uuid = [CT5_UUID.delete("-")].pack("H*").bytes.reverse
    assert_equal le_uuid, bytes[5, 16]
    assert_equal 21, pdu.bytesize
  end

  def test_read_by_type_req_rejects_inverted_range
    assert_raises(ArgumentError) { Att.read_by_type_req(0x0010, 0x000f, 0x2803) }
  end

  def test_write_req_wire_format
    pdu = Att.write_req(0x0025, [0x01, 0x00])
    assert_equal [0x12, 0x25, 0x00, 0x01, 0x00].pack("C*"), pdu
  end

  def test_write_command_wire_format
    pdu = Att.write_command(0x002d, [0x31, 0x00, 0x08, 0x08, 0x00, 0x71])
    assert_equal [0x52, 0x2d, 0x00, 0x31, 0x00, 0x08, 0x08, 0x00, 0x71].pack("C*"), pdu
  end

  def test_write_command_validates
    assert_raises(ArgumentError) { Att.write_command(0x10000, [0]) }
    assert_raises(ArgumentError) { Att.write_command(0x0025, "not-an-array") }
  end

  def test_encode_uuid_round_trip_16bit
    encoded = Att.encode_uuid(0x2902)
    assert_equal [0x02, 0x29], encoded
    assert_equal 0x2902, Att.decode_uuid(encoded)
  end

  def test_encode_uuid_round_trip_128bit
    encoded = Att.encode_uuid(CT5_UUID)
    assert_equal 16, encoded.length
    assert_equal CT5_UUID, Att.decode_uuid(encoded)
  end

  def test_encode_uuid_rejects_bad_input
    assert_raises(ArgumentError) { Att.encode_uuid(0x10000) }
    assert_raises(ArgumentError) { Att.encode_uuid("not-a-uuid") }
    assert_raises(ArgumentError) { Att.encode_uuid(:symbol) }
  end

  def test_parse_exchange_mtu_response
    assert_equal 247, Att.parse_exchange_mtu_res([0x03, 0xf7, 0x00].pack("C*"))
    assert_nil Att.parse_exchange_mtu_res([0x01, 0x02, 0x03, 0x04, 0x05].pack("C*"))
    assert_nil Att.parse_exchange_mtu_res(nil)
  end

  def test_parse_read_by_group_res_primary_services
    # Two 16-bit primary services back-to-back.
    pdu = [
      0x11, 0x06,
      0x01, 0x00, 0x05, 0x00, 0x00, 0x18,   # 0x0001-0x0005 service 0x1800
      0x06, 0x00, 0x09, 0x00, 0x0a, 0x18    # 0x0006-0x0009 service 0x180a
    ].pack("C*")
    entries = Att.parse_read_by_group_res(pdu)
    assert_equal 2, entries.length
    assert_equal({ handle: 0x0001, end_group_handle: 0x0005, value: [0x00, 0x18] }, entries[0])
    assert_equal({ handle: 0x0006, end_group_handle: 0x0009, value: [0x0a, 0x18] }, entries[1])
    assert_equal 0x1800, Att.decode_uuid(entries[0][:value])
    assert_equal 0x180a, Att.decode_uuid(entries[1][:value])
  end

  def test_parse_read_by_group_res_with_128bit_service
    le = [CT5_UUID.delete("-")].pack("H*").bytes.reverse
    pdu = ([0x11, 20, 0x10, 0x00, 0x1f, 0x00] + le).pack("C*")
    entries = Att.parse_read_by_group_res(pdu)
    assert_equal 1, entries.length
    assert_equal CT5_UUID, Att.decode_uuid(entries.first[:value])
  end

  def test_parse_read_by_type_res
    # Characteristic declaration: handle 0x0011, properties 0x12 (read+write),
    # value_handle 0x0012, UUID 0x2a00 (Device Name).
    pdu = [0x09, 0x07, 0x11, 0x00, 0x12, 0x12, 0x00, 0x00, 0x2a].pack("C*")
    entries = Att.parse_read_by_type_res(pdu)
    assert_equal 1, entries.length
    assert_equal 0x0011, entries.first[:handle]
    assert_equal [0x12, 0x12, 0x00, 0x00, 0x2a], entries.first[:value]
  end

  def test_parse_find_info_res_16bit
    pdu = [0x05, 0x01, 0x14, 0x00, 0x02, 0x29].pack("C*")
    entries = Att.parse_find_info_res(pdu)
    assert_equal 1, entries.length
    assert_equal 0x0014, entries.first[:handle]
    assert_equal 0x2902, entries.first[:uuid]
  end

  def test_parse_find_info_res_128bit
    le = [CT5_UUID.delete("-")].pack("H*").bytes.reverse
    pdu = ([0x05, 0x02, 0x20, 0x00] + le).pack("C*")
    entries = Att.parse_find_info_res(pdu)
    assert_equal 1, entries.length
    assert_equal 0x0020, entries.first[:handle]
    assert_equal CT5_UUID, entries.first[:uuid]
  end

  def test_parse_error_res
    pdu = [0x01, 0x10, 0x21, 0x00, 0x0a].pack("C*")
    err = Att.parse_error_res(pdu)
    assert_equal Att::OP_READ_BY_GROUP_REQ, err[:request]
    assert_equal 0x0021, err[:handle]
    assert_equal Att::ERR_ATTRIBUTE_NOT_FOUND, err[:error_code]
  end

  def test_parse_handle_value_notif
    pdu = [0x1b, 0x25, 0x00, 0x07, 0x01, 0x02, 0xff].pack("C*")
    parsed = Att.parse_handle_value_notif(pdu)
    assert_equal Att::OP_HANDLE_VALUE_NOTIF, parsed[:opcode]
    assert_equal 0x0025, parsed[:handle]
    assert_equal [0x07, 0x01, 0x02, 0xff], parsed[:value]
  end

  def test_parse_handle_value_indication
    pdu = [0x1d, 0x30, 0x00, 0x42].pack("C*")
    parsed = Att.parse_handle_value_notif(pdu)
    assert_equal Att::OP_HANDLE_VALUE_IND, parsed[:opcode]
    assert_equal 0x0030, parsed[:handle]
  end

  def test_handle_value_confirmation
    assert_equal [0x1e].pack("C*"), Att.handle_value_confirmation
  end

  def test_parse_write_res
    assert Att.parse_write_res([0x13].pack("C*"))
    refute Att.parse_write_res([0x01, 0x12, 0x00, 0x00, 0x03].pack("C*"))
    refute Att.parse_write_res(nil)
  end
end

class TestL2cap < Minitest::Test
  L2cap = CgmCollector::L2cap

  def test_parse_bd_addr_reverses_to_le
    assert_equal [0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa],
      L2cap.parse_bd_addr("AA:BB:CC:DD:EE:FF")
  end

  def test_parse_bd_addr_rejects_bad_input
    assert_raises(ArgumentError) { L2cap.parse_bd_addr("AA:BB:CC:DD:EE") }
    assert_raises(ArgumentError) { L2cap.parse_bd_addr(:not_a_string) }
    assert_raises(ArgumentError) { L2cap.parse_bd_addr("not:hex:pairs:here:at:all") }
  end

  def test_sockaddr_l2_size_is_14_bytes
    sa = L2cap.sockaddr_l2(bdaddr: "FF:1A:47:64:F6:11", bdaddr_type: L2cap::BDADDR_LE_RANDOM)
    assert_equal 14, sa.bytesize
  end

  def test_sockaddr_l2_field_layout
    sa = L2cap.sockaddr_l2(bdaddr: "FF:1A:47:64:F6:11",
                           bdaddr_type: L2cap::BDADDR_LE_RANDOM,
                           cid: L2cap::ATT_CID)
    family, psm, b0, b1, b2, b3, b4, b5, cid, type, _pad = sa.unpack("S<S<C6S<CC")
    assert_equal L2cap::AF_BLUETOOTH, family
    assert_equal 0, psm
    # BD address on the wire is LE — input MSB-first colon hex becomes reversed bytes.
    assert_equal [0x11, 0xf6, 0x64, 0x47, 0x1a, 0xff], [b0, b1, b2, b3, b4, b5]
    assert_equal L2cap::ATT_CID, cid
    assert_equal L2cap::BDADDR_LE_RANDOM, type
  end

  def test_sockaddr_l2_accepts_byte_array
    sa = L2cap.sockaddr_l2(bdaddr: L2cap::BDADDR_ANY_BYTES, bdaddr_type: L2cap::BDADDR_LE_PUBLIC)
    assert_equal 14, sa.bytesize
  end
end
