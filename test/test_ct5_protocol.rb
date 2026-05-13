# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)

require "minitest/autorun"
require "cgm_collector"

class TestCT5Protocol < Minitest::Test
  Protocol = CgmCollector::CT5::Protocol

  def test_build_check_request
    assert_equal [0x05, 0x55, 0xaa, 0x04], Protocol::CHECK_REQUEST
    assert Protocol.checksum_ok?(Protocol::CHECK_REQUEST)
  end

  def test_build_date_request
    assert_equal [0x04, 0x55, 0xaa, 0x03], Protocol::DATE_REQUEST
    assert Protocol.checksum_ok?(Protocol::DATE_REQUEST)
  end

  def test_build_query_ssn
    assert_equal [0x3f, 0x55, 0xaa, 0x3e], Protocol::QUERY_SSN_REQUEST
    assert Protocol.checksum_ok?(Protocol::QUERY_SSN_REQUEST)
  end

  def test_build_live_ack
    assert_equal [0x35, 0x55, 0xaa, 0x34], Protocol::LIVE_PUSH_ACK
    assert Protocol.checksum_ok?(Protocol::LIVE_PUSH_ACK)
  end

  # SPEC §9.2 worked example: start_id=0x0123, count=0x05 → 37 23 01 05 60
  def test_build_history_pull_spec_example
    assert_equal [0x37, 0x23, 0x01, 0x05, 0x60],
      Protocol.build_history_pull(start_id: 0x0123, count: 0x05)
  end

  def test_build_history_pull_endianness
    frame = Protocol.build_history_pull(start_id: 0xabcd, count: 1)
    assert_equal 0x37, frame[0]
    assert_equal 0xcd, frame[1]
    assert_equal 0xab, frame[2]
    assert_equal 0x01, frame[3]
    assert Protocol.checksum_ok?(frame)
  end

  def test_build_history_pull_zero_count_promoted_to_one
    assert_equal Protocol.build_history_pull(start_id: 0, count: 1),
                 Protocol.build_history_pull(start_id: 0, count: 0)
  end

  def test_build_history_pull_validates_range
    assert_raises(ArgumentError) { Protocol.build_history_pull(start_id: 0x10000, count: 1) }
    assert_raises(ArgumentError) { Protocol.build_history_pull(start_id: -1, count: 1) }
    assert_raises(ArgumentError) { Protocol.build_history_pull(start_id: 0, count: 256) }
  end

  def test_build_check_id_shape
    frame = Protocol.build_check_id([0xaa, 0xbb, 0xcc, 0xdd])
    assert_equal 6, frame.length
    assert_equal 0x31, frame[0]
    assert_equal [0xaa, 0xbb, 0xcc, 0xdd], frame[1..4]
    assert Protocol.checksum_ok?(frame)
  end

  def test_build_check_id_validates_input
    assert_raises(ArgumentError) { Protocol.build_check_id([1, 2, 3]) }
    assert_raises(ArgumentError) { Protocol.build_check_id([0, 0, 0, 256]) }
    assert_raises(ArgumentError) { Protocol.build_check_id("not-an-array") }
  end

  def test_build_cipher_check_shape
    frame = Protocol.build_cipher_check([0x01, 0x02, 0x03, 0x04])
    assert_equal 6, frame.length
    assert_equal 0x41, frame[0]
    assert Protocol.checksum_ok?(frame)
  end

  def test_classify_inbound_known_kinds
    {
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
    }.each do |first_byte, kind|
      assert_equal kind, Protocol.classify_inbound([first_byte, 0xff, 0x42]),
        "first byte 0x#{format('%02x', first_byte)}"
    end
  end

  def test_classify_inbound_unknown_first_byte
    assert_equal :unknown, Protocol.classify_inbound([0x77, 0x99])
    assert_equal :unknown, Protocol.classify_inbound([0xfe])
  end

  def test_classify_inbound_empty_or_nil
    assert_equal :empty, Protocol.classify_inbound(nil)
    assert_equal :empty, Protocol.classify_inbound([])
  end

  # SPEC §9.5: no builders for state-changing commands in default mode.
  def test_dangerous_command_bytes_documented_no_builders_exposed
    expected = {
      0x09 => :calibration,
      0x0a => :unbind,
      0x11 => :reset,
      0x30 => :set_id,
      0x38 => :set_parameters
    }
    assert_equal expected, Protocol::DANGEROUS_COMMAND_BYTES
    %i[build_calibration build_unbind build_reset build_set_id build_set_parameters].each do |m|
      refute Protocol.respond_to?(m), "Protocol should not expose ##{m} in normal mode"
    end
  end
end
