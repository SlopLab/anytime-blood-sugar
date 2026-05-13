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
      0x36 => :fast_pull_data,
      0x37 => :history_data,
      0x38 => :config_response,
      0x3f => :ssn_response
    }.each do |first_byte, kind|
      assert_equal kind, Protocol.classify_inbound([first_byte, 0xff, 0x42]),
        "first byte 0x#{format('%02x', first_byte)}"
    end
  end

  # 0x35 is overloaded — disambiguate by frame shape.
  def test_classify_inbound_0x35_ack_vs_push_data
    ack = Protocol.append_checksum([0x35, 0x55, 0xaa])
    assert_equal :push_ack_response, Protocol.classify_inbound(ack)
    # 19-byte push_data starting with 0x35 (glucose_id at [1..2], not 0x55aa)
    push = [0x35, 0x01, 0x00] + Array.new(15, 0) + [0x36]
    assert_equal :pushed_live_glucose, Protocol.classify_inbound(push)
  end

  def test_build_push_ack
    assert_equal [0x35, 0x55, 0xaa, 0x34], Protocol.build_push_ack
  end

  def test_classify_inbound_unknown_first_byte
    assert_equal :unknown, Protocol.classify_inbound([0x77, 0x99])
    assert_equal :unknown, Protocol.classify_inbound([0xfe])
  end

  def test_classify_inbound_empty_or_nil
    assert_equal :empty, Protocol.classify_inbound(nil)
    assert_equal :empty, Protocol.classify_inbound([])
  end

  def test_build_version_request_is_single_byte_no_checksum
    assert_equal [0x01], Protocol.build_version_request
  end

  def test_build_set_date_request_layout_and_checksum
    t = Time.new(2026, 5, 13, 12, 34, 56)
    frame = Protocol.build_set_date_request(t)
    assert_equal 0x03, frame[0]
    assert_equal 126,  frame[1]  # year - 1900 = 126
    assert_equal 5,    frame[2]
    assert_equal 13,   frame[3]
    assert_equal 12,   frame[4]
    assert_equal 34,   frame[5]
    assert_equal 56,   frame[6]
    assert_equal 8,    frame.length
    assert Protocol.checksum_ok?(frame)
  end

  def test_convolve_known_vectors
    assert_equal [5, 16, 34, 60], Protocol.convolve([1, 2, 3, 4], [5, 6, 7, 8])
    assert_equal [0, 0, 0, 0],    Protocol.convolve([0, 0, 0, 0], [9, 9, 9, 9])
  end

  def test_folded_xor_known_vectors
    assert_equal 0x00, Protocol.folded_xor([0x12, 0x34, 0x12, 0x34])
    assert_equal 0xff, Protocol.folded_xor([0xff])
    assert_equal 0x05, Protocol.folded_xor([0x01, 0x02, 0x04, 0x02])
  end

  def test_build_set_id_request_layout_and_checksum
    random_a = [1, 2, 3, 4]
    random_b = [5, 6, 7, 8]
    frame = Protocol.build_set_id_request(random_a, random_b)
    assert_equal 0x30, frame[0]
    assert_equal random_b, frame[1, 4]
    expected_convolved = Protocol.convolve(random_b, random_a).map { |v| v & 0xff }
    assert_equal expected_convolved, frame[5, 4]
    assert Protocol.checksum_ok?(frame)
  end

  def test_derive_session_material_is_deterministic
    s1 = Protocol.derive_session_material(sensor_code: "B25362010815", address: "C7:EF:F0:82:1A:65", name: "Anytime5362010815")
    s2 = Protocol.derive_session_material(sensor_code: "B25362010815", address: "C7:EF:F0:82:1A:65", name: "Anytime5362010815")
    assert_equal s1, s2
    assert_equal 12, s1[:device_communicate_id].length
    assert_equal 4,  s1[:auth_id].length
    assert_equal 4,  s1[:random_a].length
    assert_equal 4,  s1[:random_b].length
    assert s1[:random_a].all? { |d| (0..9).cover?(d) }
    assert s1[:random_b].all? { |d| (0..9).cover?(d) }
    refute s1[:device_communicate_id].start_with?("0")
  end

  def test_derive_session_material_seed_is_pipe_joined
    s = Protocol.derive_session_material(sensor_code: "AA", address: "11:22:33:44:55:66", name: "Foo")
    assert_equal "AA|112233445566|Foo", s[:seed]
  end

  def test_derive_cipher_from_set_id_response
    # Synthetic: random_b=[1,2,3,4] random_a=[5,6,7,8] convolved(_b,_a) per build_set_id_request.
    # Construct a response frame [0x30, *random_b, 9, 10, 11, 12, sum8].
    random_a = [5, 6, 7, 8]
    body = [0x30, 1, 2, 3, 4, 9, 10, 11, 12]
    frame = body + [Protocol.sum8(body)]
    cipher = Protocol.derive_cipher_from_set_id_response(frame, random_a)
    # Compute expected: convolve([9,10,11,12], [5,6,7,8]) folded with XOR & 0xff.
    expected = Protocol.folded_xor(Protocol.convolve([9, 10, 11, 12], random_a).map { |v| v & 0xff })
    assert_equal expected, cipher
  end

  def test_derive_cipher_returns_nil_on_bad_checksum
    bad = [0x30, 1, 2, 3, 4, 9, 10, 11, 12, 0x00]  # checksum wrong
    assert_nil Protocol.derive_cipher_from_set_id_response(bad, [5, 6, 7, 8])
  end

  def test_parse_check_response_round_trip
    # Build a synthetic 20-byte frame: opcode 0x05, then 18 payload bytes,
    # then trailing checksum. Fields per HACS layout:
    #   field_a = u16_be(frame[2..3]) / 100.0
    #   field_b = u16_be(frame[5..6]) / 100.0
    #   field_c = frame[8]            / 100.0
    body = [0x05, 0x00,                 # opcode + filler
            0x00, 0xc8,                 # field_a = 200/100 = 2.00
            0x00,
            0x01, 0x90,                 # field_b = 400/100 = 4.00
            0x00,
            0x32,                       # field_c = 50/100  = 0.50
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    frame = body + [Protocol.sum8(body)]
    assert_equal 20, frame.length
    parsed = Protocol.parse_check_response(frame)
    refute_nil parsed
    assert_in_delta 2.00, parsed[:field_a], 1e-9
    assert_in_delta 4.00, parsed[:field_b], 1e-9
    assert_in_delta 0.50, parsed[:field_c], 1e-9
    assert_equal frame, parsed[:raw]
  end

  def test_parse_check_response_rejects_wrong_length
    body = [0x05, 0, 0, 0, 0]
    frame = body + [Protocol.sum8(body)]
    assert_nil Protocol.parse_check_response(frame)
  end

  def test_parse_check_response_rejects_wrong_opcode
    body = [0x06] + Array.new(18, 0)
    frame = body + [Protocol.sum8(body)]
    assert_nil Protocol.parse_check_response(frame)
  end

  def test_parse_check_response_rejects_bad_checksum
    frame = [0x05] + Array.new(18, 0) + [0xff]
    assert_nil Protocol.parse_check_response(frame)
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

  def test_build_init_request
    assert_equal [0x06, 0x55, 0xaa, 0x05], Protocol.build_init_request
  end

  def test_build_low_power_request
    assert_equal [0x0f, 0x55, 0xaa, 0x0e], Protocol.build_low_power_request
  end

  def test_experimental_set_parameters_round_trip
    # Build a request with K=4.16, R=4.16, cipher=0x64, auth_id="9223".
    # Then decrypt the encrypted middle section and verify the plaintext layout.
    req = Protocol.experimental_build_set_parameters_request(
      k: 4.16, r: 4.16, cipher: 0x64, auth_id: "9223"
    )
    assert_equal 0x38, req.first
    assert Protocol.checksum_ok?(req)
    encrypted_middle = req[1..-2]
    plain = CgmCollector::CT5::Codec.forward(encrypted_middle, 0x64)
    assert_equal [4, 16, 4, 16, 3, 16, 0x55, 0, *"9223".bytes], plain
  end

  def test_experimental_set_parameters_validates_inputs
    assert_raises(ArgumentError) do
      Protocol.experimental_build_set_parameters_request(k: -1.0, r: 0, cipher: 0, auth_id: "9223")
    end
    assert_raises(ArgumentError) do
      Protocol.experimental_build_set_parameters_request(k: 0, r: 256, cipher: 0, auth_id: "9223")
    end
    assert_raises(ArgumentError) do
      Protocol.experimental_build_set_parameters_request(k: 0, r: 0, cipher: 256, auth_id: "9223")
    end
    assert_raises(ArgumentError) do
      Protocol.experimental_build_set_parameters_request(k: 0, r: 0, cipher: 0, auth_id: "123")
    end
  end

  def test_parse_set_parameters_response_round_trip
    # Construct a fake response by ENCRYPTING a known plaintext payload, then
    # decoding it back through parse_set_parameters_response.
    plain = [4, 16, 4, 16, 3, 16, 0x55, 0, *"9223".bytes]
    encrypted = CgmCollector::CT5::Codec.reverse(plain, 0x64)
    body = [0x38] + encrypted
    frame = body + [Protocol.sum8(body)]
    parsed = Protocol.parse_set_parameters_response(frame, 0x64)
    refute_nil parsed
    assert_in_delta 4.16, parsed[:k], 1e-9
    assert_in_delta 4.16, parsed[:r], 1e-9
    assert_equal 3, parsed[:interval_t]
    assert_equal 16, parsed[:cycle]
    assert_equal 0x55, parsed[:switch_magnetic_state]
    assert_equal 0, parsed[:diabetic_type]
    assert_equal "9223", parsed[:echoed_auth_id]
  end

  def test_parse_set_parameters_rejects_wrong_length
    body = [0x38, 0, 0]
    frame = body + [Protocol.sum8(body)]
    assert_nil Protocol.parse_set_parameters_response(frame, 0x64)
  end

  def test_parse_set_parameters_rejects_bad_checksum
    frame = [0x38] + Array.new(12, 0) + [0xff]
    assert_nil Protocol.parse_set_parameters_response(frame, 0x64)
  end
end
