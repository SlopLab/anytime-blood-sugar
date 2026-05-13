# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)

require "minitest/autorun"
require "cgm_collector"

class TestGlucoseParser < Minitest::Test
  Codec = CgmCollector::CT5::Codec

  def build_frame(
    cmd: 0x07,
    glucose_id: 0x0123,
    ib_x100: 145,
    iw_x100: 200,
    temp_int: 72,
    temp_frac: 50,
    trend: 3,
    glucose_mgdl: 108,
    status: 0,
    reserved: [0xaa, 0xbb]
  )
    body = [
      cmd,
      glucose_id & 0xff,
      (glucose_id >> 8) & 0xff,
      (ib_x100 >> 8) & 0xff,
      ib_x100 & 0xff,
      (iw_x100 >> 8) & 0xff,
      iw_x100 & 0xff,
      temp_int,
      temp_frac,
      ((trend & 0x0f) << 4) | ((glucose_mgdl >> 8) & 0x0f),
      glucose_mgdl & 0xff,
      status,
      *reserved
    ]
    body + [body.sum & 0xff]
  end

  def test_parse_current_glucose_known_vector
    parsed = Codec.parse_current_glucose(build_frame)
    assert_equal :ct5,   parsed[:variant]
    assert_equal 0x0123, parsed[:glucose_id]
    assert_in_delta 1.45, parsed[:ib], 1e-9
    assert_in_delta 2.00, parsed[:iw], 1e-9
    assert_in_delta 32.50, parsed[:temperature_c], 1e-9
    assert_equal 3, parsed[:trend_code]
    assert_equal :steady, parsed[:trend_text]
    assert_equal 108, parsed[:glucose_mgdl]
    assert_in_delta 6.0, parsed[:glucose_mmol_l], 1e-9
    assert_equal 0, parsed[:status_code]
    assert_equal :no_error, parsed[:status_text]
    assert_equal [0xaa, 0xbb], parsed[:reserved]
    assert_nil parsed[:battery_mv]
    assert parsed[:checksum_ok]
  end

  def test_parse_current_glucose_19_byte_voltage_variant
    # 0x35 push_data with 4 electrode voltages (×6 mV) and 16-bit battery mV.
    body = [
      0x35, 0x07, 0x00,    # opcode + glucose_id LE = 7
      0x00, 0x96,          # ib  = 150 / 100 = 1.50
      0x00, 0xc8,          # iw  = 200 / 100 = 2.00
      0x68, 0x32,          # temp = 104-40 + 50/100 = 64.50
      0x40, 0x6c,          # trend=4, glucose = 0x06c = 108
      0x00,                # status = no_error
      0x70, 0x75, 0x80, 0x55,   # 4 electrode voltages (×6 mV)
      0x0c, 0xe4                  # battery mV = 0x0ce4 = 3300
    ]
    frame = body + [body.sum & 0xff]
    assert_equal 19, frame.length
    parsed = Codec.parse_current_glucose(frame)
    assert_equal :ct5_voltage, parsed[:variant]
    assert_equal 7,    parsed[:glucose_id]
    assert_equal 108,  parsed[:glucose_mgdl]
    assert_equal 0x70 * 6, parsed[:be_voltage_mv]
    assert_equal 0x75 * 6, parsed[:we_voltage_mv]
    assert_equal 0x80 * 6, parsed[:re_voltage_mv]
    assert_equal 0x55 * 6, parsed[:ce_voltage_mv]
    assert_equal 3300,     parsed[:battery_mv]
    assert parsed[:checksum_ok]
  end

  def test_parse_current_glucose_rejects_odd_lengths
    assert_raises(ArgumentError) { Codec.parse_current_glucose(Array.new(14, 0)) }
    assert_raises(ArgumentError) { Codec.parse_current_glucose(Array.new(17, 0)) }
    assert_raises(ArgumentError) { Codec.parse_current_glucose(Array.new(20, 0)) }
  end

  def test_parse_detects_bad_checksum
    frame = build_frame
    frame[-1] = (frame[-1] + 1) & 0xff
    refute Codec.parse_current_glucose(frame)[:checksum_ok]
  end

  def test_glucose_12_bit_range
    # high nibble of frame[9] holds bits 8..11 of glucose_mgdl.
    [0x000, 0x001, 0x0ff, 0x100, 0x6c, 0xfff].each do |val|
      parsed = Codec.parse_current_glucose(build_frame(glucose_mgdl: val))
      assert_equal val, parsed[:glucose_mgdl]
    end
  end

  def test_glucose_id_endianness
    parsed = Codec.parse_current_glucose(build_frame(glucose_id: 0xabcd))
    assert_equal 0xabcd, parsed[:glucose_id]
  end

  def test_parse_trend_codes
    {
      0 => :none,
      1 => :rising_fast,
      2 => :rising_slowly,
      3 => :steady,
      4 => :dropping_slowly,
      5 => :dropping_fast,
      6 => :dropping_fast_low,
      7 => :none
    }.each do |code, label|
      parsed = Codec.parse_current_glucose(build_frame(trend: code))
      assert_equal code, parsed[:trend_code]
      assert_equal label, parsed[:trend_text]
    end
  end

  def test_unknown_trend_code_is_unknown
    (8..15).each do |code|
      parsed = Codec.parse_current_glucose(build_frame(trend: code))
      assert_equal :unknown, parsed[:trend_text]
    end
  end

  def test_parse_status_codes
    {
      0   => :no_error,
      1   => :data_error,
      2   => :algorithm_data_error,
      4   => :initialization_complete,
      5   => :sensor_session_complete,
      11  => :flooding_error,
      12  => :touch_contact_error,
      13  => :breakage,
      14  => :take_off,
      15  => :sensitivity_attenuation,
      16  => :noise,
      102 => :current_too_large,
      103 => :current_too_small,
      105 => :recovery
    }.each do |code, label|
      parsed = Codec.parse_current_glucose(build_frame(status: code))
      assert_equal label, parsed[:status_text]
    end
  end

  def test_unknown_status_is_unknown
    parsed = Codec.parse_current_glucose(build_frame(status: 200))
    assert_equal :unknown, parsed[:status_text]
  end

  def test_temperature_fractional_component
    parsed = Codec.parse_current_glucose(build_frame(temp_int: 60, temp_frac: 25))
    assert_in_delta 60 - 40 + 0.25, parsed[:temperature_c], 1e-9
  end

  def test_plausible_glucose_range
    assert Codec.plausible_glucose_mgdl?(40)
    assert Codec.plausible_glucose_mgdl?(100)
    assert Codec.plausible_glucose_mgdl?(400)
    refute Codec.plausible_glucose_mgdl?(39)
    refute Codec.plausible_glucose_mgdl?(401)
    refute Codec.plausible_glucose_mgdl?(0xfff)
  end

  def test_rejects_wrong_length
    assert_raises(ArgumentError) { Codec.parse_current_glucose([]) }
    assert_raises(ArgumentError) { Codec.parse_current_glucose(Array.new(14, 0)) }
    assert_raises(ArgumentError) { Codec.parse_current_glucose(Array.new(16, 0)) }
    assert_raises(ArgumentError) { Codec.parse_current_glucose("not-an-array") }
  end
end
