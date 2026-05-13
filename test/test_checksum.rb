# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)

require "minitest/autorun"
require "cgm_collector"

class TestChecksum < Minitest::Test
  Protocol = CgmCollector::CT5::Protocol

  # SPEC §8.1 reference vectors.
  REFERENCE = [
    [[0x05, 0x55, 0xaa],       0x04],
    [[0x04, 0x55, 0xaa],       0x03],
    [[0x35, 0x55, 0xaa],       0x34],
    [[0x3f, 0x55, 0xaa],       0x3e],
    [[0x37, 0x00, 0x00, 0x01], 0x38]
  ].freeze

  def test_sum8_known_vectors
    REFERENCE.each do |bytes, expected|
      assert_equal expected, Protocol.sum8(bytes),
        "sum8(#{bytes.map { |b| format('%02x', b) }.join(' ')})"
    end
  end

  def test_sum8_wraps_at_256
    assert_equal 0x00, Protocol.sum8([0x80, 0x80])
    assert_equal 0xff, Protocol.sum8([0xff])
    assert_equal 0x01, Protocol.sum8([0xff, 0x02])
  end

  def test_sum8_empty_input
    assert_equal 0, Protocol.sum8([])
  end

  def test_append_checksum_round_trip
    REFERENCE.each do |bytes, expected|
      assert_equal bytes + [expected], Protocol.append_checksum(bytes)
    end
  end

  def test_validate_checksum_ok
    REFERENCE.each do |bytes, expected|
      frame = bytes + [expected]
      assert Protocol.checksum_ok?(frame), "expected #{frame.inspect} to pass checksum"
    end
  end

  def test_validate_checksum_fail
    REFERENCE.each do |bytes, expected|
      bad = bytes + [(expected + 1) & 0xff]
      refute Protocol.checksum_ok?(bad), "expected #{bad.inspect} to fail checksum"
    end
  end

  def test_checksum_ok_handles_short_or_nil_input
    refute Protocol.checksum_ok?(nil)
    refute Protocol.checksum_ok?([])
    refute Protocol.checksum_ok?([0x01])
  end
end
