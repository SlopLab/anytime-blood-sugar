# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)

require "minitest/autorun"
require "cgm_collector"

class TestCT5Codec < Minitest::Test
  Codec = CgmCollector::CT5::Codec

  def test_byte_to_bits_msb_known_values
    assert_equal [0, 0, 0, 0, 0, 0, 0, 0], Codec.byte_to_bits_msb(0x00)
    assert_equal [1, 1, 1, 1, 1, 1, 1, 1], Codec.byte_to_bits_msb(0xff)
    assert_equal [1, 0, 1, 0, 1, 0, 1, 0], Codec.byte_to_bits_msb(0xaa)
    assert_equal [0, 1, 0, 1, 0, 1, 0, 1], Codec.byte_to_bits_msb(0x55)
    assert_equal [1, 0, 1, 0, 0, 1, 0, 1], Codec.byte_to_bits_msb(0xa5)
    assert_equal [1, 0, 0, 0, 0, 0, 0, 0], Codec.byte_to_bits_msb(0x80)
    assert_equal [0, 0, 0, 0, 0, 0, 0, 1], Codec.byte_to_bits_msb(0x01)
  end

  def test_bits_to_bytes_msb_known_values
    assert_equal [0x00], Codec.bits_to_bytes_msb([0, 0, 0, 0, 0, 0, 0, 0])
    assert_equal [0xff], Codec.bits_to_bytes_msb([1, 1, 1, 1, 1, 1, 1, 1])
    assert_equal [0xa5], Codec.bits_to_bytes_msb([1, 0, 1, 0, 0, 1, 0, 1])
    assert_equal [0x12, 0x34],
      Codec.bits_to_bytes_msb([0, 0, 0, 1, 0, 0, 1, 0, 0, 0, 1, 1, 0, 1, 0, 0])
  end

  def test_bits_to_bytes_rejects_non_multiple_of_8
    assert_raises(ArgumentError) { Codec.bits_to_bytes_msb([1, 0, 1]) }
    assert_raises(ArgumentError) { Codec.bits_to_bytes_msb([0] * 15) }
  end

  def test_codec_round_trip_zero_cipher
    samples = [
      [0x00, 0x00, 0x00],
      [0xff, 0xff, 0xff],
      [0x12, 0x34, 0x56, 0x78],
      [0xa5, 0x5a, 0x00, 0xff, 0x42],
      [0x55],
      (1..32).to_a
    ]
    samples.each do |data|
      transformed = Codec.forward(data, 0x00)
      restored    = Codec.reverse(transformed, 0x00)
      assert_equal data, restored,
        "round-trip failed for #{data.map { |b| format('%02x', b) }.join(' ')}"
    end
  end

  def test_codec_round_trip_all_cipher_values
    data = [0x01, 0x02, 0x03, 0x04, 0x05, 0xa5, 0xff, 0x00, 0x80]
    (0..0xff).each do |cipher|
      transformed = Codec.forward(data, cipher)
      restored    = Codec.reverse(transformed, cipher)
      assert_equal data, restored, "round-trip failed for cipher 0x#{format('%02x', cipher)}"
    end
  end

  def test_codec_round_trip_long_random_payload
    rng = Random.new(0xC75)
    data = Array.new(64) { rng.rand(0..0xff) }
    [0x00, 0x42, 0xaa, 0xff].each do |cipher|
      assert_equal data, Codec.reverse(Codec.forward(data, cipher), cipher)
    end
  end

  def test_codec_empty_input
    assert_equal [], Codec.forward([], 0x42)
    assert_equal [], Codec.reverse([], 0x42)
  end

  def test_codec_validates_cipher_range
    assert_raises(ArgumentError) { Codec.forward([0], -1) }
    assert_raises(ArgumentError) { Codec.forward([0], 256) }
    assert_raises(ArgumentError) { Codec.reverse([0], -1) }
    assert_raises(ArgumentError) { Codec.reverse([0], 256) }
    assert_raises(ArgumentError) { Codec.forward([0], "0") }
  end

  # SPEC §12.4 / §19.1 require capture-derived vectors. Until we have real
  # frames from the implementer's own sensor (per the clean-room boundary
  # in §2), the next two tests stay skipped — round-trip is the strongest
  # property we can assert from the spec alone.
  def test_codec_forward_known_vector
    skip "Awaiting independent capture data (SPEC §12.4 / §19.1)."
  end

  def test_codec_reverse_known_vector
    skip "Awaiting independent capture data (SPEC §12.4 / §19.1)."
  end
end
