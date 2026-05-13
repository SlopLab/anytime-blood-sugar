# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)

require "minitest/autorun"
require "stringio"
require "json"
require "cgm_collector"

class TestPassiveFrameProcessing < Minitest::Test
  Passive  = CgmCollector::Passive
  Codec    = CgmCollector::CT5::Codec
  Protocol = CgmCollector::CT5::Protocol
  Logger   = CgmCollector::Logger
  Store    = CgmCollector::Store

  def setup
    @io     = StringIO.new
    @logger = Logger.new(io: @io)
    @store  = Store.new(logger: @logger)
    @passive = Passive.new(logger: @logger, store: @store)
  end

  def events
    @io.rewind
    @io.each_line.map { |l| JSON.parse(l, symbolize_names: true) }
  end

  def test_bad_wire_checksum_logs_classified_no_glucose
    frame = [0x07, 0x01, 0x00, 0xff, 0xff] # checksum byte 0xff likely wrong
    @passive.process_ct5_frame(frame)
    evs = events
    classified = evs.find { |e| e[:event] == "frame_classified" }
    refute_nil classified
    assert_equal "pushed_live_glucose", classified[:kind]
    refute classified[:checksum_ok]
    assert_nil evs.find { |e| e[:event] == "glucose" }
    assert_nil evs.find { |e| e[:event] == "undecoded" }
  end

  def test_good_checksum_without_cipher_marks_undecoded
    bytes = [0x07, 0x23, 0x01] + Array.new(11) { |i| i }
    bytes << (bytes.sum & 0xff)
    @passive.process_ct5_frame(bytes)
    evs = events
    classified = evs.find { |e| e[:event] == "frame_classified" }
    assert classified[:checksum_ok]
    undecoded = evs.find { |e| e[:event] == "undecoded" }
    refute_nil undecoded
    assert_match(/session_cipher unavailable/, undecoded[:reason])
    assert_nil evs.find { |e| e[:event] == "glucose" }
  end

  def test_unknown_kind_with_good_checksum_is_logged_only
    bytes = [0x99, 0x00, 0x00]
    bytes << (bytes.sum & 0xff)
    @passive.process_ct5_frame(bytes)
    classified = events.find { |e| e[:event] == "frame_classified" }
    assert_equal "unknown", classified[:kind]
    assert classified[:checksum_ok]
    assert_nil events.find { |e| e[:event] == "glucose" }
  end

  # Build a logical 15-byte CT5 current glucose frame, then construct the
  # on-wire equivalent by reverse-transforming the payload region, recomputing
  # the wire-level checksum.
  def build_wire_frame(cipher:, glucose_id: 0x0123, glucose_mgdl: 108, trend: 3, status: 0)
    logical = [
      0x07,
      glucose_id & 0xff,
      (glucose_id >> 8) & 0xff,
      0x00, 145,       # ib_x100 = 145
      0x00, 200,       # iw_x100 = 200
      72, 50,          # temp_int=72, temp_frac=50 → 32.50 C
      ((trend & 0x0f) << 4) | ((glucose_mgdl >> 8) & 0x0f),
      glucose_mgdl & 0xff,
      status,
      0xaa, 0xbb       # reserved
    ]
    on_wire_payload = Codec.reverse(logical[3..13], cipher)
    wire = logical[0..2] + on_wire_payload
    wire << (wire.sum & 0xff)
    wire
  end

  def test_good_checksum_with_cipher_emits_glucose_event
    cipher = 0x42
    @store.session_cipher = cipher
    wire = build_wire_frame(cipher: cipher, glucose_id: 0x0123, glucose_mgdl: 108)
    @passive.process_ct5_frame(wire)
    glucose = events.find { |e| e[:event] == "glucose" }
    refute_nil glucose
    assert_equal 0x0123, glucose[:glucose_id]
    assert_equal 108,    glucose[:glucose_mgdl]
    assert_in_delta 6.0, glucose[:glucose_mmol_l], 1e-9
    assert_equal "steady",   glucose[:trend_text]
    assert_equal "no_error", glucose[:status_text]
    assert_equal true,  glucose[:wire_checksum_ok]
    assert_equal wire.map { |b| format("%02x", b) }.join, glucose[:raw_frame_hex]
    refute_nil @store.last_glucose
  end

  def test_glucose_validity_current_when_in_range_and_no_error
    cipher = 0x55
    @store.session_cipher = cipher
    wire = build_wire_frame(cipher: cipher, glucose_mgdl: 110, status: 0)
    @passive.process_ct5_frame(wire)
    glucose = events.find { |e| e[:event] == "glucose" }
    assert_equal "current", glucose[:validity]
  end

  def test_glucose_validity_error_when_out_of_range
    cipher = 0x77
    @store.session_cipher = cipher
    wire = build_wire_frame(cipher: cipher, glucose_mgdl: 600, status: 0)
    @passive.process_ct5_frame(wire)
    glucose = events.find { |e| e[:event] == "glucose" }
    assert_equal "error", glucose[:validity]
  end

  def test_glucose_validity_sensor_error_when_status_nonzero
    cipher = 0x88
    @store.session_cipher = cipher
    wire = build_wire_frame(cipher: cipher, glucose_mgdl: 110, status: 14) # take_off
    @passive.process_ct5_frame(wire)
    glucose = events.find { |e| e[:event] == "glucose" }
    assert_equal "sensor_error", glucose[:validity]
    assert_equal "take_off", glucose[:status_text]
  end
end
