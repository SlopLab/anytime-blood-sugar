# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)

require "minitest/autorun"
require "stringio"
require "json"
require "cgm_collector"

class TestStore < Minitest::Test
  Store  = CgmCollector::Store
  Logger = CgmCollector::Logger

  class FakeClock
    def initialize(t = Time.at(0))
      @t = t
    end
    def now; @t; end
    def advance(s); @t += s; @t; end
  end

  def test_initial_state_is_offline
    assert_equal :OFFLINE, Store.new.state
  end

  def test_transition_updates_state
    store = Store.new
    store.transition_to(:SCANNING)
    assert_equal :SCANNING, store.state
    store.transition_to(:LIVE)
    assert_equal :LIVE, store.state
  end

  def test_transition_rejects_unknown_state
    assert_raises(ArgumentError) { Store.new.transition_to(:NOT_REAL) }
  end

  def test_transition_emits_state_change_log
    io = StringIO.new
    logger = Logger.new(io: io)
    store = Store.new(logger: logger)
    store.transition_to(:SCANNING)
    io.rewind
    rec = JSON.parse(io.read.chomp, symbolize_names: true)
    assert_equal "state_change", rec[:event]
    assert_equal "OFFLINE",  rec[:from]
    assert_equal "SCANNING", rec[:to]
  end

  def test_record_glucose_updates_last
    store = Store.new
    store.record_glucose(glucose_mgdl: 110, glucose_id: 1)
    assert_equal 110, store.last_glucose[:glucose_mgdl]
    refute_nil store.last_glucose_at
  end

  def test_stale_false_without_prior_sample
    refute Store.new.stale?
  end

  def test_stale_after_threshold
    clock = FakeClock.new(Time.at(1_000_000))
    store = Store.new(clock: clock)
    store.record_glucose(glucose_mgdl: 100)
    clock.advance(700) # 700 s ahead, threshold default 600
    assert store.stale?
  end

  def test_not_stale_within_threshold
    clock = FakeClock.new(Time.at(2_000_000))
    store = Store.new(clock: clock)
    store.record_glucose(glucose_mgdl: 100)
    clock.advance(120)
    refute store.stale?
  end

  def test_session_cipher_round_trip
    store = Store.new
    assert_nil store.session_cipher
    store.session_cipher = 0x42
    assert_equal 0x42, store.session_cipher
  end
end
