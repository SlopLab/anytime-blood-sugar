# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)

require "minitest/autorun"
require "tmpdir"
require "json"
require "cgm_collector"

class TestSessionState < Minitest::Test
  SessionState = CgmCollector::SessionState

  def test_initial_state_is_empty_when_file_absent
    Dir.mktmpdir do |dir|
      s = SessionState.new(File.join(dir, "nope.json"))
      assert_equal({}, s.data)
      assert_nil s.cipher
    end
  end

  def test_update_persists_to_file_and_round_trips
    Dir.mktmpdir do |dir|
      path = File.join(dir, "sub", "state.json")
      s = SessionState.new(path)
      s.update(cipher: 0x42, random_b: [0, 8, 8, 0], auth_id: "1234")
      assert File.exist?(path)
      reloaded = SessionState.new(path)
      assert_equal 0x42,           reloaded.cipher
      assert_equal [0, 8, 8, 0],   reloaded["random_b"]
      assert_equal "1234",         reloaded["auth_id"]
      assert_kind_of Integer,      reloaded["last_updated_unix_ns"]
    end
  end

  def test_update_is_atomic_and_recovers_from_malformed_json
    Dir.mktmpdir do |dir|
      path = File.join(dir, "state.json")
      File.write(path, "{ not valid json")
      s = SessionState.new(path)  # tolerates garbage
      assert_equal({}, s.data)
      s.update(cipher: 0x10)
      assert_equal 0x10, SessionState.new(path).cipher
    end
  end

  def test_partial_updates_merge
    Dir.mktmpdir do |dir|
      path = File.join(dir, "state.json")
      s = SessionState.new(path)
      s.update(sensor_code: "ABC")
      s.update(cipher: 0x55)
      reloaded = SessionState.new(path)
      assert_equal "ABC", reloaded["sensor_code"]
      assert_equal 0x55,  reloaded.cipher
    end
  end
end
