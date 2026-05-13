# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)

require "minitest/autorun"
require "stringio"
require "json"
require "cgm_collector"

class TestLogger < Minitest::Test
  Logger = CgmCollector::Logger

  def test_emits_jsonl_to_io
    io = StringIO.new
    Logger.new(io: io).emit(event: "test", value: 42)
    io.rewind
    record = JSON.parse(io.read.chomp, symbolize_names: true)
    assert_equal "test", record[:event]
    assert_equal 42, record[:value]
    assert_kind_of Integer, record[:t_unix_ns]
  end

  def test_preserves_explicit_t_unix_ns
    io = StringIO.new
    Logger.new(io: io).emit(event: "x", t_unix_ns: 1000)
    io.rewind
    record = JSON.parse(io.read.chomp, symbolize_names: true)
    assert_equal 1000, record[:t_unix_ns]
  end

  def test_multiple_records_are_newline_separated
    io = StringIO.new
    logger = Logger.new(io: io)
    logger.emit(event: "a")
    logger.emit(event: "b")
    logger.emit(event: "c")
    io.rewind
    lines = io.read.lines
    assert_equal 3, lines.length
    assert_equal "a", JSON.parse(lines[0], symbolize_names: true)[:event]
    assert_equal "c", JSON.parse(lines[2], symbolize_names: true)[:event]
  end

  def test_to_file_writes_and_closes
    Dir.mktmpdir do |dir|
      path = File.join(dir, "session.jsonl")
      logger = Logger.to_file(path)
      logger.emit(event: "first")
      logger.emit(event: "second")
      logger.close
      assert File.exist?(path)
      lines = File.readlines(path)
      assert_equal 2, lines.length
      assert_equal "first",  JSON.parse(lines[0], symbolize_names: true)[:event]
      assert_equal "second", JSON.parse(lines[1], symbolize_names: true)[:event]
    end
  end
end
