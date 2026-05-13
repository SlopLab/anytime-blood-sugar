# frozen_string_literal: true

require "json"
require "fileutils"

# JSON Lines logger per SPEC §16. Emits one record per line to an IO
# (defaults to stdout) or to a session log file. Adds a monotonic-real-time
# timestamp if the caller didn't supply one.
module CgmCollector
  class Logger
    attr_reader :io

    def initialize(io: $stdout)
      @io = io
      @owns_io = false
      @mutex = Mutex.new
    end

    def self.to_file(path)
      FileUtils.mkdir_p(File.dirname(File.expand_path(path)))
      io = File.open(path, "a")
      io.sync = true
      logger = new(io: io)
      logger.instance_variable_set(:@owns_io, true)
      logger
    end

    def emit(record)
      record = record.dup
      record[:t_unix_ns] ||= Process.clock_gettime(Process::CLOCK_REALTIME, :nanosecond)
      line = JSON.generate(record)
      @mutex.synchronize do
        @io.write(line)
        @io.write("\n")
        @io.flush
      end
    end

    def close
      return unless @owns_io
      @io.close unless @io.closed?
    end
  end
end
