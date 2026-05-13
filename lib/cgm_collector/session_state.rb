# frozen_string_literal: true

require "json"
require "fileutils"

# Persistent record of per-sensor session state we'd need to re-decode or
# resume after a crash. Critically holds the cipher derived from the
# sensor's 0x30 (set_id) response — that value is NOT recomputable from
# our inputs alone, so it must survive process death.
#
# Atomic writes via tmp + rename; safe for repeated overwrites.
module CgmCollector
  class SessionState
    attr_reader :path, :data

    def initialize(path)
      @path = path
      @data = read_existing
    end

    def update(**fields)
      fields.each { |k, v| @data[k.to_s] = serialize_value(v) }
      @data["last_updated_unix_ns"] = Process.clock_gettime(Process::CLOCK_REALTIME, :nanosecond)
      save
    end

    def [](key)
      @data[key.to_s]
    end

    def cipher
      v = @data["cipher"]
      v.is_a?(Integer) ? v : nil
    end

    private

    def read_existing
      return {} unless File.exist?(@path)
      JSON.parse(File.read(@path))
    rescue JSON::ParserError
      {}
    end

    def save
      FileUtils.mkdir_p(File.dirname(File.expand_path(@path)))
      tmp = "#{@path}.tmp.#{Process.pid}"
      File.write(tmp, JSON.pretty_generate(@data) + "\n")
      File.rename(tmp, @path)
    end

    def serialize_value(v)
      case v
      when Integer, Float, String, TrueClass, FalseClass, NilClass then v
      when Array then v.map { |x| serialize_value(x) }
      when Hash  then v.transform_keys(&:to_s).transform_values { |x| serialize_value(x) }
      else v.to_s
      end
    end
  end
end
