# frozen_string_literal: true

# Central per-sensor state file location. Lets the collector resolve the
# right state file from a sensor code alone, so multiple sensors don't have
# to be tracked manually via --state. Layout follows the XDG Base Directory
# Specification: state lives in $XDG_STATE_HOME (default ~/.local/state),
# under cgm_collector/sensors/<code>.json. One file per sensor — atomic
# per-sensor writes, trivial to list/inspect, no risk of cross-sensor
# corruption.
module CgmCollector
  module SensorRegistry
    module_function

    SUBDIR = "cgm_collector/sensors"
    SAFE_CODE_REGEX = /\A[A-Za-z0-9_-]+\z/

    def base_dir
      root = ENV["XDG_STATE_HOME"]
      root = File.expand_path("~/.local/state") if root.nil? || root.empty?
      File.join(root, SUBDIR)
    end

    # Resolve the absolute state-file path for a given sensor code. Validates
    # the code so it can't escape the registry directory (e.g. "../etc/passwd").
    def path_for(sensor_code)
      if sensor_code.nil? || sensor_code.empty?
        raise ArgumentError, "sensor_code required to resolve registry path"
      end
      unless sensor_code.match?(SAFE_CODE_REGEX)
        raise ArgumentError,
              "sensor_code #{sensor_code.inspect} must match #{SAFE_CODE_REGEX.source} " \
              "(filesystem-safe characters only)"
      end
      File.join(base_dir, "#{sensor_code}.json")
    end

    # Return absolute paths to every known per-sensor state file. Useful for
    # listing what the host has previously talked to.
    def known_paths
      Dir.glob(File.join(base_dir, "*.json")).sort
    end
  end
end
