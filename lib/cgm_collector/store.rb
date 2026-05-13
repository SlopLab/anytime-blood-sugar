# frozen_string_literal: true

# Session state per SPEC §15. Holds the current state machine state, the most
# recently observed glucose record, and (once known) the session cipher used
# by the CT5 codec. Transitions and glucose records can be mirrored to a
# logger for traceability.
module CgmCollector
  class Store
    STATES = %i[
      OFFLINE
      SCANNING
      FOUND_SENSOR
      CONNECTING
      ATT_CONNECTED
      GATT_DISCOVERING
      GATT_READY
      SUBSCRIBING
      SUBSCRIBED
      SESSION_UNKNOWN
      SESSION_AUTH_PENDING
      WARMUP
      LIVE
      HISTORY_SYNC
      STALE
      ERROR
      EXPIRED
    ].freeze

    attr_reader :state, :last_glucose, :last_glucose_at, :session_cipher
    attr_writer :session_cipher

    def initialize(logger: nil, clock: Time)
      @state = :OFFLINE
      @last_glucose = nil
      @last_glucose_at = nil
      @session_cipher = nil
      @logger = logger
      @clock = clock
    end

    def transition_to(new_state)
      raise ArgumentError, "unknown state #{new_state.inspect}" unless STATES.include?(new_state)
      previous = @state
      @state = new_state
      @logger&.emit(event: "state_change", from: previous, to: new_state)
      new_state
    end

    def record_glucose(parsed)
      @last_glucose = parsed
      @last_glucose_at = @clock.now
    end

    def stale?(now: @clock.now, threshold_s: 10 * 60)
      return false if @last_glucose_at.nil?
      (now - @last_glucose_at) > threshold_s
    end
  end
end
