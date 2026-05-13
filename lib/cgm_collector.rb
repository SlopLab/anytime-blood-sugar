# frozen_string_literal: true

require_relative "cgm_collector/ct5_codec"
require_relative "cgm_collector/ct5_protocol"
require_relative "cgm_collector/hci_scan"
require_relative "cgm_collector/l2cap_att"
require_relative "cgm_collector/mgmt"
require_relative "cgm_collector/gatt"
require_relative "cgm_collector/log"
require_relative "cgm_collector/store"
require_relative "cgm_collector/session_state"
require_relative "cgm_collector/sensor_registry"
require_relative "cgm_collector/passive"

module CgmCollector
  VERSION = "0.1.0"
end
