# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)

require "minitest/autorun"
require "cgm_collector"

class TestGattClient < Minitest::Test
  Att  = CgmCollector::Att
  Gatt = CgmCollector::Gatt

  CT5_UUID = "00001000-1212-efde-1523-785feabcd123"

  class MockBearer
    attr_reader :sent

    def initialize(responses = [])
      @responses = responses.dup
      @sent = []
    end

    def queue(*pdus)
      pdus.each { |p| @responses << to_pdu(p) }
      self
    end

    def send_pdu(pdu)
      @sent << pdu
    end

    def recv_pdu(timeout: nil)
      @responses.shift
    end

    private

    def to_pdu(p)
      p.is_a?(Array) ? p.pack("C*") : p
    end
  end

  def test_exchange_mtu
    bearer = MockBearer.new.queue([0x03, 0x17, 0x00])
    client = Gatt::Client.new(bearer)
    assert_equal 23, client.exchange_mtu(client_mtu: 247)
    assert_equal Att.exchange_mtu_req(247), bearer.sent.first
  end

  def test_exchange_mtu_picks_smaller_of_client_and_server
    bearer = MockBearer.new.queue([0x03, 0xf7, 0x00]) # server: 247
    client = Gatt::Client.new(bearer)
    assert_equal 100, client.exchange_mtu(client_mtu: 100)
  end

  def test_exchange_mtu_raises_on_bad_response
    bearer = MockBearer.new.queue([0x01, 0x02, 0x00, 0x00, 0x06])  # request not supported
    client = Gatt::Client.new(bearer)
    assert_raises(Gatt::ProtocolError) { client.exchange_mtu(client_mtu: 100) }
  end

  def test_discover_primary_services_single_128bit_service
    le = [CT5_UUID.delete("-")].pack("H*").bytes.reverse
    response = [0x11, 20, 0x10, 0x00, 0x1f, 0x00, *le]
    err      = [0x01, 0x10, 0x20, 0x00, Att::ERR_ATTRIBUTE_NOT_FOUND]
    bearer = MockBearer.new.queue(response, err)
    client = Gatt::Client.new(bearer)
    svcs = client.discover_primary_services
    assert_equal 1, svcs.length
    assert_equal 0x0010, svcs.first.handle
    assert_equal 0x001f, svcs.first.end_handle
    assert_equal CT5_UUID, svcs.first.uuid
    assert_equal 2, bearer.sent.length
  end

  def test_discover_primary_services_multi_iteration
    # Iteration 1: two 16-bit services (GAP + GATT)
    iter1 = [0x11, 6,
             0x01, 0x00, 0x05, 0x00, 0x00, 0x18,
             0x06, 0x00, 0x09, 0x00, 0x01, 0x18]
    # Iteration 2: one 128-bit service starting at 0x0010
    le = [CT5_UUID.delete("-")].pack("H*").bytes.reverse
    iter2 = [0x11, 20, 0x10, 0x00, 0x1f, 0x00, *le]
    # Iteration 3: not found
    err  = [0x01, 0x10, 0x20, 0x00, Att::ERR_ATTRIBUTE_NOT_FOUND]
    bearer = MockBearer.new.queue(iter1, iter2, err)
    svcs = Gatt::Client.new(bearer).discover_primary_services
    assert_equal [0x1800, 0x1801, CT5_UUID], svcs.map(&:uuid)
    assert_equal [0x0001, 0x0006, 0x0010], svcs.map(&:handle)
    assert_equal [0x0005, 0x0009, 0x001f], svcs.map(&:end_handle)
  end

  def test_discover_characteristics
    # Two characteristics: 16-bit Device Name (0x2a00) at decl 0x0011/val 0x0012,
    # and 16-bit Appearance (0x2a01) at decl 0x0014/val 0x0015. Service 0x0010..0x001f.
    iter = [0x09, 7,
            0x11, 0x00, 0x12, 0x12, 0x00, 0x00, 0x2a,
            0x14, 0x00, 0x10, 0x15, 0x00, 0x01, 0x2a]
    err  = [0x01, 0x08, 0x15, 0x00, Att::ERR_ATTRIBUTE_NOT_FOUND]
    bearer = MockBearer.new.queue(iter, err)
    service = Gatt::Service.new(0x0010, 0x001f, 0x1800)
    chars = Gatt::Client.new(bearer).discover_characteristics(service)
    assert_equal 2, chars.length
    assert_equal 0x0011, chars[0].handle
    assert_equal 0x0013, chars[0].end_handle  # = chars[1].handle - 1
    assert_equal 0x0012, chars[0].value_handle
    assert_equal 0x2a00, chars[0].uuid
    assert_equal Gatt::PROP_READ | Gatt::PROP_NOTIFY, chars[0].properties
    assert_equal 0x0014, chars[1].handle
    assert_equal 0x001f, chars[1].end_handle  # = service.end_handle
    assert_equal 0x0015, chars[1].value_handle
    assert_equal 0x2a01, chars[1].uuid
  end

  def test_discover_characteristics_128bit_uuid
    le = [CT5_UUID.delete("-")].pack("H*").bytes.reverse
    notify_uuid = CT5_UUID.sub("00001000", "00001001")
    notify_le = [notify_uuid.delete("-")].pack("H*").bytes.reverse
    iter = [0x09, 21, 0x11, 0x00, Gatt::PROP_NOTIFY, 0x12, 0x00, *notify_le]
    err  = [0x01, 0x08, 0x13, 0x00, Att::ERR_ATTRIBUTE_NOT_FOUND]
    bearer = MockBearer.new.queue(iter, err)
    service = Gatt::Service.new(0x0010, 0x001f, CT5_UUID)
    chars = Gatt::Client.new(bearer).discover_characteristics(service)
    assert_equal 1, chars.length
    assert_equal notify_uuid, chars[0].uuid
    assert_equal Gatt::PROP_NOTIFY, chars[0].properties
    _ = le
  end

  def test_discover_descriptors_with_cccd
    # Characteristic: value_handle 0x0012, end_handle 0x0014. Descriptors at 0x0013 (CCCD).
    iter = [0x05, 0x01, 0x13, 0x00, 0x02, 0x29]
    err  = [0x01, 0x04, 0x14, 0x00, Att::ERR_ATTRIBUTE_NOT_FOUND]
    bearer = MockBearer.new.queue(iter, err)
    characteristic = Gatt::Characteristic.new(0x0011, 0x0014, Gatt::PROP_NOTIFY, 0x0012, 0x2a00)
    descs = Gatt::Client.new(bearer).discover_descriptors(characteristic)
    assert_equal 1, descs.length
    assert_equal 0x0013, descs.first.handle
    assert_equal Att::UUID_CCCD, descs.first.uuid
  end

  def test_find_cccd
    iter = [0x05, 0x01, 0x13, 0x00, 0x02, 0x29]
    err  = [0x01, 0x04, 0x14, 0x00, Att::ERR_ATTRIBUTE_NOT_FOUND]
    bearer = MockBearer.new.queue(iter, err)
    char = Gatt::Characteristic.new(0x0011, 0x0014, Gatt::PROP_NOTIFY, 0x0012, 0x2a00)
    cccd = Gatt::Client.new(bearer).find_cccd(char)
    assert_equal 0x0013, cccd.handle
  end

  def test_enable_notifications_writes_0100_to_cccd
    bearer = MockBearer.new.queue([0x13])
    client = Gatt::Client.new(bearer)
    assert client.enable_notifications(0x0013)
    expected = Att.write_req(0x0013, [0x01, 0x00])
    assert_equal expected, bearer.sent.first
  end

  def test_write_command_is_fire_and_forget
    bearer = MockBearer.new
    client = Gatt::Client.new(bearer)
    assert client.write_command(0x002d, [0x31, 0x00, 0x08, 0x08, 0x00, 0x71])
    expected = Att.write_command(0x002d, [0x31, 0x00, 0x08, 0x08, 0x00, 0x71])
    assert_equal 1, bearer.sent.length
    assert_equal expected, bearer.sent.first
  end

  def test_write_handle_raises_on_error_response
    bearer = MockBearer.new.queue([0x01, 0x12, 0x13, 0x00, Att::ERR_WRITE_NOT_PERMITTED])
    assert_raises(Gatt::ProtocolError) { Gatt::Client.new(bearer).write_handle(0x0013, [0x01, 0x00]) }
  end

  def test_listen_for_notifications_yields_parsed_records
    n1 = [0x1b, 0x12, 0x00, 0xde, 0xad, 0xbe, 0xef]
    n2 = [0x1b, 0x12, 0x00, 0x42]
    bearer = MockBearer.new.queue(n1, n2, nil)
    yielded = []
    Gatt::Client.new(bearer).listen_for_notifications do |record|
      yielded << record
    end
    assert_equal 2, yielded.length
    assert_equal [0xde, 0xad, 0xbe, 0xef], yielded[0][:value]
    assert_equal 0x12, yielded[0][:handle]
    assert_equal Att::OP_HANDLE_VALUE_NOTIF, yielded[0][:opcode]
  end

  def test_listen_for_indications_sends_confirmation
    ind = [0x1d, 0x12, 0x00, 0x99]
    bearer = MockBearer.new.queue(ind, nil)
    Gatt::Client.new(bearer).listen_for_notifications { |_| }
    assert_equal Att.handle_value_confirmation, bearer.sent.last
  end

  def test_listen_stops_on_block_returning_stop
    bearer = MockBearer.new.queue([0x1b, 0x12, 0x00, 0x01], [0x1b, 0x12, 0x00, 0x02])
    yielded = []
    Gatt::Client.new(bearer).listen_for_notifications do |r|
      yielded << r
      :stop
    end
    assert_equal 1, yielded.length
  end
end
