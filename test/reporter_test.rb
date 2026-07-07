# frozen_string_literal: true

require_relative "test_helper"

# The reporter must not let a CR/LF in a payload wreck the console layout - the
# CRLF check depends on that escaping to print a clean single line.
class ReporterTest < Minitest::Test
  def setup
    @reporter = Reaper::Reporter.new
  end

  def test_escapes_control_bytes
    assert_equal 'a\\r\\nb\\tc', @reporter.send(:printable, "a\r\nb\tc")
  end

  def test_escapes_low_bytes_as_hex
    assert_equal 'x\\x00y', @reporter.send(:printable, "x\x00y")
  end

  def test_leaves_plain_text_alone
    assert_equal "GET /search?q=1", @reporter.send(:printable, "GET /search?q=1")
  end
end
