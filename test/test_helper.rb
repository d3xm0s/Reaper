# frozen_string_literal: true

require "minitest/autorun"
require "socket"
require_relative "../lib/reaper"

# Boots the bundled vulnerable lab once for the whole suite and tears it down
# on exit. Tests drive the real engine against it, so a green run proves the
# crawl -> inject -> confirm pipeline end to end, not just isolated units.
module LabServer
  PORT = 8010
  BASE = "http://127.0.0.1:#{PORT}"

  module_function

  def start
    root = File.expand_path("..", __dir__)
    @pid = spawn("ruby", File.join(root, "lab", "vulnserver.rb"), PORT.to_s,
                 out: File::NULL, err: File::NULL)
    wait_until_up
  end

  def wait_until_up(tries: 60)
    tries.times do
      TCPSocket.new("127.0.0.1", PORT).close
      return
    rescue Errno::ECONNREFUSED
      sleep 0.1
    end
    raise "lab server never came up on #{PORT}"
  end

  def stop
    return unless @pid

    Process.kill("TERM", @pid)
    Process.wait(@pid)
  rescue Errno::ESRCH, Errno::ECHILD
    nil
  ensure
    @pid = nil
  end
end

# tear the lab down after the whole suite, not via at_exit - minitest/autorun
# registers its run on at_exit too, and a later at_exit here would fire first
# (LIFO) and kill the server before a single test ran.
LabServer.start
Minitest.after_run { LabServer.stop }
