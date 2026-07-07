# frozen_string_literal: true

require_relative "test_helper"
require "net/http"

# The out-of-band path: a listener catches the callback a blind bug triggers,
# and the token ties it back to the exact injection.
class OobTest < Minitest::Test
  def test_token_correlation
    with_oob(8904) do |oob|
      token = oob.mint
      Net::HTTP.get(URI("#{oob.base_url}/#{token}"))

      assert oob.wait_for(token, timeout: 2), "listener should record the token hit"
      assert_equal "HTTP", oob.interactions(token).first.protocol
      refute oob.hit?(oob.mint), "an unrelated token must not read as hit"
    end
  end

  def test_blind_ssrf_confirmed_by_callback
    with_oob(8902) do |oob|
      point = Reaper::InjectionPoint.new(method: :get, base_url: "#{LabServer::BASE}/fetch",
                                         params: { "url" => "file:///etc/hostname" }, origin: "test")
      findings = Reaper::Engine.new(client: client, points: [point], oob: oob, only: %i[blind-ssrf]).run

      assert(findings.any? { |f| f.vuln == "Blind SSRF" }, "blind SSRF should confirm via callback")
    end
  end

  def test_blind_xxe_confirmed_by_callback
    with_oob(8903) do |oob|
      point = Reaper::InjectionPoint.new(method: :post, base_url: "#{LabServer::BASE}/import",
                                         params: { "doc" => "1" }, origin: "test")
      findings = Reaper::Engine.new(client: client, points: [point], oob: oob, only: %i[xxe]).run

      assert(findings.any? { |f| f.vuln == "XXE" }, "blind XXE should confirm via callback")
    end
  end

  private

  def client
    @client ||= Reaper::HttpClient.new(timeout: 6)
  end

  def with_oob(port)
    oob = Reaper::Oob.new(bind_host: "127.0.0.1", bind_port: port)
    assert oob.start, "oob listener should bind on #{port}"
    yield oob
  ensure
    oob&.stop
  end
end
