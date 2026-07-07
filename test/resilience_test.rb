# frozen_string_literal: true

require_relative "test_helper"

# Surviving pushback: retry rate limits with backoff, pace requests, and
# recognise a WAF when the target starts blocking.
class ResilienceTest < Minitest::Test
  def test_retries_past_a_rate_limit
    client = Reaper::HttpClient.new(timeout: 6, retries: 3)

    assert_equal 200, client.get(flaky).status, "should ride out the 429s and get through"
  end

  def test_without_retries_the_429_surfaces
    client = Reaper::HttpClient.new(timeout: 6, retries: 0)
    response = client.get(flaky)

    assert_equal 429, response.status
    assert client.throttled?, "the throttle should be recorded"
    assert_equal 1, client.throttle_count
  end

  def test_fingerprints_a_waf
    client = Reaper::HttpClient.new(timeout: 6)
    client.get("#{LabServer::BASE}/waf")

    assert_equal "Cloudflare", client.waf
  end

  def test_rate_limiter_spaces_requests
    limiter = Reaper::RateLimiter.new(50) # 0.02s between slots
    start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    5.times { limiter.wait }
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - start

    assert_operator elapsed, :>=, 0.06, "5 waits at 50/s should span the four gaps between them"
  end

  private

  # unique key so each test's flaky counter is independent
  def flaky
    "#{LabServer::BASE}/flaky?k=#{name}-#{object_id}"
  end
end
