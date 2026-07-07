# frozen_string_literal: true

require_relative "test_helper"

# Authentication: log in, hold the session, reach what only a session can.
class LoginTest < Minitest::Test
  def test_captures_cookie_and_token
    result = Reaper::Login.perform(client, url: url("/login"),
                                   data: '{"user":"admin","pass":"secret"}', token_path: "token")

    assert_equal 200, result.status
    assert_includes result.cookie_header, "session=r34pr-session"
    assert_equal "r34pr-token-123", result.token
    assert_nil result.error
  end

  def test_accepts_form_encoded_credentials
    result = Reaper::Login.perform(client, url: url("/login"), data: "user=admin&pass=secret")

    assert_includes result.cookie_header.to_s, "session="
  end

  def test_bad_credentials_report_error_and_no_session
    result = Reaper::Login.perform(client, url: url("/login"), data: '{"user":"admin","pass":"wrong"}')

    assert_equal 401, result.status
    assert_nil result.cookie_header
    refute_nil result.error
  end

  def test_csrf_login_is_rejected_without_the_token
    result = Reaper::Login.perform(client, url: url("/login-csrf"), data: "user=admin&pass=secret")

    assert_equal 403, result.status
    assert_nil result.cookie_header, "no session without the anti-CSRF token"
  end

  def test_csrf_login_scrapes_token_and_succeeds
    result = Reaper::Login.perform(client, url: url("/login-csrf"), data: "user=admin&pass=secret", csrf: true)

    assert_equal 200, result.status
    assert_equal "csrf_token", result.csrf
    assert_includes result.cookie_header, "session=r34pr-session"
  end

  def test_session_unlocks_a_protected_endpoint
    assert_equal 401, client.get(url("/account")).status, "endpoint should be gated first"

    result = Reaper::Login.perform(client, url: url("/login"), data: '{"user":"admin","pass":"secret"}')
    authed = Reaper::HttpClient.new(timeout: 6, headers: { "Cookie" => result.cookie_header })

    assert_equal 200, authed.get(url("/account")).status, "session cookie should unlock it"
  end

  private

  def client
    @client ||= Reaper::HttpClient.new(timeout: 6)
  end

  def url(path)
    "#{LabServer::BASE}#{path}"
  end
end
