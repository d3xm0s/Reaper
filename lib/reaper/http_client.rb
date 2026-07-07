# frozen_string_literal: true

require "net/http"
require "openssl"
require "uri"

module Reaper
  # Shared, thread-safe requests-per-second cap. Each caller reserves the next
  # time slot under the lock, then sleeps outside it, so the global rate holds
  # no matter how many workers are hitting the target.
  class RateLimiter
    def initialize(rate)
      @interval = rate && rate.to_f.positive? ? 1.0 / rate.to_f : 0.0
      @mutex    = Mutex.new
      @next_at  = 0.0
    end

    def wait
      return if @interval.zero?

      delay = 0.0
      @mutex.synchronize do
        now      = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        slot     = [@next_at, now].max
        @next_at = slot + @interval
        delay    = slot - now
      end
      sleep(delay) if delay.positive?
    end
  end

  # Net::HTTP wrapper built for injection work: GET/POST/PUT/PATCH/DELETE with
  # per-request params, redirects off by default, timing captured, plus the
  # WAF-survival layer - request pacing, jittered delay, and retry-with-backoff
  # on rate-limit responses. All requests funnel through here, so the crawler,
  # every check and the login flow inherit it.
  class HttpClient
    Response = Struct.new(
      :url, :status, :headers, :body, :length, :elapsed_ms, :error, :cookies,
      keyword_init: true
    )

    DEFAULT_UA = "Reaper/#{VERSION}"
    # only the statuses that explicitly mean "slow down / temporarily
    # unavailable" - a 502/504 on an injection payload is usually the backend
    # choking on our input, not something a retry fixes.
    RETRY_STATUS = [429, 503].freeze
    BLOCK_STATUS = [403, 406, 429, 501, 503].freeze

    WAF_SIGNATURES = {
      /cloudflare/                => "Cloudflare",
      /incapsula|imperva/         => "Imperva Incapsula",
      /sucuri/                    => "Sucuri",
      /mod_?security|modsecurity/ => "ModSecurity",
      /akamai|akamaighost/        => "Akamai",
      /barracuda/                 => "Barracuda",
      /wordfence/                 => "Wordfence",
      /awselb|aws.?waf/           => "AWS WAF",
      /fortiweb|fortigate/        => "FortiWeb"
    }.freeze

    attr_reader :throttle_count, :waf

    def initialize(timeout: 12, insecure: true, proxy: nil, user_agent: DEFAULT_UA,
                   headers: {}, delay: 0, jitter: 0, rate: nil, retries: 2)
      @timeout        = timeout
      @insecure       = insecure
      @proxy          = proxy ? URI(proxy) : nil
      @user_agent     = user_agent
      @extra_headers  = headers || {}
      @delay          = delay.to_f
      @jitter         = jitter.to_f
      @retries        = retries.to_i
      @limiter        = RateLimiter.new(rate)
      @mutex          = Mutex.new
      @throttle_count = 0
      @waf            = nil
    end

    def request(method, url, query: nil, form: nil, body: nil, content_type: nil,
                headers: nil, follow: false, redirects_left: 5)
      attempt = 0
      loop do
        pace
        response = perform(method, url, query, form, body, content_type, headers, follow, redirects_left)
        note_pushback(response)

        return response unless RETRY_STATUS.include?(response.status) && attempt < @retries

        attempt += 1
        nap(backoff(attempt, response))
      end
    end

    def get(url, query: nil, follow: false)
      request(:get, url, query: query, follow: follow)
    end

    def throttled?
      @throttle_count.positive?
    end

    private

    def perform(method, url, query, form, body, content_type, headers, follow, redirects_left)
      uri = URI(url)
      merge_query(uri, query) if query
      http  = build_http(uri)
      start = monotonic
      res   = http.request(build_request(method, uri, form, body, content_type, headers))
      elapsed = ((monotonic - start) * 1000).round

      if follow && redirect?(res) && redirects_left.positive?
        target = absolute(uri, res["location"])
        if target
          http.finish if http.started?
          return perform(method, target, nil, form, body, content_type, headers, true, redirects_left - 1)
        end
      end

      payload = res.body.to_s
      Response.new(
        url: uri.to_s, status: res.code.to_i, headers: normalize(res), body: payload,
        length: payload.bytesize, elapsed_ms: elapsed, cookies: res.get_fields("set-cookie") || []
      )
    rescue StandardError => e
      Response.new(url: url, status: 0, headers: {}, body: "", length: 0,
                   elapsed_ms: nil, error: e.class.name, cookies: [])
    ensure
      http.finish if http&.started?
    end

    # -- pacing + retry ------------------------------------------------------

    def pace
      @limiter.wait
      return unless @delay.positive?

      spread = @jitter.positive? ? @delay * ((rand * 2) - 1) * @jitter : 0.0
      nap(@delay + spread)
    end

    def backoff(attempt, response)
      after = response.headers["retry-after"].to_s
      return [after.to_i, 30].min if after.match?(/\A\d+\z/)

      [(0.5 * (2**(attempt - 1))) + (rand * 0.3), 8.0].min
    end

    def nap(seconds)
      sleep(seconds) if seconds.positive?
    end

    # note when the target pushes back so the run can advise slowing down
    def note_pushback(response)
      return unless BLOCK_STATUS.include?(response.status)

      @mutex.synchronize do
        @throttle_count += 1 if response.status == 429
        @waf ||= detect_waf(response)
      end
    end

    def detect_waf(response)
      hay = "#{response.headers.values.join(' ')} #{response.body[0, 2048]}".downcase
      WAF_SIGNATURES.each { |pattern, name| return name if hay.match?(pattern) }
      nil
    end

    # -- request building ----------------------------------------------------

    METHODS = {
      get: Net::HTTP::Get, post: Net::HTTP::Post, put: Net::HTTP::Put,
      patch: Net::HTTP::Patch, delete: Net::HTTP::Delete
    }.freeze

    def merge_query(uri, query)
      existing = URI.decode_www_form(uri.query.to_s)
      merged   = existing.to_h.merge(query.transform_keys(&:to_s))
      uri.query = URI.encode_www_form(merged)
    end

    def build_request(method, uri, form, body = nil, content_type = nil, inject = nil)
      klass = METHODS.fetch(method, Net::HTTP::Get)
      req = klass.new(uri)
      req["User-Agent"] = @user_agent
      @extra_headers.each { |key, value| req[key] = value }
      if body
        req.body = body
        req["Content-Type"] = content_type if content_type
      elsif form && method == :post
        req.set_form_data(form)
      end
      # per-request injected headers win over the defaults above
      inject&.each { |key, value| req[key] = value }
      req
    end

    def build_http(uri)
      http =
        if @proxy
          Net::HTTP.new(uri.host, uri.port, @proxy.host, @proxy.port, @proxy.user, @proxy.password)
        else
          Net::HTTP.new(uri.host, uri.port)
        end

      http.open_timeout = @timeout
      http.read_timeout = @timeout
      if uri.scheme == "https"
        http.use_ssl = true
        http.verify_mode = @insecure ? OpenSSL::SSL::VERIFY_NONE : OpenSSL::SSL::VERIFY_PEER
      end
      http.start
      http
    end

    def redirect?(res)
      (300..399).include?(res.code.to_i) && res["location"]
    end

    def absolute(base, location)
      return nil if location.nil? || location.empty?

      URI.join(base.to_s, location).to_s
    rescue URI::Error
      nil
    end

    def normalize(res)
      out = {}
      res.each_header { |key, value| out[key.downcase] = value }
      out
    end

    def monotonic
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end
  end
end
