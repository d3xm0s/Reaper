# frozen_string_literal: true

require "json"
require "uri"

module Reaper
  # Runs a login flow before the scan so everything that follows is
  # authenticated. Posts the credentials (JSON or form-encoded, auto-detected),
  # captures the session cookie from Set-Cookie, and optionally pulls a bearer
  # token out of a JSON response field. The caller merges the result into the
  # request headers, so the crawler and every check inherit the session.
  #
  # With csrf: true it first GETs the form, scrapes the hidden anti-CSRF token
  # and carries the form-page cookie into the POST - the pattern Django, Rails,
  # ASP.NET and Laravel login forms need.
  module Login
    Result = Struct.new(:status, :cookie_header, :token, :csrf, :error, keyword_init: true)

    INPUT      = /<input\b[^>]*>/i
    ATTR       = /([\w-]+)\s*=\s*["']([^"']*)["']/
    CSRF_NAMES = /csrf|xsrf|authenticity_token|\A_token\z|csrfmiddlewaretoken|requestverificationtoken|nonce/i

    module_function

    def perform(client, url:, data:, token_path: nil, csrf: false, csrf_url: nil, csrf_field: nil)
      precookie   = nil
      csrf_fields = {}
      if csrf
        page        = client.get(csrf_url || url)
        precookie   = cookie_header(page.cookies)
        csrf_fields = scrape_csrf(page.body, csrf_field)
      end

      response = submit(client, url, data, csrf_fields, precookie)
      return Result.new(status: response.status, error: response.error) if response.status.zero?

      cookies = merge_cookies(precookie, cookie_header(response.cookies))
      token   = token_path ? extract(response.body, token_path) : nil
      error   = cookies || token ? nil : "no Set-Cookie or token in the response"

      Result.new(status: response.status, cookie_header: cookies, token: token,
                 csrf: csrf_fields.keys.join(", ").then { |k| k.empty? ? nil : k }, error: error)
    end

    # JSON body when it looks like JSON, urlencoded form otherwise; anti-CSRF
    # fields are folded in and the form-page cookie rides along
    def submit(client, url, data, extra_fields, cookie)
      headers = cookie ? { "Cookie" => cookie } : nil

      if data.strip.start_with?("{", "[")
        object = json_object(data).merge(extra_fields)
        client.request(:post, url, body: JSON.generate(object), content_type: "application/json", headers: headers)
      else
        form = URI.decode_www_form(data).to_h.merge(extra_fields)
        client.request(:post, url, form: form, headers: headers)
      end
    end

    # hidden inputs whose name looks like an anti-CSRF token -> { name => value }
    def scrape_csrf(body, explicit)
      fields = {}
      body.to_s.scan(INPUT).each do |tag|
        attrs = tag.scan(ATTR).to_h { |key, value| [key.downcase, value] }
        name  = attrs["name"].to_s
        next if name.empty?
        next unless explicit ? name == explicit : name.match?(CSRF_NAMES)

        fields[name] ||= attrs["value"].to_s
      end
      fields
    end

    # each Set-Cookie -> the leading name=value, joined into a Cookie header
    def cookie_header(set_cookies)
      pairs = Array(set_cookies).filter_map do |raw|
        pair = raw.split(";", 2).first.to_s.strip
        pair unless pair.empty?
      end
      pairs.empty? ? nil : pairs.join("; ")
    end

    # combine cookie headers, later values winning per name
    def merge_cookies(*headers)
      jar = {}
      headers.compact.each do |header|
        header.split("; ").each do |pair|
          jar[pair.split("=", 2).first] = pair
        end
      end
      jar.empty? ? nil : jar.values.join("; ")
    end

    def extract(body, path)
      node = JSON.parse(body)
      path.split(".").each do |key|
        node = node.is_a?(Array) ? node[key.to_i] : node[key]
        return nil if node.nil?
      end
      node.is_a?(String) || node.is_a?(Numeric) ? node.to_s : nil
    rescue JSON::ParserError
      nil
    end

    def json_object(data)
      parsed = JSON.parse(data)
      parsed.is_a?(Hash) ? parsed : {}
    rescue JSON::ParserError
      {}
    end
  end
end
