# frozen_string_literal: true

require "uri"

module Reaper
  # Request headers are an injection surface the crawler never sees: apps
  # reflect User-Agent/Referer into pages, log them into SQL, or trust
  # X-Forwarded-* for routing and redirects. This builds one header-location
  # point for a url so every existing check runs against the headers too.
  module HeaderSurface
    module_function

    def point(url)
      uri = URI(url)
      origin = "#{uri.scheme}://#{uri.host}"

      params = {
        "User-Agent"        => HttpClient::DEFAULT_UA,
        "Referer"           => origin,
        "X-Forwarded-For"   => "127.0.0.1",
        "X-Forwarded-Host"  => uri.host,
        "X-Forwarded-Proto" => uri.scheme,
        "X-Real-IP"         => "127.0.0.1",
        "True-Client-IP"    => "127.0.0.1",
        "Origin"            => origin
      }

      InjectionPoint.new(method: :get, base_url: url, params: params,
                         origin: "hdr", location: :header)
    end
  end
end
