# frozen_string_literal: true

require "uri"
require "set"

module Reaper
  # A single place we can inject into: one URL (or form action, request header
  # set, or JSON body) plus the parameters that reach it. base_url carries no
  # query - params hold the baseline values, and a check swaps one value at a
  # time. location is :query, :form, :header or :json (nil defaults to the http
  # method). template holds the parsed JSON document for :json points.
  InjectionPoint = Struct.new(:method, :base_url, :params, :origin, :location, :template, keyword_init: true) do
    def key
      "#{location || method} #{base_url}?#{params.keys.sort.join(',')}"
    end

    def label
      tag = case location
            when :header then "HEADER"
            when :json   then "JSON #{method.to_s.upcase}"
            else method.to_s.upcase
            end
      "#{tag} #{base_url} [#{params.keys.join(', ')}]"
    end
  end

  # Pulls injectable points out of a target: the seed's own query, links with
  # query strings, and HTML forms. Stays on the seed host, depth-limited.
  class Crawler
    LINK  = /(?:href|src|action)\s*=\s*["']([^"']+)["']/i
    FORM  = %r{<form\b([^>]*)>(.*?)</form>}im
    INPUT = /<(?:input|textarea|select)\b([^>]*)>/i
    ATTR  = /(\w[\w-]*)\s*=\s*["']([^"']*)["']/

    def initialize(client:, seed:, max_depth: 1, max_points: 200)
      @client     = client
      @seed       = seed
      @host       = URI(seed).host
      @max_depth  = max_depth
      @max_points = max_points
      @points     = {}
      @seen_pages = Set.new
    end

    def collect
      add_url_point(@seed)
      walk(@seed, 0)
      @points.values.first(@max_points)
    end

    private

    def walk(url, depth)
      return if depth > @max_depth || @seen_pages.include?(url) || @points.size >= @max_points

      @seen_pages << url
      res = @client.get(url)
      return if res.status.zero? || res.body.empty?

      forms(res.body, url)
      links(res.body, url).each do |link|
        add_url_point(link)
        walk(strip_query(link), depth + 1) if depth < @max_depth
      end
    end

    def links(body, base)
      body.scan(LINK).flatten.filter_map do |raw|
        next if raw.start_with?("#", "javascript:", "mailto:", "tel:", "data:")

        absolute(base, raw)
      end.select { |u| same_host?(u) }.uniq
    end

    def forms(body, base)
      body.scan(FORM).each do |attrs, inner|
        action = attribute(attrs, "action")
        method = attribute(attrs, "method").to_s.downcase == "post" ? :post : :get
        url    = action.to_s.empty? ? base : absolute(base, action)
        next unless url && same_host?(url)

        params = inner.scan(INPUT).flatten.each_with_object({}) do |chunk, acc|
          name = attribute(chunk, "name")
          next if name.to_s.empty?

          acc[name] = attribute(chunk, "value").to_s.empty? ? "reaper" : attribute(chunk, "value")
        end
        next if params.empty?

        register(InjectionPoint.new(method: method, base_url: strip_query(url), params: params, origin: "form"))
      end
    end

    def add_url_point(url)
      uri = URI(url)
      return if uri.query.to_s.empty?

      params = URI.decode_www_form(uri.query).to_h
      return if params.empty?

      register(InjectionPoint.new(method: :get, base_url: strip_query(url), params: params, origin: "url"))
    rescue URI::Error
      nil
    end

    def register(point)
      @points[point.key] ||= point
    end

    def attribute(attrs, name)
      attrs.scan(ATTR).each { |key, value| return value if key.downcase == name }
      nil
    end

    def absolute(base, ref)
      URI.join(base, ref).to_s
    rescue URI::Error, ArgumentError
      nil
    end

    def strip_query(url)
      uri = URI(url)
      uri.query = nil
      uri.fragment = nil
      uri.to_s
    rescue URI::Error
      url
    end

    def same_host?(url)
      URI(url).host == @host
    rescue URI::Error
      false
    end
  end
end
