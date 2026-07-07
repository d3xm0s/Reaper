# frozen_string_literal: true

require "json"

module Reaper
  # Turns one injection point into concrete requests: swap a single parameter
  # for a payload, or fire the point untouched for a baseline.
  # Request pacing (delay/jitter/rate) and retry live in HttpClient, so the
  # requester just shapes the payload for each surface and dispatches.
  class Requester
    def initialize(client)
      @client = client
    end

    def fire(point, param, value)
      case point.location
      when :header
        @client.request(point.method, point.base_url, headers: point.params.merge(param => value.to_s))
      when :json
        body = JSON.generate(JsonSurface.set(point.template, param, value.to_s))
        @client.request(point.method, point.base_url, body: body, content_type: "application/json")
      else
        dispatch(point, point.params.merge(param => value.to_s))
      end
    end

    def baseline(point)
      case point.location
      when :header
        @client.request(point.method, point.base_url, headers: point.params)
      when :json
        @client.request(point.method, point.base_url, body: JSON.generate(point.template), content_type: "application/json")
      else
        dispatch(point, point.params)
      end
    end

    # raw-body POST, used by the XXE check to ship an XML document
    def raw(url, body:, content_type:)
      @client.request(:post, url, body: body, content_type: content_type)
    end

    # send an arbitrary JSON object to a point, used by mass-assignment to add
    # unexpected fields the template never had
    def json(point, object)
      @client.request(point.method, point.base_url,
                      body: JSON.generate(object), content_type: "application/json")
    end

    private

    def dispatch(point, params)
      if point.method == :post
        @client.request(:post, point.base_url, form: params)
      else
        @client.request(:get, point.base_url, query: params)
      end
    end
  end

  # Fans the checks out over every point/parameter with a worker pool, diffing
  # each probe against the point's own baseline. Findings stream back through
  # on_event as they land so the console fills in live.
  class Engine
    def initialize(client:, points:, threads: 8, only: nil, oob: nil, exploit: true, on_event: nil)
      @requester = Requester.new(client)
      @points    = points
      @threads   = threads.clamp(1, 32)
      @oob       = oob
      @exploit   = exploit
      @on_event  = on_event
      @checks    = build_checks(only)
    end

    def run
      queue = Queue.new
      @points.each { |point| queue << point }
      findings = []
      lock = Mutex.new

      pool = @threads.clamp(1, [@points.size, 1].max)
      workers = Array.new(pool) do
        Thread.new do
          while (point = pop(queue))
            local = scan_point(point)
            lock.synchronize { findings.concat(local) }
          end
        end
      end
      workers.each(&:join)

      dedupe(findings)
    end

    private

    def scan_point(point)
      baseline = @requester.baseline(point)
      @on_event&.call(:point, point)
      return [] if baseline.status.zero?

      point.params.keys.flat_map do |param|
        @checks.flat_map do |check|
          hits = check.run(point, param, baseline)
          hits.each { |hit| @on_event&.call(:finding, hit) }
          hits
        end
      end
    end

    def build_checks(only)
      wanted = only && !only.empty? ? only : Checks::REGISTRY.keys
      wanted.filter_map { |name| Checks::REGISTRY[name] }.map { |klass| klass.new(@requester, @oob, exploit: @exploit) }
    end

    def dedupe(findings)
      findings.uniq { |f| [f.vuln, f.method, f.url, f.param, f.location] }
              .sort_by { |f| [severity_rank(f.severity), f.url, f.param] }
    end

    SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3 }.freeze

    def severity_rank(severity)
      SEVERITY_ORDER.fetch(severity, 9)
    end

    def pop(queue)
      queue.pop(true)
    rescue ThreadError
      nil
    end
  end
end
