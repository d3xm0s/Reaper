# frozen_string_literal: true

require "socket"
require "securerandom"

module Reaper
  # Out-of-band interaction catcher. Blind SSRF and XXE never show up in the
  # response - the only proof is the target reaching back to us. Oob stands up
  # a listener, mints a unique token per payload, embeds it in a callback url,
  # and correlates any hit (HTTP request, or DNS lookup in domain mode) back to
  # the exact injection that caused it.
  #
  # Local runs need no config: it binds an HTTP catcher on localhost and hands
  # out http://127.0.0.1:PORT/<token> urls. For a real engagement point it at
  # a box the target can reach with --oob-url (and --oob-domain for DNS-only
  # egress, which needs the zone delegated to --oob-bind).
  class Oob
    Interaction = Struct.new(:protocol, :token, :source, :detail, keyword_init: true)

    attr_reader :base_url, :domain

    def initialize(bind_host: "127.0.0.1", bind_port: 8899, base_url: nil,
                   domain: nil, answer_ip: "127.0.0.1", dns_port: 53)
      @bind_host = bind_host
      @bind_port = bind_port
      @base_url  = base_url || "http://#{bind_host}:#{bind_port}"
      @domain    = domain
      @answer_ip = answer_ip
      @dns_port  = dns_port
      @hits      = Hash.new { |h, k| h[k] = [] }
      @mutex     = Mutex.new
      @threads   = []
      @running   = false
    end

    # returns true if the listener came up, false if the port was unavailable
    def start
      @http = TCPServer.new(@bind_host, @bind_port)
      @running = true
      @threads << Thread.new { http_loop }
      @threads << Thread.new { dns_loop } if @domain
      true
    rescue StandardError => e
      @error = e
      false
    end

    def stop
      @running = false
      @http&.close
      @dns&.close
      @threads.each { |t| t.kill if t.alive? }
    rescue StandardError
      nil
    end

    def error = @error

    def mint
      SecureRandom.alphanumeric(12).downcase
    end

    def payload_url(token)
      if @domain
        "http://#{token}.#{@domain}/#{token}"
      else
        "#{@base_url}/#{token}"
      end
    end

    def hit?(token)
      @mutex.synchronize { @hits[token].any? }
    end

    def interactions(token)
      @mutex.synchronize { @hits[token].dup }
    end

    # poll for an async callback - returns as soon as the token fires, so a
    # synchronous target that called back before its response landed costs 0ms
    def wait_for(token, timeout: 3.0, interval: 0.1)
      deadline = monotonic + timeout
      loop do
        return true if hit?(token)
        return false if monotonic >= deadline

        sleep interval
      end
    end

    private

    def record(protocol, token, source, detail)
      return if token.nil? || token.empty?

      @mutex.synchronize { @hits[token] << Interaction.new(protocol: protocol, token: token, source: source, detail: detail) }
    end

    # -- HTTP catcher --------------------------------------------------------

    def http_loop
      while @running
        client = @http.accept
        Thread.new(client) { |sock| handle_http(sock) }
      end
    rescue StandardError
      nil
    end

    def handle_http(sock)
      peer = sock.peeraddr[3]
      line = sock.gets.to_s
      _method, target, = line.split(" ", 3)
      host = header_host(sock)

      token = token_from_path(target) || token_from_host(host)
      record("HTTP", token, peer, "#{line.strip} Host:#{host}")
      sock.write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
    rescue StandardError
      nil
    ensure
      sock.close rescue nil
    end

    def header_host(sock)
      host = ""
      while (h = sock.gets)
        break if h == "\r\n" || h == "\n"

        key, value = h.split(":", 2)
        host = value.to_s.strip if key&.downcase == "host"
      end
      host
    end

    def token_from_path(target)
      token = target.to_s.split("?", 2).first.to_s.split("/").reject(&:empty?).first
      token&.match?(/\A[a-z0-9]{8,}\z/) ? token : nil
    end

    def token_from_host(host)
      return nil if host.to_s.empty?

      label = host.split(":", 2).first.split(".").first
      label.match?(/\A[a-z0-9]{8,}\z/) ? label : nil
    end

    # -- DNS catcher (domain mode) -------------------------------------------

    def dns_loop
      require "resolv"
      @dns = UDPSocket.new
      @dns.bind(@bind_host, @dns_port)
      while @running
        data, addr = @dns.recvfrom(512)
        handle_dns(data, addr)
      end
    rescue StandardError => e
      @error ||= e
    end

    def handle_dns(data, addr)
      msg   = Resolv::DNS::Message.decode(data)
      reply = Resolv::DNS::Message.new(msg.id)
      reply.qr = 1
      reply.aa = 1
      reply.rd = msg.rd

      msg.each_question do |name, typeclass|
        reply.add_question(name, typeclass)
        reply.add_answer(name, 60, Resolv::DNS::Resource::IN::A.new(@answer_ip))
        record("DNS", token_from_host(name.to_s), addr[3], "A? #{name}")
      end
      @dns.send(reply.encode, 0, addr[3], addr[1])
    rescue StandardError
      nil
    end

    def monotonic
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end
  end
end
