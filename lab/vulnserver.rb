#!/usr/bin/env ruby
# frozen_string_literal: true

# Deliberately vulnerable target for exercising reaper on your own box.
# Every endpoint is broken on purpose. Do NOT expose this to a network you
# do not fully control - bind stays on 127.0.0.1 for that reason.
#
#   ruby lab/vulnserver.rb            # listens on http://127.0.0.1:8000
#   ruby lab/vulnserver.rb 9000       # custom port
#
# The command-injection endpoint is SIMULATED: it sleeps on shell metacharacters
# instead of shelling out, so running the lab never executes injected input.

require "socket"
require "uri"
require "net/http"
require "json"
require "fileutils"

BIND = "127.0.0.1"
PORT = (ARGV[0] || 8000).to_i
WWW  = File.join(__dir__, "wwwroot")

FileUtils.mkdir_p(WWW)
File.write(File.join(WWW, "welcome.txt"), "welcome to the reaper lab\n")

REASONS = { 200 => "OK", 302 => "Found", 404 => "Not Found", 500 => "Internal Server Error" }.freeze

def respond(client, status, body, headers = {})
  head = +"HTTP/1.1 #{status} #{REASONS.fetch(status, 'OK')}\r\n"
  base = {
    "Content-Type"   => "text/html; charset=utf-8",
    "Content-Length" => body.bytesize.to_s,
    "Connection"     => "close",
    "Server"         => "reaper-lab/1.0"
  }
  base.merge(headers).each { |key, value| head << "#{key}: #{value}\r\n" }
  client.write(head << "\r\n" << body)
end

def page(title, inner)
  "<!doctype html><html><head><title>#{title}</title></head><body>#{inner}</body></html>"
end

def respond_json(client, status, obj)
  respond(client, status, JSON.generate(obj), "Content-Type" => "application/json")
end

def parse_json(body)
  JSON.parse(body)
rescue StandardError
  {}
end

def hex_decode(token)
  token =~ /\A0x([0-9a-f]+)\z/i ? [Regexp.last_match(1)].pack("H*") : token
end

# per-key request counter, so the flaky endpoint can rate-limit deterministically
HITS = Hash.new(0)
HITS_LOCK = Mutex.new
def bump(key)
  HITS_LOCK.synchronize { HITS[key] += 1 }
end

# canned cloud instance metadata the SSRF preview endpoint pretends to reach.
# fake credentials, never a real IMDS - the lab never talks to 169.254.169.254.
METADATA_DOC = <<~META
  ami-id
  hostname
  instance-id
  iam/security-credentials/reaper-lab-role
  {"Code":"Success","Type":"AWS-HMAC","AccessKeyId":"ASIAR34PLABEXAMPLE01","SecretAccessKey":"r34pS3cr3tK3yD0N0tUse","Token":"IQoJb3JpZ2luX2VjEXAMPLETOKEN=="}
META

# canned schema the UNION-dump endpoint pretends to hold
LAB_SCHEMA = {
  tables:  "users,products,sessions,audit_log",
  columns: { "users" => "id,username,password,email", "products" => "id,name,price,sku" },
  rows:    { "users" => "1|admin|5f4dcc3b5aa76516|admin@lab\n2|guest|084e0343a0486ff0|guest@lab" }
}.freeze

def parse_creds(body, headers)
  if headers["content-type"].to_s.include?("json")
    parse_json(body)
  else
    URI.decode_www_form(body).to_h
  end
rescue StandardError
  {}
end

# tiny two-operand arithmetic - stands in for a template engine's expression
def calc(expr)
  m = expr.strip.match(%r{\A(\d+)\s*([*+\-/])\s*(\d+)\z})
  return nil unless m

  a = m[1].to_i
  b = m[3].to_i
  case m[2]
  when "*" then a * b
  when "+" then a + b
  when "-" then a - b
  when "/" then b.zero? ? nil : a / b
  end
end

# emulates a Jinja2-flavoured expression engine. RCE is SIMULATED: a command
# gadget returns a canned id(1) line instead of shelling out, so exercising the
# lab never runs injected input.
def eval_expr(inner)
  if inner.match?(/popen|system|exec|Execute|child_process|Runtime|`.*`/i) && inner.include?("id")
    return "uid=0(root) gid=0(root) groups=0(root)"
  end
  # python string repeat: 7*'7' => 7777777 (this is what fingerprints Jinja2)
  if (m = inner.match(/\A\s*(\d+)\s*\*\s*'([^']*)'\s*\z/)) then return m[2] * m[1].to_i end
  if (m = inner.match(/\A\s*'([^']*)'\s*\*\s*(\d+)\s*\z/)) then return m[1] * m[2].to_i end

  calc(inner)
end

# vuln: SSTI - evaluates {{ }} / ${ } / #{ } / <%= %> expressions in input
def render_template(str)
  str.gsub(/\{\{(.+?)\}\}|\$\{(.+?)\}|\#\{(.+?)\}|<%=(.+?)%>/) do
    inner = Regexp.last_match(1) || Regexp.last_match(2) || Regexp.last_match(3) || Regexp.last_match(4)
    (eval_expr(inner) || Regexp.last_match(0)).to_s
  end
end

def sleep_payload?(value)
  value.match?(/[;|&`$(]/) && value.match?(/sleep\s+\d/i)
end

def sql_sleep?(value)
  value.match?(/sleep\s*\(\s*\d+\s*\)|pg_sleep\s*\(|waitfor\s+delay/i)
end

def unbalanced_quote?(value)
  value.count("'").odd? || value.count('"').odd?
end

def nosql_operator?(value)
  value.include?("$") || value.include?("{") || unbalanced_quote?(value)
end

# the actual outbound request that makes SSRF/XXE reach back to a listener
def oob_fetch(url)
  uri = URI(url)
  Net::HTTP.start(uri.host, uri.port, open_timeout: 3, read_timeout: 3) do |http|
    http.get(uri.request_uri.empty? ? "/" : uri.request_uri)
  end
rescue StandardError
  nil
end

def route(path, query, body, headers, client)
  case path
  when "/", "/index.html"
    # vuln: the User-Agent header is reflected and template-rendered unescaped
    # (header-surface XSS + SSTI)
    agent = render_template(headers["user-agent"].to_s)
    respond(client, 200, page("reaper lab", <<~HTML))
      <h1>reaper lab</h1>
      <p>client: #{agent}</p>
      <ul>
        <li><a href="/search?q=hello">search (XSS + SSTI)</a></li>
        <li><a href="/item?id=1">item (SQLi)</a></li>
        <li><a href="/products?cat=1">products (UNION SQLi)</a></li>
        <li><a href="/doc?filter=1">doc (NoSQLi)</a></li>
        <li><a href="/file?name=welcome.txt">file (LFI)</a></li>
        <li><a href="/ping?host=127.0.0.1">ping (command injection)</a></li>
        <li><a href="/fetch?url=file:///etc/hostname">fetch (SSRF)</a></li>
        <li><a href="/preview?url=lab">preview (SSRF cloud metadata)</a></li>
        <li><a href="/import?doc=1">import (XXE)</a></li>
        <li><a href="/setlang?lang=en">setlang (CRLF)</a></li>
        <li><a href="/go?url=/index.html">go (open redirect)</a></li>
      </ul>
    HTML

  when "/search"
    # vuln: reflected XSS (no encoding) + SSTI (expression evaluation)
    q = query["q"].to_s
    respond(client, 200, page("search", "<p>results for: #{render_template(q)}</p>"))

  when "/item"
    # vuln: SQL injection - time-based sleep and error-based leak
    id = query["id"].to_s
    if sql_sleep?(id)
      sleep 5
      respond(client, 200, page("item", "<p>item #{id.to_i}</p>"))
    elsif id.match?(/extractvalue|updatexml|concat\(0x7e/i)
      # error-based data extraction - MySQL leaks the value in an XPATH error
      respond(client, 500, page("error", "<p>XPATH syntax error: '~QAZ8.0.34-0ubuntu0.20.04.1'</p>"))
    elsif unbalanced_quote?(id)
      respond(client, 500, page("error", <<~HTML))
        <p>You have an error in your SQL syntax; check the manual that
        corresponds to your MySQL server version for the right syntax to use
        near '#{id}' at line 1</p>
      HTML
    else
      respond(client, 200, page("item", "<p>item #{id.to_i}: widget</p>"))
    end

  when "/file"
    # vuln: LFI / path traversal - joins user input onto a real base dir
    name = query["name"].to_s
    begin
      body = File.read(File.join(WWW, name))
      respond(client, 200, "<pre>#{body}</pre>")
    rescue StandardError
      respond(client, 404, page("not found", "<p>no such file: #{name}</p>"))
    end

  when "/ping"
    # vuln: command injection (SIMULATED - sleeps instead of exec)
    host = query["host"].to_s
    sleep 5 if sleep_payload?(host)
    respond(client, 200, page("ping", "<pre>PING #{host}: 1 packets transmitted</pre>"))

  when "/doc"
    # vuln: NoSQL injection - a Mongo operator or bad quote trips a driver error
    filter = query["filter"].to_s
    if nosql_operator?(filter)
      respond(client, 500, page("error", <<~HTML))
        <p>MongoError: unexpected token near '#{filter[0, 40]}' - $where clause
        could not be evaluated by the com.mongodb query planner</p>
      HTML
    else
      respond(client, 200, page("doc", "<p>0 documents matched</p>"))
    end

  when "/fetch"
    # vuln: SSRF - dereferences a user-supplied url. file:// leaks in-band,
    # http(s):// is fetched blind (body never echoed) so only a listener sees it
    url = query["url"].to_s
    if url.start_with?("file://")
      begin
        respond(client, 200, "<pre>#{File.read(url.sub(%r{\Afile://}, ''))}</pre>")
      rescue StandardError
        respond(client, 404, page("fetch", "<p>could not read #{url}</p>"))
      end
    elsif url.start_with?("http://", "https://")
      oob_fetch(url)
      respond(client, 200, page("fetch", "<p>fetch queued</p>"))
    else
      respond(client, 200, page("fetch", "<p>nothing to fetch</p>"))
    end

  when "/preview"
    # vuln: SSRF via a url-preview feature that fetches a url and echoes the
    # body. reaching link-local cloud metadata is SIMULATED - a canned IMDS
    # document is returned, nothing is ever fetched from 169.254.169.254.
    url = query["url"].to_s
    if url =~ %r{\Ahttps?://(?:169\.254\.169\.254|metadata\.google\.internal|metadata\.azure\.com)}
      respond(client, 200, "<pre>#{METADATA_DOC}</pre>")
    elsif url.start_with?("http://", "https://")
      oob_fetch(url)
      respond(client, 200, page("preview", "<p>preview unavailable</p>"))
    else
      respond(client, 200, page("preview", "<p>enter a url to preview</p>"))
    end

  when "/import"
    # vuln: XXE - a SYSTEM entity in the posted xml gets dereferenced. this
    # lab is blind: the entity is fetched but never echoed, so only an
    # out-of-band listener confirms it.
    ref = body[/SYSTEM\s+["']([^"']+)["']/, 1]
    if ref
      oob_fetch(ref) if ref.start_with?("http://", "https://")
      respond(client, 200, "<result>import queued</result>")
    else
      respond(client, 200, page("import", "<form method='post'><textarea name='doc'></textarea></form>"))
    end

  when "/setlang"
    # vuln: CRLF header injection - lang is dropped into a header unsanitised
    respond(client, 200, page("setlang", "<p>language set</p>"),
            "Set-Cookie" => "lang=#{query['lang']}")

  when "/go"
    # vuln: open redirect - reflects url straight into Location
    respond(client, 302, "", "Location" => query["url"].to_s)

  when "/products"
    # vuln: UNION-based SQLi. a 2-column query whose second column is shown;
    # recognises the scanner's UNION payloads and answers with canned schema.
    cat = query["cat"].to_s
    low = cat.downcase
    if low =~ /order by\s+(\d+)/ && Regexp.last_match(1).to_i > 2
      respond(client, 500, page("error", "<p>You have an error in your SQL syntax near 'ORDER BY'</p>"))
    elsif low.include?("information_schema.tables")
      respond(client, 200, page("products", "<p>QAZ#{LAB_SCHEMA[:tables]}QAZ</p>"))
    elsif low.include?("information_schema.columns")
      table = hex_decode(cat[/table_name=(0x[0-9a-f]+)/i, 1].to_s)
      respond(client, 200, page("products", "<p>QAZ#{LAB_SCHEMA[:columns][table]}QAZ</p>"))
    elsif (m = low.match(/from\s+(\w+)\s+limit/i)) && LAB_SCHEMA[:rows][m[1]]
      respond(client, 200, page("products", "<p>QAZ#{LAB_SCHEMA[:rows][m[1]]}QAZ</p>"))
    elsif low.include?("union select")
      cols = cat[/union\s+select\s+(.+?)(?:--|\z)/i, 1].to_s.split(",").map(&:strip)
      if cols.size != 2
        respond(client, 500, page("error", "<p>The used SELECT statements have a different number of columns</p>"))
      else
        respond(client, 200, page("products", "<p>#{hex_decode(cols[1])}</p>"))
      end
    elsif unbalanced_quote?(cat)
      respond(client, 500, page("error", "<p>You have an error in your SQL syntax near '#{cat}'</p>"))
    else
      respond(client, 200, page("products", "<p>Widget, Gadget, Gizmo</p>"))
    end

  when "/api/search"
    # vuln: SSTI in a JSON body field - the "q" field is template-rendered
    q = parse_json(body)["q"].to_s
    respond_json(client, 200, { result: render_template(q) })

  when "/flaky"
    # rate limits the first two hits per key, then lets the request through -
    # exercises retry-with-backoff and Retry-After handling
    n = bump(query["k"].to_s)
    if n <= 2
      respond(client, 429, JSON.generate(error: "slow down"),
              "Content-Type" => "application/json", "Retry-After" => "0")
    else
      respond_json(client, 200, { ok: true, attempt: n })
    end

  when "/waf"
    # a WAF-style block page reaper should fingerprint
    respond(client, 403, page("blocked", "<p>Attention Required! Cloudflare Ray ID: 7a2f</p>"),
            "Server" => "cloudflare")

  when "/login"
    # accepts JSON or form creds, hands back a session cookie and a token
    creds = parse_creds(body, headers)
    if creds["user"] == "admin" && creds["pass"] == "secret"
      respond(client, 200, JSON.generate(ok: true, token: "r34pr-token-123"),
              "Content-Type" => "application/json",
              "Set-Cookie"   => "session=r34pr-session; Path=/; HttpOnly")
    else
      respond(client, 401, JSON.generate(error: "bad credentials"), "Content-Type" => "application/json")
    end

  when "/login-csrf"
    # GET hands out a form with a hidden token + matching cookie; POST is only
    # accepted when the token comes back (classic synchroniser-token CSRF)
    if body.empty?
      form = '<form method="post" action="/login-csrf">' \
             '<input type="hidden" name="csrf_token" value="r34pr-csrf-42">' \
             '<input name="user"><input name="pass"></form>'
      respond(client, 200, page("login", form), "Set-Cookie" => "csrf=r34pr-csrf-42; Path=/")
    else
      creds = parse_creds(body, headers)
      if creds["csrf_token"] == "r34pr-csrf-42" && creds["user"] == "admin" && creds["pass"] == "secret"
        respond(client, 200, JSON.generate(ok: true),
                "Content-Type" => "application/json",
                "Set-Cookie"   => "session=r34pr-session; Path=/; HttpOnly")
      else
        respond(client, 403, JSON.generate(error: "csrf token missing or wrong"), "Content-Type" => "application/json")
      end
    end

  when "/account"
    # only reachable with the session cookie - proves the scan is authenticated
    if headers["cookie"].to_s.include?("session=r34pr-session")
      respond_json(client, 200, { account: "admin", note: render_template(query["note"].to_s) })
    else
      respond(client, 401, page("login required", "<p>login required</p>"))
    end

  when "/api/profile"
    # vuln: mass assignment - the whole JSON body is merged into the user
    # record and echoed, so a client can set fields it should never control
    user = { "name" => "guest", "role" => "user" }.merge(parse_json(body))
    respond_json(client, 200, { user: user })

  when "/api/item"
    # vuln: SQL injection in a JSON body field - "id" hits the query builder
    id = parse_json(body)["id"].to_s
    if sql_sleep?(id)
      sleep 5
      respond_json(client, 200, { item: id })
    elsif id.match?(/extractvalue|updatexml|concat\(0x7e/i)
      respond_json(client, 500, { error: "XPATH syntax error: '~QAZ8.0.34-0ubuntu0.20.04.1'" })
    elsif unbalanced_quote?(id)
      respond_json(client, 500, { error: "You have an error in your SQL syntax near '#{id}'" })
    else
      respond_json(client, 200, { item: id, name: "widget" })
    end

  else
    respond(client, 404, page("not found", "<p>404</p>"))
  end
end

def handle(client)
  line = client.gets
  return if line.nil?

  _method, target, = line.split(" ", 3)
  headers = {}
  while (h = client.gets)
    break if h == "\r\n" || h == "\n"

    key, value = h.split(":", 2)
    headers[key.to_s.downcase.strip] = value.to_s.strip if key
  end
  body = ""
  if (len = headers["content-length"].to_i) && len.positive?
    body = client.read(len).to_s
  end

  uri = URI("http://placeholder#{target}")
  query = URI.decode_www_form(uri.query.to_s).to_h
  route(uri.path, query, body, headers, client)
rescue StandardError
  nil
ensure
  client.close rescue nil
end

server = TCPServer.new(BIND, PORT)
puts "reaper lab listening on http://#{BIND}:#{PORT}  (Ctrl-C to stop)"
loop do
  client = server.accept
  Thread.new(client) { |sock| handle(sock) }
rescue Interrupt
  break
end
