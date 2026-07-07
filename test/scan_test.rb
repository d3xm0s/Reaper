# frozen_string_literal: true

require_relative "test_helper"

# End-to-end: crawl the lab, run the in-band checks, assert each class is
# confirmed. Blind and time-based checks are covered separately to keep this
# fast.
class ScanTest < Minitest::Test
  IN_BAND = %i[ssti sqli nosqli xss lfi ssrf crlf redirect].freeze

  def test_crawler_discovers_points
    points = crawl
    refute_empty points, "crawler should discover injection points"
    assert(points.any? { |p| p.base_url.end_with?("/search") && p.params.key?("q") })
  end

  def test_confirms_every_in_band_class
    findings = Reaper::Engine.new(client: client, points: crawl, oob: nil, only: IN_BAND).run
    vulns = findings.map(&:vuln).uniq

    ["SSTI", "SQLi", "NoSQLi", "XSS", "LFI", "SSRF", "CRLF", "Open Redirect"].each do |vuln|
      assert_includes vulns, vuln, "expected to confirm #{vuln}"
    end
  end

  def test_findings_carry_evidence
    findings = Reaper::Engine.new(client: client, points: crawl, oob: nil, only: %i[lfi]).run
    lfi = findings.find { |f| f.vuln == "LFI" }

    refute_nil lfi
    assert_match(/root:.*:0:0:/, lfi.evidence)
    assert_equal "name", lfi.param
  end

  def test_header_surface_injection
    point = Reaper::HeaderSurface.point(LabServer::BASE)
    findings = Reaper::Engine.new(client: client, points: [point], oob: nil, only: %i[ssti xss]).run

    hits = findings.select { |f| f.location == :header && f.param == "User-Agent" }.map(&:vuln)
    assert_includes hits, "SSTI", "User-Agent should reach the template sink"
    assert_includes hits, "XSS", "User-Agent should reflect unencoded"
  end

  def test_ssti_fingerprints_engine_and_escalates_to_rce
    findings = Reaper::Engine.new(client: client, points: [search_point], oob: nil, only: %i[ssti]).run
    ssti = findings.find { |f| f.vuln == "SSTI" }
    rce  = findings.find { |f| f.vuln == "SSTI RCE" }

    refute_nil ssti
    assert_match(/Jinja2/, ssti.evidence, "should name the template engine")
    refute_nil rce, "exploit step should confirm RCE"
    assert_match(/uid=\d+\(/, rce.evidence, "RCE evidence should carry id output")
  end

  def test_no_exploit_reports_ssti_only
    findings = Reaper::Engine.new(client: client, points: [search_point], oob: nil, only: %i[ssti], exploit: false).run

    assert_equal 1, findings.size
    assert_equal "SSTI", findings.first.vuln
    assert_match(/template evaluated/, findings.first.evidence)
  end

  def test_sqli_fingerprints_dbms_and_extracts_version
    findings = Reaper::Engine.new(client: client, points: [item_point], oob: nil, only: %i[sqli]).run
    sqli = findings.find { |f| f.vuln == "SQLi" }
    dump = findings.find { |f| f.vuln == "SQLi (data extraction)" }

    refute_nil sqli
    assert_match(/MySQL/, sqli.evidence, "should fingerprint the DBMS")
    refute_nil dump, "exploit step should extract the version"
    assert_match(/8\.0\.34/, dump.evidence, "extraction evidence should carry the version")
  end

  def test_no_exploit_skips_sqli_extraction
    findings = Reaper::Engine.new(client: client, points: [item_point], oob: nil, only: %i[sqli], exploit: false).run

    assert(findings.any? { |f| f.vuln == "SQLi" })
    assert_nil findings.find { |f| f.vuln == "SQLi (data extraction)" }
  end

  def test_union_dump_reads_schema_and_rows
    point = Reaper::InjectionPoint.new(method: :get, base_url: "#{LabServer::BASE}/products",
                                       params: { "cat" => "1" }, origin: "test")
    findings = Reaper::Engine.new(client: client, points: [point], oob: nil, only: %i[sqli]).run
    dump = findings.find { |f| f.vuln == "SQLi (UNION dump)" }

    refute_nil dump, "UNION dump should confirm"
    assert_match(/tables: users,products/, dump.evidence, "should list tables")
    assert_match(/username,password/, dump.evidence, "should list columns of the users table")
    assert_match(/admin\|/, dump.evidence, "should pull row data")
  end

  def test_clean_numeric_endpoint_stays_quiet
    point = Reaper::InjectionPoint.new(method: :get, base_url: "#{LabServer::BASE}/item",
                                       params: { "id" => "1" }, origin: "test")
    findings = Reaper::Engine.new(client: client, points: [point], oob: nil, only: %i[xss lfi]).run

    assert_empty findings, "no XSS/LFI should fire on the numeric id endpoint"
  end

  private

  def client
    @client ||= Reaper::HttpClient.new(timeout: 6)
  end

  def search_point
    Reaper::InjectionPoint.new(method: :get, base_url: "#{LabServer::BASE}/search",
                               params: { "q" => "hi" }, origin: "test")
  end

  def item_point
    Reaper::InjectionPoint.new(method: :get, base_url: "#{LabServer::BASE}/item",
                               params: { "id" => "1" }, origin: "test")
  end

  def crawl
    @crawl ||= Reaper::Crawler.new(client: client, seed: LabServer::BASE, max_depth: 1).collect
  end
end
