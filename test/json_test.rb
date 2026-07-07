# frozen_string_literal: true

require_relative "test_helper"

# JSON-body surface: flatten a document to leaf paths, poison one field at a
# time, rebuild the document, and confirm against a real JSON API.
class JsonTest < Minitest::Test
  def test_flatten_walks_nested_objects_and_arrays
    flat = Reaper::JsonSurface.flatten({ "a" => 1, "b" => { "c" => 2 }, "d" => [{ "e" => 3 }] })

    assert_equal({ "a" => 1, "b.c" => 2, "d.0.e" => 3 }, flat)
  end

  def test_set_replaces_by_path_without_mutating_original
    original = { "b" => { "c" => 2 }, "d" => [{ "e" => 3 }] }

    assert_equal({ "b" => { "c" => "X" }, "d" => [{ "e" => 3 }] }, Reaper::JsonSurface.set(original, "b.c", "X"))
    assert_equal({ "b" => { "c" => 2 }, "d" => [{ "e" => "Y" }] }, Reaper::JsonSurface.set(original, "d.0.e", "Y"))
    assert_equal 2, original["b"]["c"], "original document must stay untouched"
  end

  def test_invalid_or_empty_json_makes_no_point
    assert_nil Reaper::JsonSurface.point("#{LabServer::BASE}/api", "not json")
    assert_nil Reaper::JsonSurface.point("#{LabServer::BASE}/api", "{}")
  end

  def test_confirms_ssti_in_json_field
    findings = run_only(%i[ssti], "/api/search", '{"q":"hi"}')

    assert(findings.any? { |f| f.vuln == "SSTI" && f.location == :json && f.param == "q" })
  end

  def test_confirms_sqli_in_json_field
    findings = run_only(%i[sqli], "/api/item", '{"id":1}')

    assert(findings.any? { |f| f.vuln == "SQLi" && f.location == :json && f.param == "id" })
  end

  def test_json_reflection_is_not_flagged_as_xss
    findings = run_only(%i[xss], "/api/search", '{"q":"hi"}')

    assert_empty findings, "reflected <> in a JSON response must not be flagged XSS"
  end

  def test_mass_assignment_on_over_posting_endpoint
    findings = run_only(%i[mass-assign], "/api/profile", '{"name":"guest"}')
    fields = findings.select { |f| f.vuln == "Mass Assignment" && f.location == :json }.map(&:param)

    assert_includes fields, "is_admin", "privileged boolean should bind and echo"
    assert_includes fields, "role", "privileged string should bind and echo"
  end

  def test_mass_assignment_quiet_when_extra_fields_are_dropped
    findings = run_only(%i[mass-assign], "/api/search", '{"q":"hi"}')

    assert_empty findings, "an endpoint that ignores unexpected fields is not mass-assignable"
  end

  private

  def run_only(checks, path, body)
    point = Reaper::JsonSurface.point("#{LabServer::BASE}#{path}", body)
    Reaper::Engine.new(client: Reaper::HttpClient.new(timeout: 6), points: [point], oob: nil, only: checks).run
  end
end
