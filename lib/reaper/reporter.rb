# frozen_string_literal: true

require "json"
require "time"

module Reaper
  # Live terminal output plus an optional JSON dump for piping into a report.
  class Reporter
    def initialize(colors: Colors)
      @c    = colors
      # findings and probe lines stream in from the engine's worker threads;
      # the lock keeps one finding's several lines from interleaving with another
      @lock = Mutex.new
    end

    def section(title)
      puts
      puts @c.bold(@c.cyan("== #{title} =="))
    end

    def note(text)
      puts @c.gray("  #{text}")
    end

    def points(list)
      if list.empty?
        note("no injectable parameters found - try a deeper crawl (-d) or a seed URL with query params")
        return
      end

      list.each { |point| puts "  #{@c.gray(point.origin.ljust(4))} #{point.label}" }
      note("#{list.size} injection point(s) queued")
    end

    def scanning(point)
      @lock.synchronize { puts @c.gray("  probing #{point.label}") }
    end

    # streamed the instant a check confirms - the good part scrolls by live
    def finding(hit)
      verb, label =
        case hit.location
        when :header then ["HEADER", "header"]
        when :json   then ["JSON #{hit.method.to_s.upcase}", "field"]
        else [hit.method.to_s.upcase, "param"]
        end
      @lock.synchronize do
        puts "  #{severity_tag(hit.severity)} #{@c.bold(hit.vuln)}  #{verb} #{hit.url}"
        puts @c.gray("        #{label}=#{hit.param}  payload=#{truncate(printable(hit.payload), 60)}")
        puts @c.gray("        #{printable(hit.evidence)}") unless hit.evidence.to_s.empty?
      end
    end

    def summary(findings)
      section("Summary")
      if findings.empty?
        puts @c.green("  no vulnerabilities confirmed")
        return
      end

      by_severity = findings.group_by(&:severity)
      %i[critical high medium low].each do |severity|
        count = by_severity[severity]&.size || 0
        next if count.zero?

        puts "  #{severity_tag(severity)} #{count}"
      end
      puts @c.bold("  #{findings.size} confirmed finding(s)")
    end

    def write_json(path, payload)
      File.write(path, JSON.pretty_generate(payload))
      puts
      puts @c.green("  report written to #{path}")
    end

    private

    def truncate(text, limit)
      text.to_s.length > limit ? "#{text[0, limit]}..." : text.to_s
    end

    # keep CR/LF and other control bytes from mangling the console layout
    ESCAPES = { "\r" => "\\r", "\n" => "\\n", "\t" => "\\t" }.freeze

    def printable(text)
      text.to_s.gsub(/[\r\n\t]/, ESCAPES).gsub(/[\x00-\x08\x0b\x0c\x0e-\x1f]/) { |c| format('\\x%02x', c.ord) }
    end

    def severity_tag(severity)
      case severity
      when :critical then @c.red("[crit]")
      when :high     then @c.red("[high]")
      when :medium   then @c.yellow("[med ]")
      else @c.gray("[low ]")
      end
    end
  end
end
