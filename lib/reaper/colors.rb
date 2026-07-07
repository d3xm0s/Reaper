# frozen_string_literal: true

module Reaper
  # ansi colors. off when stdout isn't a tty or NO_COLOR is set.
  module Colors
    CODES = {
      bold:    1,
      dim:     2,
      red:     31,
      green:   32,
      yellow:  33,
      blue:    34,
      magenta: 35,
      cyan:    36,
      gray:    90
    }.freeze

    module_function

    def enabled?
      return false if ENV.key?("NO_COLOR")

      $stdout.tty?
    end

    def paint(text, style)
      return text.to_s unless enabled?

      "\e[#{CODES.fetch(style)}m#{text}\e[0m"
    end

    def bold(text)    = paint(text, :bold)
    def dim(text)     = paint(text, :dim)
    def red(text)     = paint(text, :red)
    def green(text)   = paint(text, :green)
    def yellow(text)  = paint(text, :yellow)
    def blue(text)    = paint(text, :blue)
    def magenta(text) = paint(text, :magenta)
    def cyan(text)    = paint(text, :cyan)
    def gray(text)    = paint(text, :gray)
  end
end
