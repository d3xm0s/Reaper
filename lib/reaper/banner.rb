# frozen_string_literal: true

module Reaper
  module Banner
    NAME   = "REAPER"
    AUTHOR = "d3xm0s"

    ART = <<~'ASCII'
      ██████╗ ███████╗ █████╗ ██████╗ ███████╗██████╗
      ██╔══██╗██╔════╝██╔══██╗██╔══██╗██╔════╝██╔══██╗
      ██████╔╝█████╗  ███████║██████╔╝█████╗  ██████╔╝
      ██╔══██╗██╔══╝  ██╔══██║██╔═══╝ ██╔══╝  ██╔══██╗
      ██║  ██║███████╗██║  ██║██║     ███████╗██║  ██║
      ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚═╝     ╚══════╝╚═╝  ╚═╝
    ASCII

    module_function

    def render
      [
        Colors.red(ART),
        "  " + Colors.bold(NAME) +
          Colors.gray("  ·  Automated Web Vulnerability Scanner  ") +
          Colors.bold("v#{VERSION}"),
        "  " + Colors.magenta("by #{AUTHOR}") +
          Colors.gray("  ·  point it at a target, it crawls, injects and confirms"),
        Colors.dim("  authorized testing only"),
        ""
      ].join("\n")
    end
  end
end
