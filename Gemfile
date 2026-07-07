# frozen_string_literal: true

# Reaper runs on the Ruby standard library alone - there are no runtime
# gems by design, so it drops onto a fresh host and works without a
# bundle install. This file only carries the optional dev tooling.
#
# Requires Ruby >= 3.0

source "https://rubygems.org"

group :development, optional: true do
  gem "rubocop", require: false
end
