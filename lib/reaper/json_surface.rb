# frozen_string_literal: true

require "json"

module Reaper
  # JSON request bodies are the injection surface for modern APIs, and the
  # crawler never sees them. Given a sample body, this flattens it to leaf
  # paths (dot notation, array indices included) so a check can poison one
  # field at a time and the requester rebuilds the document around it.
  #
  # Limitation: object keys containing a literal "." are not addressable.
  module JsonSurface
    module_function

    def point(url, raw, method: :post)
      template = JSON.parse(raw)
      params   = flatten(template)
      return nil if params.empty?

      InjectionPoint.new(method: method, base_url: url, params: params,
                         origin: "json", location: :json, template: template)
    rescue JSON::ParserError
      nil
    end

    # nested structure -> { "a.b" => leaf, "items.0" => leaf, ... }
    def flatten(node, prefix = "", acc = {})
      case node
      when Hash
        node.each { |key, value| flatten(value, join(prefix, key), acc) }
      when Array
        node.each_with_index { |value, index| flatten(value, join(prefix, index), acc) }
      else
        acc[prefix] = node
      end
      acc
    end

    # deep-copy the template and drop value in at path, returning a new document
    def set(template, path, value)
      copy = deep_dup(template)
      keys = path.split(".")
      node = keys[0...-1].reduce(copy) { |acc, key| acc[index_for(acc, key)] }
      node[index_for(node, keys.last)] = value
      copy
    end

    def join(prefix, key)
      prefix.empty? ? key.to_s : "#{prefix}.#{key}"
    end

    def index_for(node, key)
      node.is_a?(Array) ? key.to_i : key
    end

    def deep_dup(node)
      case node
      when Hash  then node.each_with_object({}) { |(k, v), h| h[k] = deep_dup(v) }
      when Array then node.map { |v| deep_dup(v) }
      else node
      end
    end
  end
end
