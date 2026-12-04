# frozen_string_literal: true

module FastSLHDSA
  # One of the 12 FIPS 205 parameter sets. Instances are the constants
  # below; methods accept them or their symbol (:sha2_128s and so on).
  class ParameterSet
    attr_reader :symbol, :name, :public_key_bytes, :secret_key_bytes, :seed_bytes, :signature_bytes

    def initialize(symbol, id, name, n, signature_bytes)
      @symbol = symbol
      @id = id
      @name = name
      @public_key_bytes = 2 * n
      @secret_key_bytes = 4 * n
      @seed_bytes = 3 * n
      @signature_bytes = signature_bytes
      freeze
    end
    private_class_method :new

    def to_s = name
    def inspect = "#<FastSLHDSA::ParameterSet #{name}>"
    def to_sym = symbol

    # The library's integer for this set (FASTSLHDSA_SHA2_128S = 1, ...).
    def native_id = @id

    # (symbol, id, name, n, signature bytes): FIPS 205 table 2.
    TABLE = [
      [:sha2_128s, 1, "SLH-DSA-SHA2-128s", 16, 7_856],
      [:sha2_128f, 2, "SLH-DSA-SHA2-128f", 16, 17_088],
      [:sha2_192s, 3, "SLH-DSA-SHA2-192s", 24, 16_224],
      [:sha2_192f, 4, "SLH-DSA-SHA2-192f", 24, 35_664],
      [:sha2_256s, 5, "SLH-DSA-SHA2-256s", 32, 29_792],
      [:sha2_256f, 6, "SLH-DSA-SHA2-256f", 32, 49_856],
      [:shake_128s, 7, "SLH-DSA-SHAKE-128s", 16, 7_856],
      [:shake_128f, 8, "SLH-DSA-SHAKE-128f", 16, 17_088],
      [:shake_192s, 9, "SLH-DSA-SHAKE-192s", 24, 16_224],
      [:shake_192f, 10, "SLH-DSA-SHAKE-192f", 24, 35_664],
      [:shake_256s, 11, "SLH-DSA-SHAKE-256s", 32, 29_792],
      [:shake_256f, 12, "SLH-DSA-SHAKE-256f", 32, 49_856]
    ].freeze
    private_constant :TABLE

    ALL = TABLE.map { |row| new(*row) }.freeze
    ALL.each { |set| const_set(set.symbol.to_s.upcase, set) }
    BY_SYMBOL = ALL.to_h { |set| [set.symbol, set] }.freeze
    BY_NAME = ALL.to_h { |set| [set.name, set] }.freeze
    private_constant :BY_SYMBOL, :BY_NAME

    # The documented default.
    DEFAULT = SHA2_128S

    def self.all = ALL

    # The set named exactly like FIPS 205 ("SLH-DSA-SHA2-128s").
    def self.from_name(name)
      raise TypeError, "parameter set name must be a String" unless name.is_a?(String)

      BY_NAME.fetch(name) { raise InvalidArgumentError, "unknown parameter set name #{name.inspect}" }
    end

    # A ParameterSet or its Symbol; anything else (including Integers) raises.
    def self.coerce(value)
      case value
      when ParameterSet then value
      when Symbol
        BY_SYMBOL.fetch(value) do
          raise InvalidArgumentError, "unknown parameter set #{value.inspect}; one of #{BY_SYMBOL.keys.join(", ")}"
        end
      else
        raise TypeError, "parameter set must be a FastSLHDSA::ParameterSet or a Symbol such as :sha2_128s, " \
                         "not #{value.class}"
      end
    end
  end

  # The hash function of HashSLH-DSA (pre-hash) signing, FIPS 205 section 10.2.
  class PreHash
    attr_reader :symbol, :name

    def initialize(symbol, id, name)
      @symbol = symbol
      @id = id
      @name = name
      freeze
    end
    private_class_method :new

    def to_s = name
    def inspect = "#<FastSLHDSA::PreHash #{name}>"
    def to_sym = symbol
    def native_id = @id

    TABLE = [
      [:sha2_256, 1, "SHA2-256"], [:sha2_384, 2, "SHA2-384"], [:sha2_512, 3, "SHA2-512"],
      [:sha2_224, 4, "SHA2-224"], [:sha2_512_224, 5, "SHA2-512/224"], [:sha2_512_256, 6, "SHA2-512/256"],
      [:sha3_224, 7, "SHA3-224"], [:sha3_256, 8, "SHA3-256"], [:sha3_384, 9, "SHA3-384"],
      [:sha3_512, 10, "SHA3-512"], [:shake_128, 11, "SHAKE-128"], [:shake_256, 12, "SHAKE-256"]
    ].freeze
    private_constant :TABLE

    ALL = TABLE.map { |row| new(*row) }.freeze
    ALL.each { |hash| const_set(hash.symbol.to_s.upcase, hash) }
    BY_SYMBOL = ALL.to_h { |hash| [hash.symbol, hash] }.freeze
    private_constant :BY_SYMBOL

    def self.all = ALL

    # The function named like ACVP / FIPS 205 ("SHA2-256", "SHAKE-128", ...).
    def self.from_name(name)
      raise TypeError, "pre-hash name must be a String" unless name.is_a?(String)

      ALL.find { |hash| hash.name == name } || raise(InvalidArgumentError, "unknown pre-hash name #{name.inspect}")
    end

    def self.coerce(value)
      case value
      when PreHash then value
      when Symbol
        BY_SYMBOL.fetch(value) do
          raise InvalidArgumentError, "unknown pre-hash #{value.inspect}; one of #{BY_SYMBOL.keys.join(", ")}"
        end
      else
        raise TypeError, "pre-hash must be a FastSLHDSA::PreHash or a Symbol such as :sha2_256, not #{value.class}"
      end
    end
  end
end
