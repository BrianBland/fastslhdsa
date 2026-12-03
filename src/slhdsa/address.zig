//! ADRS (FIPS 205 section 4.2) and its 22-byte SHA2 compression ADRSc (section 11.2).

const std = @import("std");
const assert = std.debug.assert;

pub const bytes_full = 32;
pub const bytes_compressed = 22;

pub const Type = enum(u32) {
    wots_hash = 0,
    wots_pk = 1,
    tree = 2,
    fors_tree = 3,
    fors_roots = 4,
    wots_prf = 5,
    fors_prf = 6,
};

/// Words 1..3 of ADRS hold, per type: key pair address; chain address or
/// tree height; hash address or tree index.
pub const Address = struct {
    layer: u32 = 0,
    tree: u64 = 0,
    type: Type = .wots_hash,
    key_pair: u32 = 0,
    chain_or_height: u32 = 0,
    hash_or_index: u32 = 0,

    pub fn setLayerAddress(self: *Address, layer: u32) void {
        self.layer = layer;
    }

    pub fn setTreeAddress(self: *Address, tree: u64) void {
        self.tree = tree;
    }

    /// setTypeAndClear: the three words after the type become zero.
    pub fn setTypeAndClear(self: *Address, address_type: Type) void {
        self.type = address_type;
        self.key_pair = 0;
        self.chain_or_height = 0;
        self.hash_or_index = 0;
    }

    pub fn setKeyPairAddress(self: *Address, key_pair: u32) void {
        self.key_pair = key_pair;
    }

    pub fn getKeyPairAddress(self: *const Address) u32 {
        return self.key_pair;
    }

    pub fn setChainAddress(self: *Address, chain: u32) void {
        assert(self.type == .wots_hash or self.type == .wots_prf);
        self.chain_or_height = chain;
    }

    pub fn setTreeHeight(self: *Address, height: u32) void {
        assert(self.type == .tree or self.type == .fors_tree);
        self.chain_or_height = height;
    }

    pub fn setHashAddress(self: *Address, hash: u32) void {
        assert(self.type == .wots_hash);
        self.hash_or_index = hash;
    }

    pub fn setTreeIndex(self: *Address, index: u32) void {
        assert(self.type == .tree or self.type == .fors_tree or self.type == .fors_prf);
        self.hash_or_index = index;
    }

    pub fn getTreeIndex(self: *const Address) u32 {
        return self.hash_or_index;
    }

    pub fn toBytes(self: *const Address, out: *[bytes_full]u8) void {
        std.mem.writeInt(u32, out[0..4], self.layer, .big);
        std.mem.writeInt(u32, out[4..8], 0, .big);
        std.mem.writeInt(u64, out[8..16], self.tree, .big);
        std.mem.writeInt(u32, out[16..20], @backingInt(self.type), .big);
        self.writeWords(out[20..32]);
    }

    /// ADRSc = ADRS[3] || ADRS[8:16] || ADRS[19] || ADRS[20:32].
    pub fn toCompressed(self: *const Address, out: *[bytes_compressed]u8) void {
        assert(self.layer <= std.math.maxInt(u8));
        out[0] = @intCast(self.layer);
        std.mem.writeInt(u64, out[1..9], self.tree, .big);
        out[9] = @intCast(@backingInt(self.type));
        self.writeWords(out[10..22]);
    }

    fn writeWords(self: *const Address, out: *[12]u8) void {
        std.mem.writeInt(u32, out[0..4], self.key_pair, .big);
        std.mem.writeInt(u32, out[4..8], self.chain_or_height, .big);
        std.mem.writeInt(u32, out[8..12], self.hash_or_index, .big);
    }
};

test "compressed ADRS takes bytes 3, 8..16, 19 and 20..32 of the full ADRS" {
    var address: Address = .{};
    address.setLayerAddress(6);
    address.setTreeAddress(0x0011_2233_4455_6677);
    address.setTypeAndClear(.tree);
    address.setKeyPairAddress(0x0102_0304);
    address.setTreeHeight(0x0506_0708);
    address.setTreeIndex(0x090a_0b0c);
    var full: [bytes_full]u8 = undefined;
    address.toBytes(&full);
    var compressed: [bytes_compressed]u8 = undefined;
    address.toCompressed(&compressed);
    try std.testing.expectEqual(full[3], compressed[0]);
    try std.testing.expectEqualSlices(u8, full[8..16], compressed[1..9]);
    try std.testing.expectEqual(full[19], compressed[9]);
    try std.testing.expectEqualSlices(u8, full[20..32], compressed[10..22]);
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0, 6, 0, 0, 0, 0 }, full[0..8]);
    try std.testing.expectEqualSlices(u8, &.{ 6, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 2 }, compressed[0..10]);
}

test "setTypeAndClear zeroes key pair, chain/height and hash/index" {
    var address: Address = .{};
    address.setTypeAndClear(.wots_hash);
    address.setKeyPairAddress(7);
    address.setChainAddress(8);
    address.setHashAddress(9);
    address.setLayerAddress(3);
    address.setTreeAddress(5);
    address.setTypeAndClear(.wots_pk);
    var full: [bytes_full]u8 = undefined;
    address.toBytes(&full);
    try std.testing.expectEqualSlices(u8, &@as([12]u8, @splat(0)), full[20..32]);
    try std.testing.expectEqual(3, full[3]);
    try std.testing.expectEqual(5, full[15]);
    try std.testing.expectEqual(1, full[19]);
}
