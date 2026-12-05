//! zig build test-ffi: the shared library exports exactly the symbols of
//! tests/ffi/symbols.txt, and the header declares exactly those functions.
//! Arguments: the ELF shared library, symbols.txt, fastslhdsa.h.

const std = @import("std");
const elf = std.elf;

/// Debug builds of the library carry hundreds of MiB of debug information.
const file_bytes_max = 1024 * 1024 * 1024;
const names_max = 256;
const sht_dynsym = 11;
const stb_global = 1;
const stb_weak = 2;
const stv_default = 0;

const Names = struct {
    items: [names_max][]const u8 = undefined,
    len: usize = 0,

    fn add(names: *Names, name: []const u8) !void {
        for (names.items[0..names.len]) |existing| {
            if (std.mem.eql(u8, existing, name)) return;
        }
        if (names.len == names_max) return error.TooManySymbols;
        names.items[names.len] = name;
        names.len += 1;
    }

    fn sorted(names: *Names) []const []const u8 {
        std.mem.sort([]const u8, names.items[0..names.len], {}, lessThan);
        return names.items[0..names.len];
    }
};

fn lessThan(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.lessThan(u8, a, b);
}

fn structAt(comptime T: type, bytes: []const u8, offset: usize) !T {
    if (offset + @sizeOf(T) > bytes.len) return error.Truncated;
    return std.mem.bytesToValue(T, bytes[offset..][0..@sizeOf(T)]);
}

fn exported(bytes: []const u8, names: *Names) !void {
    if (!std.mem.eql(u8, bytes[0..4], elf.MAGIC)) return error.NotElf;
    const header = try structAt(elf.Elf64_Ehdr, bytes, 0);
    for (0..header.e_shnum) |index| {
        const section = try structAt(elf.Elf64_Shdr, bytes, header.e_shoff + index * header.e_shentsize);
        if (section.sh_type != sht_dynsym) continue;
        const strings = try structAt(elf.Elf64_Shdr, bytes, header.e_shoff + section.sh_link * header.e_shentsize);
        const count = section.sh_size / @sizeOf(elf.Elf64_Sym);
        for (0..count) |symbol_index| {
            const symbol = try structAt(elf.Elf64_Sym, bytes, section.sh_offset + symbol_index * @sizeOf(elf.Elf64_Sym));
            if (symbol.st_shndx == 0 or symbol.st_name == 0) continue;
            const bind = symbol.st_bind();
            if (bind != stb_global and bind != stb_weak) continue;
            if (symbol.st_other & 3 != stv_default) continue;
            const start = strings.sh_offset + symbol.st_name;
            const name = std.mem.sliceTo(bytes[start..], 0);
            try names.add(name);
        }
    }
}

fn listed(bytes: []const u8, names: *Names) !void {
    var lines = std.mem.tokenizeAny(u8, bytes, "\n\r");
    while (lines.next()) |line| {
        const trimmed = std.mem.trim(u8, line, " \t");
        if (trimmed.len == 0 or trimmed[0] == '#') continue;
        try names.add(trimmed);
    }
}

/// Function names declared in the header: "fastslhdsa_<name>(" at a word start.
fn declared(bytes: []const u8, names: *Names) !void {
    const prefix = "fastslhdsa_";
    var index: usize = 0;
    while (std.mem.indexOfPos(u8, bytes, index, prefix)) |start| {
        var end = start + prefix.len;
        while (end < bytes.len and (std.ascii.isAlphanumeric(bytes[end]) or bytes[end] == '_')) end += 1;
        const word_start = start == 0 or !(std.ascii.isAlphanumeric(bytes[start - 1]) or bytes[start - 1] == '_');
        if (word_start and end < bytes.len and bytes[end] == '(') try names.add(bytes[start..end]);
        index = end;
    }
}

fn expectSame(what: []const u8, expected: []const []const u8, actual: []const []const u8) !void {
    var same = expected.len == actual.len;
    if (same) for (expected, actual) |a, b| {
        if (!std.mem.eql(u8, a, b)) same = false;
    };
    if (same) return;
    std.debug.print("{s} differs from tests/ffi/symbols.txt\n  expected:", .{what});
    for (expected) |name| std.debug.print(" {s}", .{name});
    std.debug.print("\n  actual:  ", .{});
    for (actual) |name| std.debug.print(" {s}", .{name});
    std.debug.print("\n", .{});
    return error.SymbolsDiffer;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 4) return error.Usage;
    const cwd = std.Io.Dir.cwd();
    var exports: Names = .{};
    try exported(try cwd.readFileAlloc(io, args[1], arena, .limited(file_bytes_max)), &exports);
    var list: Names = .{};
    try listed(try cwd.readFileAlloc(io, args[2], arena, .limited(file_bytes_max)), &list);
    var header: Names = .{};
    try declared(try cwd.readFileAlloc(io, args[3], arena, .limited(file_bytes_max)), &header);
    const expected = list.sorted();
    try expectSame("exported symbols", expected, exports.sorted());
    try expectSame("header declarations", expected, header.sorted());
}
