//! zig build dist: writes SHA256SUMS for the files of zig-out/dist.
//! Arguments: output path, then pairs of (directory under dist, file path).
//! Each line is "<sha256 hex>  <directory>/<basename>", sorted by name.

const std = @import("std");
const assert = std.debug.assert;

const entries_max = 64;
const file_bytes_max = 256 * 1024 * 1024;

const Entry = struct { name: []const u8, digest: [std.crypto.hash.sha2.Sha256.digest_length]u8 };

fn lessThan(_: void, a: Entry, b: Entry) bool {
    return std.mem.lessThan(u8, a.name, b.name);
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    if (args.len < 2 or (args.len - 2) % 2 != 0) return error.Usage;
    var entries: [entries_max]Entry = undefined;
    const count = (args.len - 2) / 2;
    if (count > entries_max) return error.TooManyFiles;
    for (entries[0..count], 0..) |*entry, index| {
        const directory = args[2 + 2 * index];
        const path = args[3 + 2 * index];
        const prefix = "dist/";
        const relative = if (std.mem.startsWith(u8, directory, prefix)) directory[prefix.len..] else directory;
        entry.name = try std.fmt.allocPrint(arena, "{s}/{s}", .{ relative, std.fs.path.basename(path) });
        const bytes = try std.Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(file_bytes_max));
        std.crypto.hash.sha2.Sha256.hash(bytes, &entry.digest, .{});
    }
    std.mem.sort(Entry, entries[0..count], {}, lessThan);
    var out: std.ArrayList(u8) = .empty;
    for (entries[0..count]) |entry| {
        try out.print(arena, "{x}  {s}\n", .{ entry.digest, entry.name });
    }
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = args[1], .data = out.items });
}
