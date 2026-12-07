const std = @import("std");

pub const MAX_HTTP_HEADER_LEN: usize = 4096;

pub const RESPONSE_101 =
    "HTTP/1.1 101 Switching Protocols\r\n" ++
    "Connection: Upgrade\r\n" ++
    "Upgrade: websocket\r\n" ++
    "\r\n";

pub const RESPONSE_400 =
    "HTTP/1.1 400 Bad Request\r\n" ++
    "Content-Length: 0\r\n" ++
    "Connection: close\r\n" ++
    "\r\n";

pub const RESPONSE_404 =
    "HTTP/1.1 404 Not Found\r\n" ++
    "Content-Length: 0\r\n" ++
    "Connection: close\r\n" ++
    "\r\n";

pub const Error = error{
    BufferTooSmall,
    InvalidState,
    MalformedHttp,
    UpgradeFailed,
};

pub const ClientFeedResult = union(enum) {
    need_more,
    done: usize,
    err: Error,
};

pub const ServerFeedResult = union(enum) {
    need_more,
    done: usize,
    reject: u16,
};

pub fn rejectResponse(status: u16) []const u8 {
    return switch (status) {
        404 => RESPONSE_404,
        else => RESPONSE_400,
    };
}

pub fn buildClientRequest(out: []u8, path: []const u8, host: []const u8) Error![]const u8 {
    const req_path = if (path.len == 0) "/" else path;
    const req_host = if (host.len == 0) "localhost" else host;
    return std.fmt.bufPrint(
        out,
        "GET {s} HTTP/1.1\r\nHost: {s}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
        .{ req_path, req_host },
    ) catch return Error.BufferTooSmall;
}

pub fn ClientParserCap(comptime cap: usize) type {
    return struct {
        const Self = @This();
        buf: [cap]u8 = undefined,
        len: usize = 0,
        done: bool = false,

        pub fn init() Self {
            return .{};
        }

        pub fn feed(self: *Self, data: []const u8) ClientFeedResult {
            if (self.done) return .{ .err = Error.InvalidState };
            if (data.len == 0) return .need_more;

            const prev_len = self.len;
            const copy_len = @min(data.len, cap - prev_len);
            @memcpy(self.buf[prev_len .. prev_len + copy_len], data[0..copy_len]);
            self.len += copy_len;

            const search_start = if (prev_len >= 3) prev_len - 3 else 0;
            const rel_end = std.mem.indexOf(u8, self.buf[search_start..self.len], "\r\n\r\n") orelse {
                if (self.len >= cap) return .{ .err = Error.MalformedHttp };
                return .need_more;
            };

            const header_end = search_start + rel_end + 4;
            const consumed = header_end - prev_len;
            validateClient101(self.buf[0..header_end]) catch |e| return .{ .err = e };
            self.done = true;
            return .{ .done = consumed };
        }
    };
}

pub const ClientParser = ClientParserCap(MAX_HTTP_HEADER_LEN);

pub fn ServerParserCap(comptime cap: usize) type {
    return struct {
        const Self = @This();
        buf: [cap]u8 = undefined,
        len: usize = 0,
        done: bool = false,

        pub fn init() Self {
            return .{};
        }

        pub fn feed(
            self: *Self,
            data: []const u8,
            expected_path: []const u8,
            expected_host: ?[]const u8,
        ) ServerFeedResult {
            if (self.done) return .{ .reject = 400 };
            if (data.len == 0) return .need_more;

            const prev_len = self.len;
            const copy_len = @min(data.len, cap - prev_len);
            @memcpy(self.buf[prev_len .. prev_len + copy_len], data[0..copy_len]);
            self.len += copy_len;

            const search_start = if (prev_len >= 3) prev_len - 3 else 0;
            const rel_end = std.mem.indexOf(u8, self.buf[search_start..self.len], "\r\n\r\n") orelse {
                if (self.len >= cap) return .{ .reject = 400 };
                return .need_more;
            };

            const header_end = search_start + rel_end + 4;
            const consumed = header_end - prev_len;
            if (validateServerRequest(self.buf[0..header_end], expected_path, expected_host)) |status| {
                return .{ .reject = status };
            }
            self.done = true;
            return .{ .done = consumed };
        }
    };
}

pub const ServerParser = ServerParserCap(MAX_HTTP_HEADER_LEN);

fn validateClient101(raw: []const u8) Error!void {
    const first_crlf = std.mem.indexOf(u8, raw, "\r\n") orelse return Error.MalformedHttp;
    const status_line = raw[0..first_crlf];
    if (!std.mem.startsWith(u8, status_line, "HTTP/1.1 101")) {
        return Error.UpgradeFailed;
    }
    if (status_line.len > 12 and status_line[12] != ' ') {
        return Error.MalformedHttp;
    }

    var has_conn_upgrade = false;
    var has_upgrade_ws = false;
    var rest = raw[first_crlf + 2 ..];
    while (rest.len > 0) {
        const line_end = std.mem.indexOf(u8, rest, "\r\n") orelse break;
        const line = rest[0..line_end];
        rest = rest[line_end + 2 ..];
        if (line.len == 0) break;

        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return Error.MalformedHttp;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const val = std.mem.trim(u8, line[colon + 1 ..], " \t");

        if (std.ascii.eqlIgnoreCase(name, "Connection")) {
            if (headerContainsToken(val, "upgrade")) has_conn_upgrade = true;
        } else if (std.ascii.eqlIgnoreCase(name, "Upgrade")) {
            if (std.ascii.eqlIgnoreCase(val, "websocket")) has_upgrade_ws = true;
        }
    }

    if (!has_conn_upgrade or !has_upgrade_ws) return Error.UpgradeFailed;
}

fn validateServerRequest(raw: []const u8, expected_path: []const u8, expected_host: ?[]const u8) ?u16 {
    const first_crlf = std.mem.indexOf(u8, raw, "\r\n") orelse return 400;
    const req_line = raw[0..first_crlf];

    var parts = std.mem.splitScalar(u8, req_line, ' ');
    const method = parts.next() orelse return 400;
    const target = parts.next() orelse return 400;
    const version = parts.next() orelse return 400;
    if (parts.next() != null) return 400;

    if (!std.mem.eql(u8, method, "GET")) return 400;
    if (!std.mem.eql(u8, version, "HTTP/1.1")) return 400;

    const req_path = if (std.mem.indexOfScalar(u8, target, '?')) |q| target[0..q] else target;
    const norm_expected = if (expected_path.len == 0) "/" else expected_path;
    if (!std.mem.eql(u8, req_path, norm_expected)) return 404;

    var has_conn_upgrade = false;
    var has_upgrade_ws = false;
    var has_host = false;
    var host_ok = expected_host == null;

    var rest = raw[first_crlf + 2 ..];
    while (rest.len > 0) {
        const line_end = std.mem.indexOf(u8, rest, "\r\n") orelse break;
        const line = rest[0..line_end];
        rest = rest[line_end + 2 ..];
        if (line.len == 0) break;

        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return 400;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const val = std.mem.trim(u8, line[colon + 1 ..], " \t");

        if (std.ascii.eqlIgnoreCase(name, "Connection")) {
            if (headerContainsToken(val, "upgrade")) has_conn_upgrade = true;
        } else if (std.ascii.eqlIgnoreCase(name, "Upgrade")) {
            if (std.ascii.eqlIgnoreCase(val, "websocket")) has_upgrade_ws = true;
        } else if (std.ascii.eqlIgnoreCase(name, "Host")) {
            has_host = true;
            if (expected_host) |eh| {
                if (std.ascii.eqlIgnoreCase(val, eh)) host_ok = true;
            }
        }
    }

    if (!has_host or !host_ok) return 400;
    if (!has_conn_upgrade or !has_upgrade_ws) return 400;
    return null;
}

pub fn headerContainsToken(header_val: []const u8, token: []const u8) bool {
    var it = std.mem.splitScalar(u8, header_val, ',');
    while (it.next()) |item| {
        const trimmed = std.mem.trim(u8, item, " \t");
        if (std.ascii.eqlIgnoreCase(trimmed, token)) return true;
    }
    return false;
}
