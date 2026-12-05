const std = @import("std");
const capability = @import("../core/capability.zig");
const user_registry = @import("../core/user_registry.zig");
const command_queue = @import("../runtime/command_queue.zig");
const vless = @import("../protocol/vless.zig");

pub const MAX_REQUEST_BYTES: usize = 8192;
pub const MAX_RESPONSE_BYTES: usize = 16384;
pub const PARSE_SCRATCH_BYTES: usize = 32 * 1024;
pub const MAX_STATS_ITEMS: usize = 128;

pub const ErrorCode = enum(i32) {
    parse_error = -32700,
    invalid_request = -32600,
    method_not_found = -32601,
    invalid_params = -32602,
    internal_error = -32603,
};

pub const RequestId = union(enum) {
    none,
    null_id,
    integer: i64,
    string: []const u8,
};

pub const UserAddParams = struct {
    user_id: u128,
    name: []const u8,
    uuid: [16]u8,
    flow: capability.Flow,
};

pub const UserIdParams = struct {
    user_id: u128,
};

pub const UserUpdateParams = struct {
    user_id: u128,
    uuid: [16]u8,
    flow: capability.Flow,
    evict_existing: bool,
};

pub const StatsGetParams = struct {
    user_id: ?u128,
};

pub const MethodCall = union(enum) {
    user_add: UserAddParams,
    user_remove: UserIdParams,
    user_enable: UserIdParams,
    user_disable: UserIdParams,
    user_update: UserUpdateParams,
    stats_get: StatsGetParams,
    config_reload: void,
};

pub const ParsedRequest = struct {
    id: RequestId,
    call: MethodCall,
};

pub const ParseOutcome = union(enum) {
    ok: ParsedRequest,
    err: struct {
        id: RequestId,
        code: ErrorCode,
        message: []const u8,
    },
};

pub fn parseRequest(scratch_alloc: std.mem.Allocator, raw: []const u8) ParseOutcome {
    if (raw.len == 0 or raw.len > MAX_REQUEST_BYTES) {
        return .{ .err = .{
            .id = .null_id,
            .code = .invalid_request,
            .message = "empty or oversized request",
        } };
    }

    const parsed_val = std.json.parseFromSliceLeaky(std.json.Value, scratch_alloc, raw, .{}) catch |err| {
        return switch (err) {
            error.OutOfMemory => .{ .err = .{
                .id = .null_id,
                .code = .invalid_request,
                .message = "request exceeds parser memory bound",
            } },
            else => .{ .err = .{
                .id = .null_id,
                .code = .parse_error,
                .message = "invalid JSON",
            } },
        };
    };

    const obj = switch (parsed_val) {
        .object => |o| o,
        else => return .{ .err = .{
            .id = .null_id,
            .code = .invalid_request,
            .message = "request must be a JSON object",
        } },
    };

    const id: RequestId = if (obj.get("id")) |id_val| switch (id_val) {
        .null => .null_id,
        .integer => |n| .{ .integer = n },
        .string => |s| .{ .string = s },
        else => return .{ .err = .{
            .id = .null_id,
            .code = .invalid_request,
            .message = "invalid id type",
        } },
    } else .none;

    const ver_val = obj.get("jsonrpc") orelse return .{ .err = .{
        .id = id,
        .code = .invalid_request,
        .message = "missing jsonrpc version",
    } };
    switch (ver_val) {
        .string => |s| if (!std.mem.eql(u8, s, "2.0")) {
            return .{ .err = .{
                .id = id,
                .code = .invalid_request,
                .message = "unsupported jsonrpc version",
            } };
        },
        else => return .{ .err = .{
            .id = id,
            .code = .invalid_request,
            .message = "invalid jsonrpc version",
        } },
    }

    const method_val = obj.get("method") orelse return .{ .err = .{
        .id = id,
        .code = .invalid_request,
        .message = "missing method",
    } };
    const method = switch (method_val) {
        .string => |s| s,
        else => return .{ .err = .{
            .id = id,
            .code = .invalid_request,
            .message = "method must be a string",
        } },
    };

    const params_val = obj.get("params");

    if (std.mem.eql(u8, method, "user.add")) {
        const p = parseUserAdd(params_val) orelse return invalidParams(id);
        return .{ .ok = .{ .id = id, .call = .{ .user_add = p } } };
    }
    if (std.mem.eql(u8, method, "user.remove")) {
        const p = parseUserIdOnly(params_val) orelse return invalidParams(id);
        return .{ .ok = .{ .id = id, .call = .{ .user_remove = p } } };
    }
    if (std.mem.eql(u8, method, "user.enable")) {
        const p = parseUserIdOnly(params_val) orelse return invalidParams(id);
        return .{ .ok = .{ .id = id, .call = .{ .user_enable = p } } };
    }
    if (std.mem.eql(u8, method, "user.disable")) {
        const p = parseUserIdOnly(params_val) orelse return invalidParams(id);
        return .{ .ok = .{ .id = id, .call = .{ .user_disable = p } } };
    }
    if (std.mem.eql(u8, method, "user.update")) {
        const p = parseUserUpdate(params_val) orelse return invalidParams(id);
        return .{ .ok = .{ .id = id, .call = .{ .user_update = p } } };
    }
    if (std.mem.eql(u8, method, "stats.get")) {
        const p = parseStatsGet(params_val) orelse return invalidParams(id);
        return .{ .ok = .{ .id = id, .call = .{ .stats_get = p } } };
    }
    if (std.mem.eql(u8, method, "config.reload")) {
        if (params_val) |pv| {
            switch (pv) {
                .null, .object => {},
                else => return invalidParams(id),
            }
        }
        return .{ .ok = .{ .id = id, .call = .config_reload } };
    }

    return .{ .err = .{
        .id = id,
        .code = .method_not_found,
        .message = "method not found",
    } };
}

fn invalidParams(id: RequestId) ParseOutcome {
    return .{ .err = .{
        .id = id,
        .code = .invalid_params,
        .message = "invalid params",
    } };
}

fn parseUserAdd(params_val: ?std.json.Value) ?UserAddParams {
    const pv = params_val orelse return null;
    const obj = switch (pv) {
        .object => |o| o,
        else => return null,
    };

    const user_id = parseUserIdField(obj.get("user_id") orelse return null) orelse return null;
    const name = switch (obj.get("name") orelse return null) {
        .string => |s| s,
        else => return null,
    };
    if (name.len == 0 or name.len > user_registry.MAX_NAME_LEN) return null;

    const uuid_str = switch (obj.get("uuid") orelse return null) {
        .string => |s| s,
        else => return null,
    };
    const uuid = vless.parseUuid(uuid_str) catch return null;

    const flow = parseFlowField(obj.get("flow")) orelse return null;

    return .{
        .user_id = user_id,
        .name = name,
        .uuid = uuid,
        .flow = flow,
    };
}

fn parseUserIdOnly(params_val: ?std.json.Value) ?UserIdParams {
    const pv = params_val orelse return null;
    const obj = switch (pv) {
        .object => |o| o,
        else => return null,
    };
    const user_id = parseUserIdField(obj.get("user_id") orelse return null) orelse return null;
    return .{ .user_id = user_id };
}

fn parseUserUpdate(params_val: ?std.json.Value) ?UserUpdateParams {
    const pv = params_val orelse return null;
    const obj = switch (pv) {
        .object => |o| o,
        else => return null,
    };

    const user_id = parseUserIdField(obj.get("user_id") orelse return null) orelse return null;
    const uuid_str = switch (obj.get("uuid") orelse return null) {
        .string => |s| s,
        else => return null,
    };
    const uuid = vless.parseUuid(uuid_str) catch return null;
    const flow = parseFlowField(obj.get("flow")) orelse return null;

    const evict_existing: bool = if (obj.get("evict_existing")) |ev| switch (ev) {
        .bool => |b| b,
        else => return null,
    } else false;

    return .{
        .user_id = user_id,
        .uuid = uuid,
        .flow = flow,
        .evict_existing = evict_existing,
    };
}

fn parseStatsGet(params_val: ?std.json.Value) ?StatsGetParams {
    const pv = params_val orelse return .{ .user_id = null };
    switch (pv) {
        .null => return .{ .user_id = null },
        .object => |obj| {
            const uid_val = obj.get("user_id") orelse return .{ .user_id = null };
            if (uid_val == .null) return .{ .user_id = null };
            const uid = parseUserIdField(uid_val) orelse return null;
            return .{ .user_id = uid };
        },
        else => return null,
    }
}

fn parseUserIdField(val: std.json.Value) ?u128 {
    return switch (val) {
        .integer => |n| if (n >= 0) @intCast(n) else null,
        .string => |s| std.fmt.parseInt(u128, s, 0) catch null,
        else => null,
    };
}

fn parseFlowField(val_opt: ?std.json.Value) ?capability.Flow {
    const val = val_opt orelse return .none;
    const s = switch (val) {
        .string => |str| str,
        else => return null,
    };
    if (std.mem.eql(u8, s, "none")) return .none;
    if (std.mem.eql(u8, s, "vision")) return .vision;
    return null;
}

pub fn encodeSuccess(buf: []u8, id: RequestId, result_json: []const u8) ![]const u8 {
    var w = std.Io.Writer.fixed(buf);
    try w.writeAll("{\"jsonrpc\":\"2.0\",\"id\":");
    try writeId(&w, id);
    try w.writeAll(",\"result\":");
    try w.writeAll(result_json);
    try w.writeAll("}\n");
    return w.buffered();
}

pub fn encodeError(buf: []u8, id: RequestId, code: ErrorCode, message: []const u8) ![]const u8 {
    var w = std.Io.Writer.fixed(buf);
    try w.writeAll("{\"jsonrpc\":\"2.0\",\"id\":");
    try writeId(&w, id);
    try w.print(",\"error\":{{\"code\":{d},\"message\":{f}}}}}\n", .{
        @backingInt(code),
        std.json.fmt(message, .{}),
    });
    return w.buffered();
}

fn writeId(w: *std.Io.Writer, id: RequestId) !void {
    switch (id) {
        .none, .null_id => try w.writeAll("null"),
        .integer => |n| try w.print("{d}", .{n}),
        .string => |s| try w.print("{f}", .{std.json.fmt(s, .{})}),
    }
}

/// Parses and dispatches a single JSON-RPC 2.0 request line against `registry` and `cmd_queue`.
/// Returns `null` only for valid notifications (requests without `"id"`).
pub fn dispatch(
    registry: *user_registry.UserRegistry,
    cmd_queue: *command_queue.CommandQueue,
    raw: []const u8,
    resp_buf: []u8,
) ?[]const u8 {
    var scratch: [PARSE_SCRATCH_BYTES]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&scratch);

    const req = switch (parseRequest(fba.allocator(), raw)) {
        .ok => |r| r,
        .err => |e| {
            return encodeError(resp_buf, e.id, e.code, e.message) catch null;
        },
    };

    var result_buf: [MAX_RESPONSE_BYTES]u8 = undefined;
    const result_json = executeCall(registry, cmd_queue, req.call, &result_buf) catch |err| {
        if (req.id == .none) return null;
        const mapped = mapExecError(err);
        return encodeError(resp_buf, req.id, mapped.code, mapped.msg) catch null;
    };

    if (req.id == .none) return null;
    return encodeSuccess(resp_buf, req.id, result_json) catch
        (encodeError(resp_buf, req.id, .internal_error, "response buffer too small") catch null);
}

fn executeCall(
    registry: *user_registry.UserRegistry,
    cmd_queue: *command_queue.CommandQueue,
    call: MethodCall,
    out_buf: []u8,
) ![]const u8 {
    var w = std.Io.Writer.fixed(out_buf);
    switch (call) {
        .user_add => |p| {
            try registry.addUser(p.user_id, p.name, p.uuid, p.flow);
            try w.writeAll("{\"ok\":true}");
        },
        .user_remove => |p| {
            const ev = try registry.removeUser(p.user_id);
            try cmd_queue.push(.{ .evict_user = .{
                .user_id = ev.user_id,
                .target_epoch = ev.target_epoch,
            } });
            try w.print("{{\"ok\":true,\"evicted_epoch\":{d}}}", .{ev.target_epoch});
        },
        .user_enable => |p| {
            try registry.enableUser(p.user_id);
            try w.writeAll("{\"ok\":true}");
        },
        .user_disable => |p| {
            const ev = try registry.disableUser(p.user_id);
            try cmd_queue.push(.{ .evict_user = .{
                .user_id = ev.user_id,
                .target_epoch = ev.target_epoch,
            } });
            try w.print("{{\"ok\":true,\"evicted_epoch\":{d}}}", .{ev.target_epoch});
        },
        .user_update => |p| {
            if (try registry.updateUser(p.user_id, p.uuid, p.flow, p.evict_existing)) |ev| {
                try cmd_queue.push(.{ .evict_user = .{
                    .user_id = ev.user_id,
                    .target_epoch = ev.target_epoch,
                } });
                try w.print("{{\"ok\":true,\"evicted_epoch\":{d}}}", .{ev.target_epoch});
            } else {
                try w.writeAll("{\"ok\":true}");
            }
        },
        .stats_get => |p| {
            if (p.user_id) |uid| {
                const st = registry.getStats(uid) orelse return error.UserNotFound;
                try writeUserStats(&w, &st);
            } else {
                var stats_arr: [MAX_STATS_ITEMS]user_registry.UserStats = undefined;
                const res = registry.collectStats(&stats_arr);
                try w.print("{{\"total\":{d},\"users\":[", .{res.total});
                for (stats_arr[0..res.count], 0..) |*st, idx| {
                    if (idx > 0) try w.writeByte(',');
                    try writeUserStats(&w, st);
                }
                try w.writeAll("]}");
            }
        },
        .config_reload => {
            try cmd_queue.push(.reload_config);
            try w.writeAll("{\"ok\":true}");
        },
    }
    return w.buffered();
}

fn writeUserStats(w: *std.Io.Writer, st: *const user_registry.UserStats) !void {
    try w.print(
        "{{\"user_id\":\"{d}\",\"name\":{f},\"status\":\"{s}\",\"revocation_epoch\":{d},\"active_conns\":{d},\"bytes_up\":{d},\"bytes_down\":{d}}}",
        .{
            st.user_id,
            std.json.fmt(st.nameSlice(), .{}),
            @tagName(st.status),
            st.revocation_epoch,
            st.active_conns,
            st.bytes_up,
            st.bytes_down,
        },
    );
}

fn mapExecError(err: anyerror) struct { code: ErrorCode, msg: []const u8 } {
    return switch (err) {
        error.DuplicateUserId => .{ .code = .invalid_params, .msg = "duplicate user_id" },
        error.DuplicateUuid => .{ .code = .invalid_params, .msg = "duplicate uuid" },
        error.UserNotFound => .{ .code = .invalid_params, .msg = "user not found" },
        error.NameTooLong => .{ .code = .invalid_params, .msg = "name too long" },
        error.QueueFull => .{ .code = .internal_error, .msg = "command queue full" },
        else => .{ .code = .internal_error, .msg = "internal error" },
    };
}

test "jsonrpc parse errors and standard error codes" {
    const alloc = std.testing.allocator;
    var reg = user_registry.UserRegistry.init(alloc);
    defer reg.deinit();
    var q = try command_queue.CommandQueue.init(alloc, 16);
    defer q.deinit(alloc);

    var resp_buf: [MAX_RESPONSE_BYTES]u8 = undefined;

    // -32700 Parse error
    const r_parse = dispatch(&reg, &q, "{bad json", &resp_buf).?;
    try std.testing.expect(std.mem.indexOf(u8, r_parse, "-32700") != null);

    // -32600 Invalid Request (oversized)
    const oversized: [MAX_REQUEST_BYTES + 1]u8 = @splat('a');
    const r_over = dispatch(&reg, &q, &oversized, &resp_buf).?;
    try std.testing.expect(std.mem.indexOf(u8, r_over, "-32600") != null);

    // -32600 Invalid Request (wrong jsonrpc version)
    const r_ver = dispatch(&reg, &q, "{\"jsonrpc\":\"1.0\",\"id\":1,\"method\":\"config.reload\"}", &resp_buf).?;
    try std.testing.expect(std.mem.indexOf(u8, r_ver, "-32600") != null);

    // -32601 Method not found
    const r_meth = dispatch(&reg, &q, "{\"jsonrpc\":\"2.0\",\"id\":\"abc\",\"method\":\"unknown.fn\"}", &resp_buf).?;
    try std.testing.expect(std.mem.indexOf(u8, r_meth, "-32601") != null);
    try std.testing.expect(std.mem.indexOf(u8, r_meth, "\"id\":\"abc\"") != null);

    // -32602 Invalid params
    const r_params = dispatch(&reg, &q, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"user.add\",\"params\":{\"user_id\":1}}", &resp_buf).?;
    try std.testing.expect(std.mem.indexOf(u8, r_params, "-32602") != null);
}

test "jsonrpc full method dispatch lifecycle" {
    const alloc = std.testing.allocator;
    var reg = user_registry.UserRegistry.init(alloc);
    defer reg.deinit();
    var q = try command_queue.CommandQueue.init(alloc, 16);
    defer q.deinit(alloc);

    var resp_buf: [MAX_RESPONSE_BYTES]u8 = undefined;

    // user.add
    const add_req =
        \\{"jsonrpc":"2.0","id":1,"method":"user.add","params":{"user_id":"101","name":"alice","uuid":"11111111-1111-1111-1111-111111111111","flow":"vision"}}
    ;
    const r_add = dispatch(&reg, &q, add_req, &resp_buf).?;
    try std.testing.expect(std.mem.indexOf(u8, r_add, "\"ok\":true") != null);

    // user.disable -> enqueues evict_user
    const dis_req =
        \\{"jsonrpc":"2.0","id":2,"method":"user.disable","params":{"user_id":101}}
    ;
    const r_dis = dispatch(&reg, &q, dis_req, &resp_buf).?;
    try std.testing.expect(std.mem.indexOf(u8, r_dis, "\"evicted_epoch\":1") != null);
    const cmd1 = q.pop().?;
    try std.testing.expectEqual(@as(u128, 101), cmd1.evict_user.user_id);
    try std.testing.expectEqual(@as(u64, 1), cmd1.evict_user.target_epoch);

    // user.enable
    const en_req =
        \\{"jsonrpc":"2.0","id":3,"method":"user.enable","params":{"user_id":101}}
    ;
    const r_en = dispatch(&reg, &q, en_req, &resp_buf).?;
    try std.testing.expect(std.mem.indexOf(u8, r_en, "\"ok\":true") != null);

    // user.update (with evict_existing: true)
    const upd_req =
        \\{"jsonrpc":"2.0","id":4,"method":"user.update","params":{"user_id":101,"uuid":"22222222-2222-2222-2222-222222222222","flow":"none","evict_existing":true}}
    ;
    const r_upd = dispatch(&reg, &q, upd_req, &resp_buf).?;
    try std.testing.expect(std.mem.indexOf(u8, r_upd, "\"evicted_epoch\":2") != null);
    _ = q.pop().?;

    // stats.get (single user & all users)
    const st1_req =
        \\{"jsonrpc":"2.0","id":5,"method":"stats.get","params":{"user_id":101}}
    ;
    const r_st1 = dispatch(&reg, &q, st1_req, &resp_buf).?;
    try std.testing.expect(std.mem.indexOf(u8, r_st1, "\"name\":\"alice\"") != null);

    const st_all_req =
        \\{"jsonrpc":"2.0","id":6,"method":"stats.get"}
    ;
    const r_stall = dispatch(&reg, &q, st_all_req, &resp_buf).?;
    try std.testing.expect(std.mem.indexOf(u8, r_stall, "\"total\":1") != null);

    // config.reload -> notification (no id -> returns null, still enqueues)
    const rel_req =
        \\{"jsonrpc":"2.0","method":"config.reload"}
    ;
    try std.testing.expect(dispatch(&reg, &q, rel_req, &resp_buf) == null);
    try std.testing.expectEqual(command_queue.WorkerCommand.reload_config, q.pop().?);

    // user.remove
    const rem_req =
        \\{"jsonrpc":"2.0","id":7,"method":"user.remove","params":{"user_id":101}}
    ;
    const r_rem = dispatch(&reg, &q, rem_req, &resp_buf).?;
    try std.testing.expect(std.mem.indexOf(u8, r_rem, "\"evicted_epoch\":3") != null);
    try std.testing.expectEqual(@as(u128, 101), q.pop().?.evict_user.user_id);
}
