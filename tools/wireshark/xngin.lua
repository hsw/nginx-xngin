-- Wireshark dissector for XNAP, the xngin Agent Protocol (SPEC.md).
--
-- Written for Wireshark 4.2 or newer; tested on 4.6. Load it with
--   tshark -X lua_script:xngin.lua ...
-- or copy it into the personal Lua plugins folder. Frames are found by
-- "Decode As" (TCP port), the xngin.tcp_ports pref, or a heuristic that
-- spots the ENGINE_HELLO / AGENT_HELLO at the start of a connection.
--
-- Written for the Lua 5.2-5.4 common subset: no bitwise operators, and
-- UInt64 values are never mixed with Lua numbers.

local xngin = Proto("XNGIN", "xngin Agent Protocol (XNAP)")

-- ---------- constants ----------

local frame_types = {
    [0x01] = "ENGINE_HELLO", [0x02] = "AGENT_HELLO", [0x03] = "DISCON",
    [0x04] = "NOTIFY", [0x05] = "VERDICT", [0x06] = "BODY",
    [0x07] = "ABORT", [0x08] = "PING", [0x09] = "PONG", [0x0A] = "CONTROL",
}

local FT = {}                   -- name -> code
for code, name in pairs(frame_types) do FT[name] = code end

local value_types = {
    [0x00] = "NULL", [0x01] = "TRUE", [0x02] = "FALSE", [0x03] = "INT32",
    [0x04] = "INT64", [0x05] = "UINT32", [0x06] = "UINT64", [0x07] = "IPV4",
    [0x08] = "IPV6", [0x09] = "STR", [0x0A] = "BIN", [0x0B] = "KVL",
    [0x0C] = "STRLIST",
}

local VT = {}                   -- name -> tag
for tag, name in pairs(value_types) do VT[name] = tag end

local HEADER_LEN = 5            -- type + flags, after the frame-len
local HELLO_HEADER = HEADER_LEN + 2 -- a HELLO's sid 0 and fid 0 add 1 each
local MIN_FRAME_LEN = 6         -- the least frame-len accepted (SPEC 3)
local DEFAULT_MAX_FRAME = 16384
local MIN_MAX_FRAME = 1024      -- the least HELLO max-frame-size (SPEC 4.4)
local HEUR_MAX_FRAME = 65536    -- a HELLO longer than this is not one
local MAX_VARINT = 10           -- bytes
local MAX_KVL_DEPTH = 32
local LABEL_MAX = 64            -- bytes of a string shown in a label
local HEX_MAX = 16              -- bytes of a BIN shown in a label
local VERSION_KEY = "version"   -- the first KV of a HELLO the heuristic takes

-- framenum link kinds (nil where the build lacks them)
local LINK_REQUEST = frametype and frametype.REQUEST
local LINK_RESPONSE = frametype and frametype.RESPONSE

-- flag bits { abbrev suffix, name, mask }: "all" on every frame type,
-- the others only on their own
local FLAG_BITS = {
    all = { { "fin", "FIN", 0x1 }, { "abort", "ABORT", 0x2 } },
    [FT.NOTIFY] = { { "has_body", "HAS_BODY", 0x100 },
                    { "async", "ASYNC", 0x200 },
                    { "full_body", "FULL_BODY", 0x400 } },
    [FT.BODY] = { { "last", "LAST", 0x100 },
                  { "truncated", "TRUNCATED", 0x200 } },
}

-- HELLO capabilities bits { abbrev suffix, name, mask } (SPEC 4.4)
local CAP_BITS = {
    { "body", "BODY", 1 }, { "async", "ASYNC", 2 }, { "vcache", "VCACHE", 4 },
    { "resp", "RESP", 8 }, { "push", "PUSH", 16 },
}

-- ---------- fields ----------

local F = {
    len = ProtoField.uint64("xngin.len", "Frame length", base.DEC),
    type = ProtoField.uint8("xngin.type", "Type", base.HEX, frame_types),
    flags = ProtoField.uint32("xngin.flags", "Flags", base.HEX),
    sid = ProtoField.uint64("xngin.sid", "Stream ID", base.DEC),
    fid = ProtoField.uint64("xngin.fid", "Frame ID", base.DEC),

    msg = ProtoField.string("xngin.msg", "Message"),
    kv = ProtoField.none("xngin.kv", "Entry"),
    kv_name = ProtoField.string("xngin.kv.name", "Name"),
    kv_type = ProtoField.uint8("xngin.kv.type", "Value type", base.HEX,
                               value_types),
    kv_int = ProtoField.int64("xngin.kv.int", "Int", base.DEC),
    kv_uint = ProtoField.uint64("xngin.kv.uint", "Uint", base.DEC),
    kv_ipv4 = ProtoField.ipv4("xngin.kv.ipv4", "IPv4"),
    kv_ipv6 = ProtoField.ipv6("xngin.kv.ipv6", "IPv6"),
    kv_str = ProtoField.string("xngin.kv.str", "String", base.UNICODE),
    kv_bin = ProtoField.bytes("xngin.kv.bin", "Bytes"),
    kv_len = ProtoField.uint32("xngin.kv.len", "Length", base.DEC),
    kv_item = ProtoField.string("xngin.kv.item", "Item", base.UNICODE),
    kv_reserved = ProtoField.bytes("xngin.kv.reserved", "Reserved value"),
    body = ProtoField.bytes("xngin.body", "Body"),
    data = ProtoField.bytes("xngin.data", "Undecoded data"),

    verdict_in = ProtoField.framenum("xngin.verdict_in", "Verdict in",
                                     base.NONE, LINK_RESPONSE),
    notify_in = ProtoField.framenum("xngin.notify_in", "Notify in",
                                    base.NONE, LINK_REQUEST),
    verdict_time = ProtoField.relative_time("xngin.verdict_time",
                                            "Verdict time"),
}

for _, bits in pairs(FLAG_BITS) do
    for _, b in ipairs(bits) do
        b.field = ProtoField.bool("xngin.flags." .. b[1], b[2], 32, nil, b[3])
        F["flag_" .. b[1]] = b.field
    end
end
for _, b in ipairs(CAP_BITS) do
    b.field = ProtoField.bool("xngin.cap." .. b[1], b[2], 32, nil, b[3])
    F["cap_" .. b[1]] = b.field
end

local field_list = {}
for _, f in pairs(F) do field_list[#field_list + 1] = f end
xngin.fields = field_list

local E = {
    bad_len = ProtoExpert.new("xngin.expert.bad_len", "Bad frame-len",
                              expert.group.MALFORMED, expert.severity.ERROR),
    too_big = ProtoExpert.new("xngin.expert.too_big",
                              "frame-len over max-frame-size",
                              expert.group.MALFORMED, expert.severity.ERROR),
    too_deep = ProtoExpert.new("xngin.expert.too_deep",
                               "KVL nested too deep",
                               expert.group.MALFORMED, expert.severity.ERROR),
    malformed = ProtoExpert.new("xngin.expert.malformed", "Malformed frame",
                                expert.group.MALFORMED,
                                expert.severity.ERROR),
    reserved_type = ProtoExpert.new("xngin.expert.reserved_type",
                                    "Reserved value type",
                                    expert.group.UNDECODED,
                                    expert.severity.NOTE),
    unpaired = ProtoExpert.new("xngin.expert.unpaired",
                               "VERDICT with no NOTIFY seen",
                               expert.group.SEQUENCE, expert.severity.NOTE),
    cut = ProtoExpert.new("xngin.expert.cut",
                          "Frame cut short in this packet",
                          expert.group.UNDECODED, expert.severity.NOTE),
    unknown_type = ProtoExpert.new("xngin.expert.unknown_type",
                                   "Unknown frame type",
                                   expert.group.UNDECODED,
                                   expert.severity.NOTE),
    small_max_frame = ProtoExpert.new("xngin.expert.small_max_frame",
                                      "HELLO max-frame-size under 1024",
                                      expert.group.PROTOCOL,
                                      expert.severity.WARN),
    overflow = ProtoExpert.new("xngin.expert.overflow",
                               "varint over 64 bits",
                               expert.group.PROTOCOL, expert.severity.WARN),
    repeat_hello = ProtoExpert.new("xngin.expert.repeat_hello",
                                   "HELLO again on this conn",
                                   expert.group.PROTOCOL,
                                   expert.severity.WARN),
}

local expert_list = {}
for _, e in pairs(E) do expert_list[#expert_list + 1] = e end
xngin.experts = expert_list

-- ---------- prefs ----------

xngin.prefs.tcp_ports = Pref.range("TCP ports", "",
    "TCP ports to decode as XNAP (the agent's listen port)", 65535)
xngin.prefs.max_frame_size = Pref.uint("Max frame size", DEFAULT_MAX_FRAME,
    "Largest frame-len accepted before a HELLO lowers it")

local tcp_table = DissectorTable.get("tcp.port")
tcp_table:add_for_decode_as(xngin)

local ports = ""

function xngin.prefs_changed()
    if ports ~= xngin.prefs.tcp_ports then
        if ports ~= "" then tcp_table:remove(ports, xngin) end
        ports = xngin.prefs.tcp_ports
        if ports ~= "" then tcp_table:add(ports, xngin) end
    end
end

-- ---------- per-capture state ----------

-- Conns are keyed by their address/port pair: tcp.stream is not
-- available to a Lua dissector on a pass that builds no tree (the first
-- pass of tshark -2 or of a GUI file load). A new TCP conn on the same
-- pair (port reuse, e.g. an engine reconnect) starts with an
-- ENGINE_HELLO, which resets the pair's state.
-- conns[conn] = { desync = { [direction] = true }, learned = n,
-- seen = { [direction] = true }, lost = { [direction] = true },
-- hello = { [HELLO type] = true } } is first-pass state (learned: the
-- lowest HELLO max-frame-size so far; seen: a frame went that way;
-- lost: frame boundaries lost, see get_len; hello: that HELLO was
-- seen; opened: the packet whose ENGINE_HELLO reset the state, so a
-- second dissector call for that packet does not reset it again).
-- Later passes read desynced[packet] = true, and per PDU (see pdu_key)
-- learned_at[pdu] = n or false and repeated[pdu] = true.
-- Pairing: st.notify[sid] = { pdu, pkt, ts } is the conn's latest
-- NOTIFY on that sid (first pass); per PDU, verdict_of[pdu] = { pkt,
-- delta } (or false when no NOTIFY was seen) and notify_of[pdu] =
-- verdict pkt are what every pass displays.
local conns = {}
local desynced = {}
local learned_at = {}
local repeated = {}
local verdict_of = {}
local notify_of = {}

function xngin.init()
    conns = {}
    desynced = {}
    learned_at = {}
    repeated = {}
    verdict_of = {}
    notify_of = {}
end

-- the conn's state and the packet's direction; fresh state when reset
local function conn_state(pinfo, reset)
    local a = string.format("%s:%d", tostring(pinfo.src), pinfo.src_port)
    local b = string.format("%s:%d", tostring(pinfo.dst), pinfo.dst_port)
    local key = a < b and (a .. " " .. b) or (b .. " " .. a)
    local st = conns[key]
    if not st or reset then
        st = { desync = {}, notify = {}, seen = {}, lost = {}, hello = {} }
        conns[key] = st
    end
    return st, a
end

-- the key of the PDU get_len sizes (bump: it counts one more) or
-- dissect_frame shows: the packet and the PDU's ordinal in this
-- dissection of it. Every pass gets the same PDUs in the same order;
-- an offset would not do, as TCP hands over a reassembled frame and
-- then the rest of the segment, both at offset 0.
local function pdu_key(pinfo, bump)
    local n = tonumber(pinfo.private.xngin_pdu or "0")
    if bump then
        n = n + 1
        pinfo.private.xngin_pdu = tostring(n)
    end
    return string.format("%d:%d", pinfo.number, n)
end

-- the frame-len cap for the PDU key: the pref, lowered by every HELLO
-- max-frame-size the conn carried before that PDU (the engine keeps one
-- cap per conn and lowers it on the peer's HELLO)
local function conn_cap(pinfo, key)
    if not pinfo.visited and learned_at[key] == nil then
        learned_at[key] = conn_state(pinfo).learned or false
    end
    local cap = xngin.prefs.max_frame_size
    local learned = learned_at[key]
    if learned and learned < cap then cap = learned end
    return cap
end

-- ---------- varints ----------

-- varint at off, not reading at or past limit. Returns (value as a Lua
-- number, byte count), or (nil, "short") when it runs past limit, or
-- (nil, "overlong") past 10 bytes. Values of 2^56 and up come back as
-- math.huge: past any cap, and no integer overflow in Lua 5.4.
local function varint(tvb, off, limit)
    local v, mul = 0, 1
    for i = 0, MAX_VARINT - 1 do
        if off + i >= limit then return nil, "short" end
        local b = tvb(off + i, 1):uint()
        local low = b % 128
        if i < 8 then
            v = v + low * mul
            mul = mul * 128
        elseif low ~= 0 then
            v = math.huge
        end
        if b < 128 then return v, i + 1 end
    end
    return nil, "overlong"
end

-- the UInt64 value of the n-byte varint at off (n from varint()). Bits
-- past 63 are dropped, as the engine's reader drops them.
local function varint64(tvb, off, n)
    local v = UInt64(0)
    for i = 0, n - 1 do
        local low = tvb(off + i, 1):uint() % 128
        if low ~= 0 then v = v + UInt64(low):lshift(7 * i) end
    end
    return v
end

-- whether the n-byte varint at off holds bits past 63
local function overflows(tvb, off, n)
    return n == MAX_VARINT and tvb(off + n - 1, 1):uint() > 1
end

-- a warning on ti when the n-byte varint at off holds bits past 63
local function check_overflow(ti, tvb, off, n)
    if overflows(tvb, off, n) then
        ti:add_proto_expert_info(E.overflow,
            "varint over 64 bits: the bits above 63 are dropped")
    end
end

-- an item for the n-byte varint at off as a UInt64; returns the value
local function add_varint64(tree, field, tvb, off, n)
    local v = varint64(tvb, off, n)
    check_overflow(tree:add(field, tvb(off, n), v), tvb, off, n)
    return v
end

-- classify the frame-len at off: "ok", "short", "overlong", "bad_len" or
-- "too_big", then the frame-len and its varint size when known
local function classify(tvb, off, cap)
    local flen, n = varint(tvb, off, tvb:len())
    if not flen then return n end
    if flen < MIN_FRAME_LEN then return "bad_len", flen, n end
    if flen > cap then return "too_big", flen, n end
    return "ok", flen, n
end

-- ---------- Info column ----------

local function add_info(pinfo, text)
    if pinfo.private.xngin_info then
        pinfo.cols.info:append(" | " .. text)
    else
        pinfo.cols.info:set(text)
        pinfo.cols.info:fence()
        pinfo.private.xngin_info = "1"
    end
end

-- ---------- payloads ----------

local function escape_ctl(c)
    return string.format("\\x%02x", string.byte(c))
end

-- the len bytes at off as text: UTF-8 (invalid bytes become U+FFFD),
-- control characters and NUL escaped, cut at max bytes (if given) on a
-- character boundary. tvb:string() stops at a NUL, so each run between
-- NULs is read on its own.
local function str_text(tvb, off, len, max)
    if len == 0 then return "" end
    local raw = tvb(off, len):raw()
    local runs = {}
    local pos = 0                   -- start of the run, from off
    while true do
        local z = raw:find("\0", pos + 1, true)
        local stop = z and z - 1 or len
        local run = ""
        if stop > pos then
            run = tvb(off + pos, stop - pos):string(ENC_UTF_8)
        end
        runs[#runs + 1] = run:gsub("%c", escape_ctl)
        if not z then break end
        pos = z
    end
    local s = table.concat(runs, "\\x00")
    if max and #s > max then
        local cut = max + 1
        while cut > 1 and s:byte(cut) >= 0x80 and s:byte(cut) < 0xC0 do
            cut = cut - 1
        end
        s = s:sub(1, cut - 1) .. "..."
    end
    return s
end

-- the len bytes at off as an item of a string field; returns the label
-- text. A value with a NUL gets its escaped text as the item value:
-- added as UTF-8 it would stop at the NUL, with a warning.
local function add_string(tree, field, tvb, off, len)
    local r = tvb(off, len)
    if len > 0 and r:raw():find("\0", 1, true) then
        tree:add(field, r, str_text(tvb, off, len))
    else
        tree:add_packet_field(field, r, ENC_UTF_8)
    end
    return str_text(tvb, off, len, LABEL_MAX)
end

local function plural(n, one, many)
    return string.format("%d %s", n, n == 1 and one or (many or one .. "s"))
end

-- error experts (malformed, too_deep) added since dissect_payload
-- started: a HELLO with any is not applied, as the engine fails it
local payload_errors = 0

-- a truncated or undecodable value: an expert on item; the caller stops
-- the list it is in
local function bad(item, text)
    item:add_proto_expert_info(E.malformed, text)
    payload_errors = payload_errors + 1
    return nil
end

local dissect_kv_list

-- the typed value whose tag is at off, under the entry item ti, not
-- reading at or past limit. Returns the offset after it, the label
-- suffix (": value" or " (KVL, n entries)"), the value as Info text
-- (scalars and STR) and, for UINT32/UINT64, the value as a Lua number.
-- Returns nil after an error expert (malformed or too_deep).
local function dissect_value(tvb, off, limit, ti, depth)
    if off >= limit then return bad(ti, "value type past the end") end
    local tag = tvb(off, 1):uint()
    ti:add(F.kv_type, tvb(off, 1))
    off = off + 1
    if tag == VT.NULL then return off, ": null", "null" end
    if tag == VT.TRUE then return off, ": true", "true" end
    if tag == VT.FALSE then return off, ": false", "false" end
    local tname = value_types[tag] or string.format("type 0x%02x", tag)

    if tag == VT.IPV4 or tag == VT.IPV6 then
        local n = tag == VT.IPV4 and 4 or 16
        if off + n > limit then
            return bad(ti, tname .. " value runs past the end")
        end
        local r = tvb(off, n)
        ti:add(tag == VT.IPV4 and F.kv_ipv4 or F.kv_ipv6, r)
        local text = tostring(tag == VT.IPV4 and r:ipv4() or r:ipv6())
        return off + n, ": " .. text, text
    end

    -- the rest start with a varint: the value, a byte-len or a count
    local v, n = varint(tvb, off, limit)
    if not v then
        return bad(ti, string.format("%s %s varint", tname,
            n == "short" and "runs past the end:" or "has an overlong"))
    end

    if tag >= VT.INT32 and tag <= VT.UINT64 then
        if tag == VT.UINT32 or tag == VT.UINT64 then
            local u = add_varint64(ti, F.kv_uint, tvb, off, n)
            return off + n, ": " .. tostring(u), tostring(u), v
        end
        -- zigzag: u >> 1, inverted when the low bit is set
        local u = varint64(tvb, off, n)
        local h = u:rshift(1)
        if u:lower() % 2 == 1 then h = h:bnot() end
        local s = Int64.fromhex(h:tohex())
        check_overflow(ti:add(F.kv_int, tvb(off, n), s), tvb, off, n)
        return off + n, ": " .. tostring(s), tostring(s)
    end

    local start = off + n
    -- a byte-len or count of 2^64 or more runs past any frame
    local over = overflows(tvb, off, n)
    if over then
        ti:add_proto_expert_info(E.overflow, string.format(
            "%s %s varint over 64 bits", tname,
            tag == VT.STRLIST and "count" or "length"))
    end
    if tag == VT.STRLIST then
        -- STRLIST: count, then count x (byte-len + bytes)
        if v > limit - start then
            return bad(ti, "STRLIST count runs past the end")
        end
        ti:add(F.kv_len, tvb(off, n), v):append_text(" items")
        off = start
        for _ = 1, v do
            local m, k = varint(tvb, off, limit)
            if not m or off + k + m > limit then
                return bad(ti, "STRLIST item runs past the end")
            end
            add_string(ti, F.kv_item, tvb, off + k, m)
            off = off + k + m
        end
        return off, string.format(" (STRLIST, %s)", plural(v, "item"))
    end

    -- STR, BIN, KVL and reserved tags: byte-len + bytes
    if v > limit - start then
        return bad(ti, string.format("%s length %s runs past the end", tname,
            over and "over 64 bits" or tostring(varint64(tvb, off, n))))
    end
    ti:add(F.kv_len, tvb(off, n), v)
    local r = tvb(start, v)
    if tag == VT.STR then
        local text = add_string(ti, F.kv_str, tvb, start, v)
        return start + v, ': "' .. text .. '"', text
    elseif tag == VT.BIN then
        ti:add(F.kv_bin, r)
        local hex = ""
        if v > 0 then
            hex = tvb(start, math.min(v, HEX_MAX)):bytes():tohex(true)
        end
        if v > HEX_MAX then hex = hex .. "..." end
        if hex ~= "" then hex = hex .. " " end
        return start + v, string.format(": %s(%s)", hex, plural(v, "byte"))
    elseif tag == VT.KVL then
        local level = depth + 1
        if level > MAX_KVL_DEPTH then
            ti:add_proto_expert_info(E.too_deep, string.format(
                "KVL nested deeper than %d levels", MAX_KVL_DEPTH))
            payload_errors = payload_errors + 1
            return nil
        end
        local count = dissect_kv_list(tvb, start, start + v, ti, level)
        return start + v, string.format(" (KVL, %s)",
                                        plural(count, "entry", "entries"))
    end
    ti:add(F.kv_reserved, r)
    ti:add_proto_expert_info(E.reserved_type, string.format(
        "reserved value type 0x%02x, %s skipped", tag, plural(v, "byte")))
    return start + v, string.format(": reserved type 0x%02x (%s)", tag,
                                    plural(v, "byte"))
end

-- the KV entries in [off, limit) under tree, at KVL level depth (0 for a
-- frame payload). When fields and last are given, fills fields[name] =
-- { text = ..., num = ..., ti = ..., voff = ..., vlen = ... } with the
-- first entry of each name (voff, vlen: a UINT32/UINT64's varint)
-- and last[name] with the last one not of a reserved type: the entry
-- the engine's parsers end up with (HELLO max-frame-size, VERDICT
-- Info). Returns the number of entries; a malformed entry ends the
-- list.
dissect_kv_list = function(tvb, off, limit, tree, depth, fields, last)
    local count = 0
    while off < limit do
        local start = off
        local ti = tree:add(F.kv, tvb(off, limit - off))
        count = count + 1
        local n, m = varint(tvb, off, limit)
        if not n or off + m + n > limit then
            ti:set_text("Entry (malformed)")
            bad(ti, "KV name runs past the end")
            return count
        end
        local name = add_string(ti, F.kv_name, tvb, off + m, n)
        local raw = n > 0 and tvb(off + m, n):raw() or ""
        local nxt, label, text, num = dissect_value(tvb, off + m + n, limit,
                                                    ti, depth)
        if not nxt then
            ti:set_text(name .. ": (malformed)")
            return count
        end
        ti:set_len(nxt - start)
        ti:set_text(name .. label)
        if fields then
            local tagoff = off + m + n
            local f = { text = text, num = num, ti = ti,
                        voff = tagoff + 1, vlen = nxt - tagoff - 1 }
            if fields[raw] == nil then fields[raw] = f end
            if tvb(off + m + n, 1):uint() <= VT.STRLIST then last[raw] = f end
        end
        off = nxt
    end
    return count
end

-- top-level entries whose values make up a frame type's Info summary:
-- the first entry of each name, but a VERDICT's or CONTROL's last
-- (LAST_WINS), as the engine applies it
local LAST_WINS = { [FT.VERDICT] = true, [FT.CONTROL] = true }
local SUMMARY = {
    [FT.NOTIFY] = { "status", "method", "uri" },
    [FT.VERDICT] = { "action", "status" },
    [FT.CONTROL] = { "op" },
    [FT.DISCON] = { "reason" },
}

-- DISCON code names (SPEC 4.4)
local DISCON_CODES = {
    [0] = "normal", [1] = "protocol error", [2] = "overloaded",
}

-- a HELLO's capabilities entry f (a last-table entry): a bit field per
-- known bit under it, and the names of the bits set in its label
local function add_caps(tvb, f)
    if not (f and f.num) then return end
    local u = varint64(tvb, f.voff, f.vlen)
    local low = u:lower()
    local r = tvb(f.voff, f.vlen)
    local names, known = {}, 0
    for _, b in ipairs(CAP_BITS) do
        f.ti:add(b.field, r, low)
        if math.floor(low / b[3]) % 2 == 1 then
            names[#names + 1] = b[2]
            known = known + b[3]
        end
    end
    local rest = u - UInt64(known)
    if rest ~= UInt64(0) then
        names[#names + 1] = "0x" .. rest:tohex():gsub("^0+", "")
    end
    f.ti:append_text(" (" .. (#names > 0 and table.concat(names, ", ")
                              or "none") .. ")")
end

-- the payload of a whole frame of type ftype at [off, tvb:len()).
-- Returns the NOTIFY msg-name (or nil), extra Info text (or nil), the
-- top-level last table of dissect_kv_list (or nil) and whether it all
-- decoded (no error expert at any depth)
local function dissect_payload(tvb, off, tree, ftype)
    local limit = tvb:len()
    payload_errors = 0
    local plen = limit - off
    if ftype == FT.BODY then
        if plen > 0 then tree:add(F.body, tvb(off, plen)) end
        return nil, string.format("%dB", plen)
    end
    if not frame_types[ftype] then
        -- also what a capture that starts mid-frame shows
        tree:add_proto_expert_info(E.unknown_type, string.format(
            "unknown frame type 0x%02x, %s not decoded", ftype,
            plural(plen, "byte")))
        if plen > 0 then
            tree:add(F.data, tvb(off, plen))
        end
        return nil, nil
    end

    local msg
    if ftype == FT.NOTIFY then
        local n, m = varint(tvb, off, limit)
        if not n or off + m + n > limit then
            bad(tree, "NOTIFY msg-name runs past the end")
            return nil, "(malformed)"
        end
        msg = add_string(tree, F.msg, tvb, off + m, n)
        off = off + m + n
    end

    local fields, last = {}, {}
    dissect_kv_list(tvb, off, limit, tree, 0, fields, last)
    if ftype == FT.ENGINE_HELLO or ftype == FT.AGENT_HELLO then
        add_caps(tvb, last.capabilities)
    elseif ftype == FT.DISCON then
        local c = last.code
        if c and c.num and DISCON_CODES[c.num] then
            c.ti:append_text(" (" .. DISCON_CODES[c.num] .. ")")
        end
    end
    local out = {}
    local pick = LAST_WINS[ftype] and last or fields
    for _, name in ipairs(SUMMARY[ftype] or {}) do
        local f = pick[name]
        if f and f.text then out[#out + 1] = f.text end
    end
    return msg, #out > 0 and table.concat(out, " ") or nil, last,
        payload_errors == 0
end

-- ---------- frames ----------

-- the flags item with the bit fields of the frame type, the names of
-- the bits set (and any bits unknown for the type, which a receiver
-- ignores) in its label; returns the names, for the Info column
local function add_flags(tree, range, ftype)
    local flags = range:uint()
    local ti = tree:add(F.flags, range)
    local set, known = {}, 0
    for _, bits in ipairs({ FLAG_BITS.all, FLAG_BITS[ftype] or {} }) do
        for _, b in ipairs(bits) do
            ti:add(b.field, range)
            if math.floor(flags / b[3]) % 2 == 1 then
                set[#set + 1] = b[2]
                known = known + b[3]
            end
        end
    end
    local names = table.concat(set, " ")
    if flags ~= known then
        set[#set + 1] = string.format("unknown 0x%x", flags - known)
    end
    if #set > 0 then ti:append_text(" (" .. table.concat(set, ", ") .. ")") end
    return names
end

-- ---------- NOTIFY / VERDICT pairing ----------

-- secs (a Lua number, may be negative) as an NSTime
local function nstime(secs)
    local sign = secs < 0 and -1 or 1
    local ns = math.floor(secs * sign * 1000000000 + 0.5)
    local s = math.floor(ns / 1000000000)
    return NSTime(sign * s, sign * (ns - s * 1000000000))
end

-- A VERDICT pairs with the latest NOTIFY on its conn and sid. Learned on
-- the first pass, then shown from the per-PDU tables (key: pdu_key), so
-- a redissection gives the same links. sid is the decimal string. The
-- latency is from the absolute capture times, which a time reference
-- set in the GUI does not move (a Lua number: sub-microsecond rounding).
local function dissect_pairing(pinfo, tree, key, ftype, sid)
    if not pinfo.visited then
        local st = conn_state(pinfo)
        if ftype == FT.NOTIFY then
            st.notify[sid] = { pdu = key, pkt = pinfo.number,
                               ts = pinfo.abs_ts }
        else
            local n = st.notify[sid]
            if n then
                verdict_of[key] = { pkt = n.pkt, delta = pinfo.abs_ts - n.ts }
                notify_of[n.pdu] = pinfo.number
            else
                verdict_of[key] = false
            end
        end
    end

    if ftype == FT.NOTIFY then
        local v = notify_of[key]
        if v then
            local ti = tree:add(F.verdict_in, v)
            ti:set_generated()
        end
        return
    end
    local p = verdict_of[key]
    if p then
        local ti = tree:add(F.notify_in, p.pkt)
        ti:set_generated()
        ti = tree:add(F.verdict_time, nstime(p.delta))
        ti:set_generated()
    elseif p == false then
        tree:add_proto_expert_info(E.unpaired,
            "VERDICT on sid " .. sid .. " with no NOTIFY seen")
    end
end

-- a chunk that is not a frame: a bad frame-len, consumed to the end of
-- the segment
local function dissect_bad_chunk(tvb, pinfo, root, kind, n, cap)
    local tree = root:add(xngin, tvb())
    local text
    if kind == "overlong" then
        text = "frame-len varint longer than 10 bytes"
        tree:add_proto_expert_info(E.bad_len, text)
        n = MAX_VARINT
    else
        local v = varint64(tvb, 0, n)
        local ti = tree:add(F.len, tvb(0, n), v)
        check_overflow(ti, tvb, 0, n)
        if kind == "bad_len" then
            text = string.format("frame-len %s < %d", tostring(v),
                                 MIN_FRAME_LEN)
            ti:add_proto_expert_info(E.bad_len, text)
        elseif overflows(tvb, 0, n) then
            -- v lost the bits above 63: it may even be under the cap
            text = string.format("frame-len over 64 bits > max-frame-size %d",
                                 cap)
            ti:add_proto_expert_info(E.too_big, text)
        else
            text = string.format("frame-len %s > max-frame-size %d",
                                 tostring(v), cap)
            ti:add_proto_expert_info(E.too_big, text)
        end
    end
    if tvb:len() > n then tree:add(F.data, tvb(n)) end
    tree:append_text(", " .. text)
    add_info(pinfo, "Bad frame: " .. text)
    return tvb:len()
end

-- the part of a frame of size bytes from off on, when this packet holds
-- fewer: the snaplen cut it, or TCP reassembly is off. A note and the
-- bytes as data; no expert for what is missing.
local function add_cut(tree, tvb, off, size)
    local have = tvb:len()
    local text
    if size then
        text = string.format("frame cut short: %d of its %d bytes in this "
                             .. "packet", have, size)
    else
        text = "frame cut short inside its frame-len"
    end
    tree:add_proto_expert_info(E.cut, text)
    if have > off then tree:add(F.data, tvb(off, have - off)) end
end

-- a frame cut short before its payload: add_cut, then info in the Info
-- column; returns the PDU's length
local function cut_exit(tree, tvb, pinfo, off, size, info)
    add_cut(tree, tvb, off, size)
    add_info(pinfo, info)
    return tvb:len()
end

-- a HELLO's max-frame-size lowers the conn's cap (first pass), as the
-- engine applies it: only from the conn's first HELLO of that type
-- (flagged on a later one), only when the whole payload decoded
-- (valid) and only when 1024 or more (flagged under that). fields is
-- dissect_payload's last table, nil for a HELLO cut short.
local function check_hello(pinfo, tree, key, ftype, tname, fields, valid)
    local st
    if not pinfo.visited then
        st = conn_state(pinfo)
        if st.hello[ftype] then repeated[key] = true end
        st.hello[ftype] = true
    end
    if repeated[key] then
        tree:add_proto_expert_info(E.repeat_hello, tname
            .. " again on this conn (the handshake is once per conn), "
            .. "not applied")
        return
    end
    local mfs = fields and fields["max-frame-size"]
    if not (mfs and mfs.num) then return end
    if mfs.num < MIN_MAX_FRAME then
        mfs.ti:add_proto_expert_info(E.small_max_frame, string.format(
            "max-frame-size %d < %d, not applied", mfs.num, MIN_MAX_FRAME))
        return
    end
    if st and valid and (not st.learned or mfs.num < st.learned) then
        st.learned = mfs.num
    end
end

-- a frame's Info text: type, NOTIFY msg-name, sid (and a BODY's fid),
-- payload summary, flags set
local function frame_info(ftype, tname, msg, ids, extra, flag_names)
    local info = tname
    if msg and msg ~= "" then info = info .. " " .. msg end
    info = info .. " sid=" .. ids[1]
    if ftype == FT.BODY then info = info .. " fid=" .. ids[2] end
    if extra then info = info .. " " .. extra end
    if flag_names ~= "" then info = info .. " " .. flag_names end
    return info
end

-- one PDU from dissect_tcp_pdus: a whole frame, a frame cut short, or a
-- bad chunk
local function dissect_frame(tvb, pinfo, root)
    pinfo.cols.protocol = "XNGIN"
    if not pinfo.visited then
        local st, dir = conn_state(pinfo)
        st.seen[dir] = true
    end
    local key = pdu_key(pinfo)
    local cap = conn_cap(pinfo, key)
    local kind, flen, n = classify(tvb, 0, cap)
    if kind == "short" then
        -- only when TCP can't reassemble (see get_len)
        return cut_exit(root:add(xngin, tvb()), tvb, pinfo, 0, nil,
                        "Cut frame")
    end
    if kind ~= "ok" then
        return dissect_bad_chunk(tvb, pinfo, root, kind, n, cap)
    end

    local size = n + flen
    local limit = tvb:len()         -- under size when the frame is cut
    local tree = root:add(xngin, tvb())
    tree:add(F.len, tvb(0, n), varint64(tvb, 0, n))
    if limit == n then
        return cut_exit(tree, tvb, pinfo, n, size, "Cut frame")
    end
    local ftype = tvb(n, 1):uint()
    local tname = frame_types[ftype] or string.format("type 0x%02x", ftype)
    tree:add(F.type, tvb(n, 1))
    tree:append_text(", " .. tname)
    if limit < n + HEADER_LEN then
        return cut_exit(tree, tvb, pinfo, n + 1, size,
                        tname .. " (cut short)")
    end
    local flag_names = add_flags(tree, tvb(n + 1, 4), ftype)

    local off = n + HEADER_LEN
    local ids = {}
    for _, f in ipairs({ F.sid, F.fid }) do
        local v, m = varint(tvb, off, limit)
        if not v then
            if limit < size then
                return cut_exit(tree, tvb, pinfo, off, size,
                                tname .. " (cut short)")
            end
            tree:add_proto_expert_info(E.malformed,
                "stream-id / frame-id runs past the frame")
            add_info(pinfo, tname .. " (malformed)")
            return tvb:len()
        end
        ids[#ids + 1] = tostring(add_varint64(tree, f, tvb, off, m))
        off = off + m
    end

    tree:append_text(", sid " .. ids[1])
    local msg, extra, fields, valid
    if limit < size then
        add_cut(tree, tvb, off, size)
        extra = "(cut short)"
    else
        msg, extra, fields, valid = dissect_payload(tvb, off, tree, ftype)
    end
    if ftype == FT.NOTIFY or ftype == FT.VERDICT then
        dissect_pairing(pinfo, tree, key, ftype, ids[1])
    end
    if ftype == FT.ENGINE_HELLO or ftype == FT.AGENT_HELLO then
        check_hello(pinfo, tree, key, ftype, tname, fields, valid)
    end
    add_info(pinfo, frame_info(ftype, tname, msg, ids, extra, flag_names))
    return tvb:len()
end

-- whether TCP can reassemble a frame that runs past tvb: reassembly is
-- on and the snaplen did not cut the segment
local function can_reassemble(tvb, pinfo)
    return pinfo.can_desegment > 0 and tvb:len() == tvb:reported_len()
end

-- a HELLO header (type, flags 0, sid 0, fid 0) inside the frame whose
-- frame-len starts the segment. Returns "whole", the HELLO type, the
-- header's end and the frame's end; or "prefix" and the type (nil if
-- not reached) when the segment ends inside such a header; or nil.
local function hello_at_start(tvb)
    local len = tvb:len()
    local flen, n = varint(tvb, 0, len)
    if not flen then
        -- 3 bytes hold any frame-len up to HEUR_MAX_FRAME
        if n == "short" and len < 3 then return "prefix" end
        return nil
    end
    if flen < HELLO_HEADER or flen > HEUR_MAX_FRAME then return nil end
    local hdr = n + HELLO_HEADER
    local ftype
    for i = n, math.min(len, hdr) - 1 do
        local b = tvb(i, 1):uint()
        if i == n then
            if b ~= FT.ENGINE_HELLO and b ~= FT.AGENT_HELLO then
                return nil
            end
            ftype = b
        elseif b ~= 0 then
            return nil
        end
    end
    if len < hdr then return "prefix", ftype end
    return "whole", ftype, hdr, n + flen
end

-- whether the segment ends inside what may be an ENGINE_HELLO header:
-- a new TCP conn on the pair may start there, so the old conn's desync
-- and cap wait for the whole header (see dissector)
local function engine_hello_prefix(tvb)
    local hello, htype = hello_at_start(tvb)
    return hello == "prefix" and htype ~= FT.AGENT_HELLO
end

-- PDU length for dissect_tcp_pdus: 0 asks for one more segment; a bad
-- frame-len takes the rest of the segment and desyncs that direction.
-- When TCP can't reassemble (reassembly off, or a segment cut by the
-- snaplen), a cut frame-len takes the rest of the segment too. Once a
-- frame ran past such a segment, or what follows it was not captured,
-- the next segment may start mid-frame, so a bad frame-len that way no
-- longer desyncs. A segment that ends inside an ENGINE_HELLO header
-- waits for more before the old conn's cap makes it too big.
local function get_len(tvb, pinfo, off)
    local kind, flen, n = classify(tvb, off,
                                   conn_cap(pinfo, pdu_key(pinfo, true)))
    local rest = tvb:reported_len() - off
    local reassembles = can_reassemble(tvb, pinfo)
    if kind == "ok" and (reassembles or n + flen == rest
                         or off + n + flen < tvb:len()) then
        return n + flen
    end
    if kind == "short" and reassembles then return 0 end
    if kind == "too_big" and off == 0 and reassembles
            and engine_hello_prefix(tvb) then
        return 0
    end
    if not pinfo.visited then
        local st, dir = conn_state(pinfo)
        if not reassembles then
            st.lost[dir] = true
        elseif not st.lost[dir] then
            st.desync[dir] = true
        end
    end
    if kind == "ok" then return n + flen end
    return rest
end

local function dissector(tvb, pinfo, tree)
    if not pinfo.visited then
        local st, dir = conn_state(pinfo)
        local hello, htype = hello_at_start(tvb)
        -- an ENGINE_HELLO after frames either way is a new TCP conn on
        -- the same address/port pair: start it with fresh state. (The
        -- first segment of a split HELLO marks nothing seen, so its
        -- reassembled copy in a later packet resets nothing.)
        if next(st.seen) and st.opened ~= pinfo.number
                and hello == "whole" and htype == FT.ENGINE_HELLO then
            st = conn_state(pinfo, true)
            st.opened = pinfo.number
        end
        -- a desynced segment that ends inside what may be an
        -- ENGINE_HELLO header is reassembled, not taken as data: the
        -- whole header decides (the reset above, or desynced data)
        if st.desync[dir] and not (engine_hello_prefix(tvb)
                and can_reassemble(tvb, pinfo)) then
            desynced[pinfo.number] = true
        end
    end
    if desynced[pinfo.number] then
        -- after a bad frame-len there is no frame boundary to resync on
        pinfo.cols.protocol = "XNGIN"
        local ti = tree:add(xngin, tvb())
        ti:append_text(", desynced")
        ti:add(F.data, tvb())
        add_info(pinfo, "Desynced data")
        return tvb:len()
    end
    dissect_tcp_pdus(tvb, tree, 1, get_len, dissect_frame)
    return tvb:len()
end

xngin.dissector = dissector

-- ---------- heuristic ----------

-- the segment starts with an ENGINE_HELLO or AGENT_HELLO header whose
-- first KV is "version" with an unsigned int value, all inside the
-- frame its frame-len declares
local function heuristic(tvb, pinfo, tree)
    local hello, _, off, stop = hello_at_start(tvb)
    if hello ~= "whole" then return false end
    local limit = math.min(tvb:len(), stop)
    local klen = #VERSION_KEY       -- under 128: a 1-byte name-len varint
    local voff = off + 1 + klen + 1 -- after name-len, name, value tag
    if limit < voff or tvb(off, 1):uint() ~= klen
            or tvb(off + 1, klen):string() ~= VERSION_KEY then
        return false
    end
    local tag = tvb(voff - 1, 1):uint()
    if tag ~= VT.UINT32 and tag ~= VT.UINT64
            or not varint(tvb, voff, limit) then
        return false
    end
    pinfo.conversation = xngin
    -- the function itself: xngin.dissector reads back as the dissector
    -- handle, and a call through it leaves TCP no way to reassemble
    dissector(tvb, pinfo, tree)
    return true
end

xngin:register_heuristic("tcp", heuristic)
