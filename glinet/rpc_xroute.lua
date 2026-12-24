-- /usr/lib/oui-httpd/rpc/xroute
-- Pure pass-through GL.iNet SDK4 RPC bridge for XRoute (Lua 5.1 / ngx_lua -> ubus xroute)
-- All UCI reads & writes live in /etc/xroute/scripts/rpc_config.uc (single source of truth).

local ubus_lib = require "ubus"
local cjson = require "cjson"

local M = {}

local function trim(s)
    if type(s) ~= "string" then return "" end
    return (s:gsub("^%s+", ""):gsub("%s+$", ""))
end

local function norm_bool(v, def)
    if v == nil then return def or "0" end
    if v == true or v == "1" or v == 1 or v == "true" then return "1" end
    return "0"
end

local function read_file_tail(path, max_bytes)
    local f = io.open(path, "r")
    if not f then return "" end
    if max_bytes then
        local sz = f:seek("end") or 0
        if sz > max_bytes then
            f:seek("set", sz - max_bytes)
            f:read("*l") -- skip partial first line
        else
            f:seek("set", 0)
        end
    end
    local s = f:read("*a")
    f:close()
    return s or ""
end

local function ubus_xr(method, params, timeout_ms)
    local conn = ubus_lib.connect(nil, timeout_ms or 30000)
    if not conn then
        return { ok = false, error = "ubus connect failed" }
    end
    local ok, res, err = pcall(function()
        return conn:call("xroute", method, params or {})
    end)
    pcall(function() conn:close() end)
    if not ok or type(res) ~= "table" then
        return { ok = false, error = tostring((not ok and res) or err or "ubus call failed") }
    end
    return res
end

local function cfg_write(op, params, timeout_ms)
    local ok_enc, payload = pcall(cjson.encode, type(params) == "table" and params or {})
    if not ok_enc then
        return { ok = false, error = "failed to encode payload" }
    end
    return ubus_xr("config_write", { op = op, payload = payload }, timeout_ms or 15000)
end

-- Read endpoints
function M.get_status()
    return {
        runtime = ubus_xr("runtime_status"),
        mode = ubus_xr("mode_status"),
        geoip = ubus_xr("resources_get_version", { type = "geoip" }),
        geosite = ubus_xr("resources_get_version", { type = "geosite" })
    }
end

function M.software_status()
    return ubus_xr("software_status", {})
end

function M.install_update(params)
    return ubus_xr("install_update", { component = params.component, version = params.version })
end

function M.check_updates(p)
    return ubus_xr("check_updates", { refresh = norm_bool(type(p) == "table" and p.refresh, "0") }, 15000)
end

function M.get_all()
    return ubus_xr("config_read", {}, 20000)
end

-- Unified UCI write pass-throughs -> xroute config_write (rpc_config.uc)
function M.save_basic(params)         return cfg_write("save_basic", params) end
function M.save_subscription(params)  return cfg_write("save_subscription", params) end
function M.save_node(params)          return cfg_write("save_node", params) end
function M.import_links(params)       return cfg_write("import_links", params, 30000) end
function M.delete_node(params)        return cfg_write("delete_node", params) end
function M.remove_sub_nodes()         return cfg_write("remove_sub_nodes", {}) end
function M.save_geodata(params)       return cfg_write("save_geodata", params) end
function M.save_rule_subs(params)     return cfg_write("save_rule_subs", params, 65000) end
function M.save_dns_adv(params)       return cfg_write("save_dns_adv", params) end
function M.toggle_rule(params)        return cfg_write("toggle_rule", params) end
function M.save_rule(params)          return cfg_write("save_rule", params) end
function M.delete_rule(params)        return cfg_write("delete_rule", params) end
function M.move_rule(params)          return cfg_write("move_rule", params) end
function M.save_control(params)       return cfg_write("save_control", params) end
function M.save_lan_host(params)      return cfg_write("save_lan_host", params) end
function M.toggle_lan_host(params)    return cfg_write("toggle_lan_host", params) end
function M.delete_lan_host(params)    return cfg_write("delete_lan_host", params) end

-- Runtime & diagnostic pass-throughs -> xroute
function M.service_action(p)   p = type(p) == "table" and p or {}; return ubus_xr("service_action", { action = p.action }) end
function M.set_mode(p)         p = type(p) == "table" and p or {}; return ubus_xr("set_mode", { mode = p.mode }) end
function M.set_main_node(p)    p = type(p) == "table" and p or {}; return ubus_xr("set_main_node", { node = p.node, reload = "1" }) end
function M.preset_apply(p)     p = type(p) == "table" and p or {}; return ubus_xr("preset_apply", { preset = p.preset, node = p.node or "-", reload = norm_bool(p.reload, "1") }) end
function M.res_update(p)       p = type(p) == "table" and p or {}; return ubus_xr("resources_update", { type = p.type, lang = p.lang or "", async = "1", source = p.source or "" }, 8000) end
function M.geodata_tags()      return ubus_xr("geodata_tags", {}, 15000) end
function M.clean_unsupported_geotags() return ubus_xr("clean_unsupported_geotags", {}, 15000) end
function M.update_rule_subs(p) p = type(p) == "table" and p or {}; return ubus_xr("update_rule_subs", { id = trim(tostring(p.id or "")), compile_only = norm_bool(p.compile_only, "0") }, 65000) end
function M.rule_sub_preview(p) p = type(p) == "table" and p or {}; return ubus_xr("rule_sub_preview", { id = trim(tostring(p.id or "")) }, 15000) end
function M.latency_check(p)    p = type(p) == "table" and p or {}; return ubus_xr("latency_check", { site = p.site }, 10000) end
function M.egress_ip()         return ubus_xr("egress_ip", {}, 12000) end
function M.geo_lookup(p)       p = type(p) == "table" and p or {}; return ubus_xr("geo_lookup", { query = p.query, action = p.action or "match" }, 15000) end
function M.xray_generator(p)   p = type(p) == "table" and p or {}; return ubus_xr("xray_generator", { type = p.type, params = p.params or "" }, 10000) end
function M.conntrack_flush()   return ubus_xr("conntrack_flush", {}) end
function M.bind_dhcp_lease(p)  p = type(p) == "table" and p or {}; return ubus_xr("bind_dhcp_lease", { mac = p.mac, ip = p.ip, name = p.name or "" }) end
function M.clean_log(p)        p = type(p) == "table" and p or {}; local t = (p.type == "xroute" or p.type == "xray-dns") and p.type or "xray-c"; return ubus_xr("log_clean", { type = t }) end
function M.hot_rule_add(p)     p = type(p) == "table" and p or {}; return ubus_xr("hot_rule_add", { domain = trim(tostring(p.domain or "")), action = trim(tostring(p.action or "")) }, 15000) end

function M.update_subscriptions()
    local r = ubus_xr("update_subscriptions", {}, 65000)
    if type(r) == "table" then return r end
    return { ok = false, error = (type(r) == "table" and r.error) or "subscription update failed" }
end

function M.get_logs(p)
    p = type(p) == "table" and p or {}
    local kind = (p.type == "xroute") and "xroute" or "xray-c"
    return { ok = true, content = read_file_tail("/var/run/xroute/" .. kind .. ".log", 65536) }
end

function M.dns_unmatched_list()
    local r = ubus_xr("dns_unmatched_list", {}, 10000)
    if type(r) ~= "table" or r.ok == false then
        return { ok = false, error = (type(r) == "table" and r.error) or "ubus call failed", capturing = true, fallback_server = "", history_bytes = 65536, counts = { fallback = 0, proxy = 0, direct = 0, all = 0 }, items = {} }
    end
    r.ok = true
    if type(r.items) ~= "table" then r.items = {} end
    return r
end

return M
