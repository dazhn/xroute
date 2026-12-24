/*
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * Copyright (C) 2026 XRoute
 *
 * Single source of truth for UCI configuration writes shared by LuCI Web and GL.iNet 4.x.
 * Used by `config_write({ op, payload })` on both `xroute` and `luci.xroute`.
 */

'use strict';

import { readfile } from 'fs';
import { rand } from 'math';
import { cursor } from 'uci';
import { isEmpty, validation, isFastIPv4Cidr } from '/etc/xroute/scripts/xroute.uc';
import { GEO_SOURCES_META } from '/etc/xroute/scripts/geo_catalog.uc';

const NODE_STR_FIELDS = [
	'label', 'type', 'address', 'port', 'uuid', 'password', 'username',
	'shadowsocks_encrypt_method', 'vmess_encrypt', 'vless_flow', 'packet_encoding',
	'transport', 'ws_host', 'ws_path', 'websocket_early_data', 'websocket_early_data_header',
	'grpc_servicename', 'httpupgrade_host', 'http_path',
	'xhttp_mode', 'xhttp_host', 'xhttp_path', 'xhttp_extra',
	'tls', 'tls_sni', 'tls_utls', 'tls_cert_sha256', 'tls_verify_name',
	'tls_min_version', 'tls_max_version', 'tls_ech', 'tls_ech_config',
	'tls_reality', 'tls_reality_public_key', 'tls_reality_short_id',
	'hysteria_obfs_type', 'hysteria_obfs_password', 'hysteria_hop_interval',
	'hysteria_down_mbps', 'hysteria_up_mbps',
	'wireguard_private_key', 'wireguard_peer_public_key', 'wireguard_pre_shared_key',
	'wireguard_mtu', 'wireguard_persistent_keepalive_interval',
	'multiplex', 'multiplex_max_streams',
	'udp_over_tcp', 'udp_over_tcp_version',
	'tcp_fast_open', 'tcp_multi_path',
	'dialer_proxy', 'chain_exit_node', 'tls_fragment', 'tls_fragment_packets', 'tls_fragment_length', 'tls_fragment_interval'
];

const NODE_LIST_FIELDS = [
	'tls_alpn', 'hysteria_hopping_port', 'wireguard_local_address', 'wireguard_reserved'
];

const VALID_GEO_SRCS = {};
for (let it in (GEO_SOURCES_META.geoip || [])) VALID_GEO_SRCS[it.id] = true;
for (let it in (GEO_SOURCES_META.geosite || [])) VALID_GEO_SRCS[it.id] = true;

function strTrim(v) {
	if (v == null) return '';
	return trim('' + v);
}

function validSid(id) {
	return type(id) === 'string' && !!match(id, /^[A-Za-z0-9_]+$/);
}

function normBool(v, def) {
	if (v == null) return def || '0';
	if (v === true || v === 1 || v === '1' || v === 'true') return '1';
	return '0';
}

function toList(v) {
	const out = [];
	if (type(v) === 'array') {
		for (let item in v) {
			const s = strTrim(item);
			if (length(s)) push(out, s);
		}
	} else if (v != null) {
		const s = strTrim(v);
		if (length(s)) push(out, s);
	}
	return out;
}

function setList(c, sid, opt, arr) {
	const clean = toList(arr);
	if (length(clean)) c.set('xroute', sid, opt, clean);
	else c.delete('xroute', sid, opt);
}

function genUniqueId(c, prefix) {
	for (let i = 0; i < 16; i++) {
		const id = prefix + sprintf('%04x%04x', time() & 0xffff, rand() & 0xffff);
		if (!c.get('xroute', id)) return id;
	}
	return prefix + time() + '_' + (rand() % 9000 + 1000);
}

function normRuleDns(val) {
	const v = strTrim(val || 'auto');
	if (!length(v) || v === 'auto') return 'auto';
	if (v === 'direct') return 'preset_dns_direct';
	if (v === 'proxy') return 'preset_dns_proxy';
	if (v === 'fallback') return 'preset_dns_fallback';
	return v;
}

function parseDnsSpec(raw, def_type, def_server, def_port, def_path) {
	const s = strTrim(raw);
	if (!length(s) || s === 'local' || s === 'wan')
		return { type: 'udp', server: 'local', server_port: null, path: null };

	let proto = 'udp', rest = s;
	const pm = match(s, /^([A-Za-z]+)?:\/\/(.+)$/);
	if (pm && length(pm[1])) {
		proto = lc(pm[1]);
		rest = pm[2];
	}
	let hostport = rest, path = null;
	const sl = index(rest, '/');
	if (sl !== -1) {
		hostport = substr(rest, 0, sl);
		path = substr(rest, sl);
	}
	let host = '', port = null;
	if (substr(hostport, 0, 1) === '[') {
		const bm = match(hostport, /^\[([^\]]+)\](:([0-9]+))?$/);
		if (bm) {
			host = bm[1];
			port = length(bm[3] || '') ? bm[3] : null;
		}
	} else {
		const colons = split(hostport, ':');
		if (length(colons) > 2) {
			host = hostport;
		} else if (length(colons) === 2) {
			host = colons[0];
			port = length(colons[1]) ? colons[1] : null;
		} else {
			host = hostport;
		}
	}
	if (!length(host))
		return { type: def_type, server: def_server, server_port: def_port, path: def_path };

	if (proto === 'https')
		return { type: 'https', server: host, server_port: (port && port !== '443') ? port : null, path: (path && path !== '/') ? path : '/dns-query' };
	if (proto === 'tcp')
		return { type: 'tcp', server: host, server_port: port || '53', path: null };
	return { type: 'udp', server: host, server_port: port || '53', path: null };
}

function upsertDns(c, sid, spec, label, outbound) {
	if (!c.get('xroute', sid))
		c.set('xroute', sid, 'dns_server');
	c.set('xroute', sid, 'label', label);
	c.set('xroute', sid, 'enabled', '1');
	c.set('xroute', sid, 'type', spec.type);
	c.set('xroute', sid, 'server', spec.server);
	if (spec.server_port) c.set('xroute', sid, 'server_port', spec.server_port);
	else c.delete('xroute', sid, 'server_port');
	if (spec.path) c.set('xroute', sid, 'path', spec.path);
	else c.delete('xroute', sid, 'path');
	if (outbound) c.set('xroute', sid, 'outbound', outbound);
}

function parseDnatTarget(raw) {
	const s = strTrim(raw);
	if (!length(s))
		return null;
	/* Dynamic self-reflection (Hairpin loopback to sender's own IP): self or self:port */
	const ms = match(lc(s), /^self(:([0-9]{1,5}))?$/);
	if (ms) {
		if (ms[2] != null && length(ms[2])) {
			const port = int(ms[2]);
			if (port < 1 || port > 65535) return null;
			return `self:${port}`;
		}
		return 'self';
	}
	/* IPv4[:port] */
	const m4 = match(s, /^([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})(:([0-9]{1,5}))?$/);
	if (m4) {
		const parts = split(m4[1], '.');
		for (let p in parts) {
			const n = int(p);
			if (n < 0 || n > 255) return null;
		}
		if (m4[3] != null && length(m4[3])) {
			const port = int(m4[3]);
			if (port < 1 || port > 65535) return null;
			return `${m4[1]}:${port}`;
		}
		return m4[1];
	}
	/* [IPv6]:port */
	const m6p = match(s, /^\[([0-9a-fA-F:]+)\]:([0-9]{1,5})$/);
	if (m6p) {
		const port = int(m6p[2]);
		if (index(m6p[1], ':') === -1 || port < 1 || port > 65535) return null;
		return `[${m6p[1]}]:${port}`;
	}
	/* Bare IPv6 */
	if (index(s, ':') !== -1 && match(s, /^[0-9a-fA-F:]+$/))
		return s;
	return null;
}

function referencedBy(c, removed) {
	const refs = [];
	for (let kind in ['routing_rule', 'rule_sub', 'lan_host', 'routing_node', 'node', 'dns_server']) {
		c.foreach('xroute', kind, (item) => {
			if (removed[item['.name']] || item['.name'] === 'preset_main') return;
			for (let field in ['outbound', 'node', 'policy', 'dialer_proxy', 'chain_exit_node', 'urltest_nodes'])
				for (let id in toList(item[field]))
					if (removed[id]) push(refs, item['.name']);
		});
	}
	return length(refs) ? 'Reassign node references before deleting: ' + join(', ', refs) : null;
}

function cleanupNodeRefs(c, deleted_set) {
	const raw_nodes = toList(c.get('xroute', 'config', 'proxy_nodes'));
	const kept = [];
	for (let nid in raw_nodes) {
		if (!deleted_set[nid]) push(kept, nid);
	}
	if (length(kept)) c.set('xroute', 'config', 'proxy_nodes', kept);
	else c.delete('xroute', 'config', 'proxy_nodes');

	const main_node = c.get('xroute', 'config', 'main_node');
	if (main_node && deleted_set[main_node]) {
		if (length(kept)) c.set('xroute', 'config', 'main_node', kept[0]);
		else c.delete('xroute', 'config', 'main_node');
	}
	const pm_node = c.get('xroute', 'preset_main', 'node');
	if (pm_node && deleted_set[pm_node]) {
		if (length(kept)) c.set('xroute', 'preset_main', 'node', kept[0]);
		else c.delete('xroute', 'preset_main', 'node');
	}
	c.foreach('xroute', 'node', (s) => {
		if (s.dialer_proxy && deleted_set[s.dialer_proxy])
			c.delete('xroute', s['.name'], 'dialer_proxy');
		if (s.chain_exit_node && deleted_set[s.chain_exit_node])
			c.delete('xroute', s['.name'], 'chain_exit_node');
	});
	c.foreach('xroute', 'routing_rule', (s) => {
		if (s.outbound && deleted_set[s.outbound])
			c.set('xroute', s['.name'], 'outbound', 'proxy-out');
	});
	c.foreach('xroute', 'rule_sub', (s) => {
		if (s.policy && deleted_set[s.policy])
			c.set('xroute', s['.name'], 'policy', 'proxy');
	});
	c.foreach('xroute', 'lan_host', (s) => {
		if (s.outbound && deleted_set[s.outbound]) {
			c.delete('xroute', s['.name'], 'outbound');
			c.delete('xroute', s['.name'], 'outbound_global');
			if (s.mode === 'outbound')
				c.set('xroute', s['.name'], 'mode', 'proxy');
		}
	});
}

function hasDialerCycle(c, start_id, next_id) {
	let cur = next_id, steps = 0;
	while (length(cur) && steps < 32) {
		if (cur === start_id) return true;
		cur = strTrim(c.get('xroute', cur, 'dialer_proxy'));
		steps++;
	}
	return false;
}

function addressOverlap(a, b) {
	if (a === b) return true;
	const l = split(a, '/'), r = split(b, '/');
	const x = iptoarr(l[0]), y = iptoarr(r[0]);
	if (!x || !y || length(x) !== length(y)) return false;
	let bits = min(int(l[1] || length(x) * 8), int(r[1] || length(y) * 8));
	for (let i = 0; bits > 0; bits -= 8, i++) {
		const mask = bits >= 8 ? 255 : (255 << (8 - bits));
		if ((x[i] & mask) !== (y[i] & mask)) return false;
	}
	return true;
}

function deviceConflict(c, id, target) {
	const leases = {};
	for (let line in split(readfile('/tmp/dhcp.leases') || '', '\n')) {
		const v = split(line, /\s+/);
		if (length(v) >= 3 && (!int(v[0]) || int(v[0]) > time()))
			leases[lc(v[1])] = v[2];
	}
	const t = lc(target);
	let conflict = null;
	c.foreach('xroute', 'lan_host', s => {
		if (s['.name'] === id || s.enabled !== '1' || conflict) return;
		const other = lc(trim(s.target || s.macaddr || ''));
		if (other && (other === t || addressOverlap(leases[t] || t, leases[other] || other)))
			conflict = other;
	});
	return conflict ? { ok: false, error: 'Device policy overlaps active target: ' + conflict } : null;
}

export function handleConfigWrite(op, params, helpers) {
	params = (type(params) === 'object') ? params : {};
	const h = (type(helpers) === 'object') ? helpers : {};
	const smartReload = () => h.smart_reload ? h.smart_reload() : 'full';
	const reloadIfRunning = () => { if (h.reload_if_running) h.reload_if_running(); };
	const stopService = () => { if (h.stop_service) h.stop_service(); };
	const nodeHotOp = (act, nid) => h.node_hot_op ? h.node_hot_op(act, nid) : { hot: false };
	const updateRuleSubs = (id, compile_only) => h.update_rule_subs ? h.update_rule_subs(id, compile_only) : { ok: false };

	const c = cursor();
	c.load('xroute');

	if (op === 'save_basic') {
		if (params.ipv6_support != null)
			c.set('xroute', 'config', 'ipv6_support', normBool(params.ipv6_support, '0'));
		if (type(params.proxy_nodes) === 'array') {
			const clean = [];
			const old_pool = toList(c.get('xroute', 'config', 'proxy_nodes'));
			for (let nid in toList(params.proxy_nodes)) {
				if (validSid(nid) && c.get('xroute', nid, 'subscription_missing') === '1' &&
				    (index(old_pool, nid) < 0 || (!length(clean) && old_pool[0] !== nid)))
					return { ok: false, error: 'Node no longer listed by subscription' };
				if (validSid(nid) && c.get('xroute', nid) === 'node')
					push(clean, nid);
			}
			if (length(clean)) {
				c.set('xroute', 'config', 'proxy_nodes', clean);
				c.set('xroute', 'config', 'main_node', clean[0]);
				if (c.get('xroute', 'preset_main'))
					c.set('xroute', 'preset_main', 'node', clean[0]);
			} else {
				c.delete('xroute', 'config', 'proxy_nodes');
				c.delete('xroute', 'config', 'main_node');
				if (c.get('xroute', 'preset_main'))
					c.delete('xroute', 'preset_main', 'node');
			}
		}
		if (params.balancer_strategy != null)
			c.set('xroute', 'config', 'balancer_strategy', '' + params.balancer_strategy);
		if (params.balancer_probe_url != null) {
			const v = strTrim(params.balancer_probe_url);
			if (length(v)) c.set('xroute', 'config', 'balancer_probe_url', v);
			else c.delete('xroute', 'config', 'balancer_probe_url');
		}
		if (params.balancer_probe_interval != null) {
			const v = strTrim(params.balancer_probe_interval);
			if (length(v)) c.set('xroute', 'config', 'balancer_probe_interval', v);
			else c.delete('xroute', 'config', 'balancer_probe_interval');
		}
		if (params.log_level != null)
			c.set('xroute', 'config', 'log_level', '' + params.log_level);

		let geo_changed = false;
		if (params.geoip_source && VALID_GEO_SRCS[params.geoip_source]) {
			c.set('xroute', 'config', 'geoip_source', params.geoip_source);
			geo_changed = true;
		}
		if (params.geosite_source && VALID_GEO_SRCS[params.geosite_source]) {
			c.set('xroute', 'config', 'geosite_source', params.geosite_source);
			geo_changed = true;
		}
		if (params.geodata_source && VALID_GEO_SRCS[params.geodata_source]) {
			c.set('xroute', 'config', 'geodata_source', params.geodata_source);
			geo_changed = true;
		}
		c.commit('xroute');
		if (geo_changed) {
			return {
				ok: true,
				geoip_source: c.get('xroute', 'config', 'geoip_source') || c.get('xroute', 'config', 'geodata_source') || 'xtls',
				geosite_source: c.get('xroute', 'config', 'geosite_source') || c.get('xroute', 'config', 'geodata_source') || 'xtls'
			};
		}
		reloadIfRunning();
		return { ok: true };
	}

	if (op === 'save_subscription') {
		const raw_hr = (params.auto_update_time != null) ? strTrim(params.auto_update_time) : '2';
		if (!match(raw_hr, /^[0-9]+$/) || int(raw_hr) < 0 || int(raw_hr) > 23)
			return { ok: false, error: 'invalid auto_update_time (0-23)' };
		if (!c.get('xroute', 'subscription'))
			c.set('xroute', 'subscription', 'xroute');
		c.set('xroute', 'subscription', 'auto_update', normBool(params.auto_update, '0'));
		c.set('xroute', 'subscription', 'auto_update_time', '' + int(raw_hr));
		c.set('xroute', 'subscription', 'update_via_proxy', normBool(params.update_via_proxy, '0'));
		setList(c, 'subscription', 'subscription_url', params.subscription_url);
		c.set('xroute', 'subscription', 'filter_nodes', '' + (params.filter_nodes || 'disabled'));
		setList(c, 'subscription', 'filter_keywords', params.filter_keywords);
		const ua = strTrim(params.user_agent);
		if (length(ua)) c.set('xroute', 'subscription', 'user_agent', ua);
		else c.delete('xroute', 'subscription', 'user_agent');
		if (params.packet_encoding != null) {
			const pe = strTrim(params.packet_encoding);
			if (length(pe)) c.set('xroute', 'subscription', 'packet_encoding', pe);
			else c.delete('xroute', 'subscription', 'packet_encoding');
		}
		c.commit('xroute');
		reloadIfRunning();
		return { ok: true };
	}

	if (op === 'save_node') {
		const is_new = !length(strTrim(params.id));
		let id;
		if (is_new) {
			id = genUniqueId(c, 'node_');
			c.set('xroute', id, 'node');
		} else {
			id = strTrim(params.id);
			if (!validSid(id) || c.get('xroute', id) !== 'node')
				return { ok: false, error: 'invalid node id' };
		}
		for (let k in ['dialer_proxy', 'chain_exit_node'])
			if (params[k] && c.get('xroute', params[k], 'subscription_missing') === '1' && c.get('xroute', id, k) !== params[k])
				return { ok: false, error: 'Replace missing chain node' };
		const dp_check = strTrim(params.dialer_proxy);
		if (length(dp_check) && (dp_check === id || hasDialerCycle(c, id, dp_check)))
			return { ok: false, error: 'circular chain/dialer_proxy dependency detected' };
		if (params.type === 'chain') {
			const entry_id = dp_check;
			const exit_id = strTrim(params.chain_exit_node);
			if (!validSid(entry_id) || c.get('xroute', entry_id) !== 'node')
				return { ok: false, error: 'invalid entry node' };
			if (!validSid(exit_id) || c.get('xroute', exit_id) !== 'node')
				return { ok: false, error: 'invalid exit node' };
			if (entry_id === exit_id || entry_id === id || exit_id === id)
				return { ok: false, error: 'entry and exit nodes must be distinct' };
			if (c.get('xroute', exit_id, 'type') === 'chain')
				return { ok: false, error: 'exit node cannot be a chain node' };
			if (!length(strTrim(params.label))) {
				const e1 = c.get('xroute', entry_id, 'label') || entry_id;
				const e2 = c.get('xroute', exit_id, 'label') || exit_id;
				params.label = e1 + ' → ' + e2;
			}
			params.address = '';
			params.port = '';
		}
		for (let f in NODE_STR_FIELDS) {
			if (exists(params, f)) {
				const v = strTrim(params[f]);
				if (length(v)) c.set('xroute', id, f, v);
				else c.delete('xroute', id, f);
			}
		}
		for (let f in NODE_LIST_FIELDS) {
			if (exists(params, f))
				setList(c, id, f, params[f]);
		}
		c.commit('xroute');
		const hr = nodeHotOp('upsert', id);
		if (hr && hr.hot === true)
			return { ok: true, id, hot: true };
		reloadIfRunning();
		return { ok: true, id, hot: false };
	}

	if (op === 'import_links') {
		const items = params.nodes;
		if (type(items) !== 'array' || !length(items))
			return { ok: false, error: 'no valid nodes' };
		const pe = c.get('xroute', 'subscription', 'packet_encoding') || 'xudp';
		let count = 0;
		for (let n in items) {
			if (type(n) !== 'object' || !n.type || !n.address || !n.port) continue;
			const req_sid = strTrim(n.id);
			let sid = null;
			if (validSid(req_sid)) {
				const ex = c.get('xroute', req_sid);
				if (!ex || ex === 'node') sid = req_sid;
			}
			if (!sid) sid = genUniqueId(c, 'node_');
			c.set('xroute', sid, 'node');
			for (let f in NODE_STR_FIELDS) {
				if (exists(n, f)) {
					const v = strTrim(n[f]);
					if (length(v)) c.set('xroute', sid, f, v);
				}
			}
			for (let f in NODE_LIST_FIELDS) {
				if (exists(n, f)) setList(c, sid, f, n[f]);
			}
			if ((n.type === 'vless' || n.type === 'vmess') && !n.packet_encoding)
				c.set('xroute', sid, 'packet_encoding', pe);
			count++;
		}
		c.commit('xroute');
		return { ok: true, imported: count };
	}

	if (op === 'delete_node') {
		const id = strTrim(params.id);
		if (!validSid(id) || c.get('xroute', id) !== 'node')
			return { ok: false, error: 'node not found' };
		let was_active = (c.get('xroute', 'config', 'main_node') === id) || (c.get('xroute', 'preset_main', 'node') === id);
		if (!was_active) {
			for (let nid in toList(c.get('xroute', 'config', 'proxy_nodes'))) {
				if (nid === id) { was_active = true; break; }
			}
		}
		const reason = referencedBy(c, { [id]: true });
		if (reason) return { ok: false, error: reason };
		c.delete('xroute', id);
		cleanupNodeRefs(c, { [id]: true });
		let has_node = false;
		c.foreach('xroute', 'node', () => { has_node = true; });
		let stopped = false;
		if (!has_node || (!c.get('xroute', 'config', 'main_node') && !c.get('xroute', 'preset_main', 'node') && !length(toList(c.get('xroute', 'config', 'proxy_nodes'))))) {
			c.set('xroute', 'config', 'enabled', '0');
			stopped = true;
		}
		c.commit('xroute');
		if (stopped) {
			stopService();
			return { ok: true, hot: false, stopped: true };
		}
		if (!was_active) {
			const hr = nodeHotOp('remove', id);
			if (hr && hr.hot === true)
				return { ok: true, hot: true };
		}
		reloadIfRunning();
		return { ok: true, hot: false };
	}

	if (op === 'remove_sub_nodes') {
		const to_del = [], deleted_set = {};
		c.foreach('xroute', 'node', (s) => {
			if (!isEmpty(s.grouphash)) {
				push(to_del, s['.name']);
				deleted_set[s['.name']] = true;
			}
		});
		const reason = referencedBy(c, deleted_set);
		if (reason) return { ok: false, error: reason };
		for (let id in to_del) c.delete('xroute', id);
		cleanupNodeRefs(c, deleted_set);
		let has_node = false;
		c.foreach('xroute', 'node', () => { has_node = true; });
		let stopped = false;
		if (!has_node || (!c.get('xroute', 'config', 'main_node') && !c.get('xroute', 'preset_main', 'node') && !length(toList(c.get('xroute', 'config', 'proxy_nodes'))))) {
			c.set('xroute', 'config', 'enabled', '0');
			stopped = true;
		}
		c.commit('xroute');
		if (stopped) stopService();
		else reloadIfRunning();
		return { ok: true, removed: length(to_del), stopped };
	}

	if (op === 'save_geodata') {
		for (let src in [params.geoip_source, params.geosite_source])
			if (src && !VALID_GEO_SRCS[src]) return { ok: false, error: 'Invalid GeoData source' };
		if (params.geoip_source && VALID_GEO_SRCS[params.geoip_source])
			c.set('xroute', 'config', 'geoip_source', params.geoip_source);
		if (params.geosite_source && VALID_GEO_SRCS[params.geosite_source])
			c.set('xroute', 'config', 'geosite_source', params.geosite_source);
		if (type(params.rules) === 'object') {
			for (let rid, en in params.rules) {
				const id = strTrim(rid);
				if (validSid(id) && c.get('xroute', id) === 'routing_rule')
					c.set('xroute', id, 'enabled', normBool(en, '0'));
			}
		}
		c.commit('xroute');
		if (normBool(params.skip_reload, '0') === '1')
			return { ok: true, apply_mode: 'download' };
		return { ok: true, apply_mode: smartReload() };
	}

	if (op === 'save_rule_subs') {
		if (type(params.items) !== 'array' || (params.delete_ids != null && type(params.delete_ids) !== 'array'))
			return { ok: false, error: 'Invalid rule subscription batch' };
		const seen = {};
		for (let item in params.items) {
			if (type(item) !== 'object') return { ok: false, error: 'Invalid rule subscription' };
			const id = strTrim(item.id);
			if (id && (!validSid(id) || seen[id] || c.get('xroute', id) !== 'rule_sub'))
				return { ok: false, error: 'Invalid or outdated subscription: ' + id };
			if (id) seen[id] = true;
			const pol = strTrim(item.policy || 'proxy');
			if (validSid(pol) && c.get('xroute', pol, 'subscription_missing') === '1' && (!id || c.get('xroute', id, 'policy') !== pol))
				return { ok: false, error: 'Select a listed subscription node' };
			if (!(pol in ['direct', 'reject', 'proxy']) && !(validSid(pol) && c.get('xroute', pol) === 'node'))
				return { ok: false, error: 'Missing subscription target: ' + pol };
		}
		for (let id in (params.delete_ids || []))
			if (!validSid(id) || seen[id] || c.get('xroute', id) !== 'rule_sub')
				return { ok: false, error: 'Invalid subscription deletion: ' + id };
		if (type(params.items) === 'array') {
			for (let item in params.items) {
				if (type(item) !== 'object') continue;
				let id = strTrim(item.id);
				if (!length(id)) {
					id = genUniqueId(c, 'sub_u_');
					c.set('xroute', id, 'rule_sub');
				}
				if (item.label != null) c.set('xroute', id, 'label', strTrim(item.label) || id);
				c.set('xroute', id, 'enabled', normBool(item.enabled, '0'));
				let pol = strTrim(item.policy || 'proxy');
				if (!(pol in ['direct', 'reject', 'proxy']) && !(validSid(pol) && c.get('xroute', pol) === 'node'))
					pol = 'proxy';
				c.set('xroute', id, 'policy', pol);
				if (exists(item, 'url')) setList(c, id, 'url', item.url);
			}
		}
		if (type(params.delete_ids) === 'array') {
			for (let did in params.delete_ids) {
				const id = strTrim(did);
				if (validSid(id) && c.get('xroute', id) === 'rule_sub')
					c.delete('xroute', id);
			}
		}
		c.commit('xroute');
		const fetch_all = normBool(params.fetch_all, '0') === '1';
		const result = updateRuleSubs('', fetch_all ? '0' : '1');
		return { ...result, saved: true };
	}

	if (op === 'save_dns_adv') {
		if (normBool(params.static_hosts_enabled, c.get('xroute','dns','static_hosts_enabled')) === '1') {
			for (let line in toList(params.static_hosts)) {
				const name = lc(split(line, /[\s,]+/)[0]);
				if (match(name, /^(full:|domain:)?healthcheck\.xroute\.internal\.?$/))
					return { ok: false, error: 'Reserved DNS Guard host: healthcheck.xroute.internal' };
			}
		}
		if (!c.get('xroute', 'infra')) c.set('xroute', 'infra', 'xroute');
		if (!c.get('xroute', 'dns')) c.set('xroute', 'dns', 'xroute');
		if (!c.get('xroute', 'routing')) c.set('xroute', 'routing', 'xroute');
		if (!c.get('xroute', 'config')) c.set('xroute', 'config', 'xroute');

		if (params.dns_redirect != null) c.set('xroute', 'infra', 'dns_redirect', normBool(params.dns_redirect, '1'));
		if (params.ipv6_support != null) c.set('xroute', 'config', 'ipv6_support', normBool(params.ipv6_support, '0'));
		if (params.direct_dns != null) {
			const sp = parseDnsSpec(params.direct_dns, 'udp', 'local', null, null);
			const lbl = (sp.server === 'local') ? 'Direct DNS (WAN ISP)' : ((sp.server === '223.5.5.5' && sp.type === 'udp') ? 'Direct DNS (Aliyun)' : ('Direct DNS (' + sp.server + ')'));
			upsertDns(c, 'preset_dns_direct', sp, lbl, 'direct-out');
		}
		if (params.proxy_dns != null) {
			const sp = parseDnsSpec(params.proxy_dns, 'https', '1.1.1.1', null, '/dns-query');
			if (sp.server in ['local', 'wan', 'localhost'])
				return { ok: false, error: 'Proxy DNS needs an explicit resolver' };
			const lbl = (sp.server === '1.1.1.1' && sp.type === 'https') ? 'Proxy DoH (Cloudflare)' : ('Proxy DNS (' + sp.server + ')');
			upsertDns(c, 'preset_dns_proxy', sp, lbl, 'proxy-out');
		}
		if (params.fallback_dns != null) {
			const sp = parseDnsSpec(params.fallback_dns, 'https', '8.8.8.8', null, '/dns-query');
			const lbl = (sp.server === 'local') ? 'Fallback DNS (WAN ISP · ECS)' : ('Fallback DNS (' + sp.server + ' · ECS)');
			upsertDns(c, 'preset_dns_fallback', sp, lbl, 'auto');
			c.set('xroute', 'dns', 'default_server', 'preset_dns_fallback');
		}
		if (params.fakedns_enabled != null) c.set('xroute', 'dns', 'fakedns_enabled', normBool(params.fakedns_enabled, '0'));
		if (params.fakedns_pool_v4 != null) {
			const v = strTrim(params.fakedns_pool_v4);
			if (length(v)) c.set('xroute', 'dns', 'fakedns_pool_v4', v);
			else c.delete('xroute', 'dns', 'fakedns_pool_v4');
		}
		if (params.fakedns_pool_v6 != null) {
			const v = strTrim(params.fakedns_pool_v6);
			if (length(v)) c.set('xroute', 'dns', 'fakedns_pool_v6', v);
			else c.delete('xroute', 'dns', 'fakedns_pool_v6');
		}
		if (params.fakedns_pool_size != null) {
			const v = strTrim(params.fakedns_pool_size);
			if (length(v)) c.set('xroute', 'dns', 'fakedns_pool_size', v);
			else c.delete('xroute', 'dns', 'fakedns_pool_size');
		}
		if (exists(params, 'fakedns_domains')) setList(c, 'dns', 'fakedns_domains', params.fakedns_domains);
		if (params.domain_strategy != null) c.set('xroute', 'routing', 'domain_strategy', '' + params.domain_strategy);
		if (params.client_subnet != null) {
			const ecs = strTrim(params.client_subnet);
			if (!length(ecs) || lc(ecs) === 'auto') {
				c.set('xroute', 'dns', 'client_subnet_mode', 'auto');
				c.delete('xroute', 'dns', 'client_subnet');
			} else if (lc(ecs) === 'off') {
				c.set('xroute', 'dns', 'client_subnet_mode', 'off');
				c.delete('xroute', 'dns', 'client_subnet');
			} else {
				c.set('xroute', 'dns', 'client_subnet_mode', 'manual');
				c.set('xroute', 'dns', 'client_subnet', ecs);
			}
		}
		if (params.proxy_dns_ipv4_only != null) c.set('xroute', 'dns', 'proxy_dns_ipv4_only', '' + params.proxy_dns_ipv4_only);
		if (params.default_strategy != null) {
			const v = strTrim(params.default_strategy);
			if (length(v)) c.set('xroute', 'dns', 'default_strategy', v);
			else c.delete('xroute', 'dns', 'default_strategy');
		}
		if (params.static_hosts_enabled != null) c.set('xroute', 'dns', 'static_hosts_enabled', normBool(params.static_hosts_enabled, '0'));
		if (exists(params, 'static_hosts')) setList(c, 'dns', 'static_hosts', params.static_hosts);
		if (params.sniff_enabled != null) c.set('xroute', 'config', 'sniff_enabled', normBool(params.sniff_enabled, '1'));
		if (params.sniff_route_only != null) c.set('xroute', 'config', 'sniff_route_only', normBool(params.sniff_route_only, '1'));
		if (params.gomemlimit != null) {
			const v = strTrim(params.gomemlimit);
			if (length(v)) c.set('xroute', 'config', 'gomemlimit', v);
			else c.delete('xroute', 'config', 'gomemlimit');
		}
		if (params.auto_flush_ct != null) c.set('xroute', 'config', 'auto_flush_conntrack', normBool(params.auto_flush_ct, '0'));
		if (params.proxy_protocol != null) c.set('xroute', 'config', 'proxy_protocol', (params.proxy_protocol === 'tcp') ? 'tcp' : 'tcp_udp');
		if (params.proxy_router_output != null) c.set('xroute', 'config', 'proxy_router_output', normBool(params.proxy_router_output, '1'));

		c.commit('xroute');
		return { ok: true, apply_mode: smartReload() };
	}

	if (op === 'toggle_rule') {
		const id = strTrim(params.id);
		if (!validSid(id) || c.get('xroute', id) !== 'routing_rule')
			return { ok: false, error: 'rule not found' };
		c.set('xroute', id, 'enabled', normBool(params.enabled, '0'));
		c.commit('xroute');
		return { ok: true, apply_mode: smartReload() };
	}

	if (op === 'save_rule') {
		const is_new = !length(strTrim(params.id));
		let id;
		if (is_new) {
			id = genUniqueId(c, 'rule_');
			c.set('xroute', id, 'routing_rule');
		} else {
			id = strTrim(params.id);
			if (!validSid(id) || c.get('xroute', id) !== 'routing_rule')
				return { ok: false, error: 'invalid rule id' };
		}
		const old_engine = is_new ? null : ('' + (c.get('xroute', id, 'engine') || 'xray'));
		const new_engine = '' + (params.engine || old_engine || 'xray');
		if (new_engine !== 'xray' && new_engine !== 'nft')
			return { ok: false, error: 'invalid rule engine' };
		if (!is_new && old_engine !== new_engine)
			return { ok: false, error: 'cannot change the engine of an existing rule' };
		const out = '' + (params.outbound || 'proxy-out');
		if (validSid(out) && c.get('xroute', out, 'subscription_missing') === '1' && c.get('xroute', id, 'outbound') !== out)
			return { ok: false, error: 'Select a listed routing node' };
		if (new_engine === 'nft' && out === 'auto')
			return { ok: false, error: 'NFT engine rules cannot use auto outbound' };
		if (new_engine !== 'nft' && (out === 'nft-reject' || out === 'nft-dnat'))
			return { ok: false, error: 'NFT-only action requires NFT engine' };

		let norm_dnat = null;
		if (new_engine === 'nft' && out === 'nft-dnat') {
			norm_dnat = parseDnatTarget(params.dnat_target);
			if (!norm_dnat)
				return { ok: false, error: 'valid DNAT target IP or IP:Port required (e.g. 192.168.8.10:8080)' };
		}

		c.set('xroute', id, 'label', strTrim(params.label) || id);
		c.set('xroute', id, 'enabled', normBool(params.enabled, '1'));
		c.set('xroute', id, 'engine', new_engine);
		if (out === 'block-out') {
			c.set('xroute', id, 'action', 'reject');
			c.set('xroute', id, 'outbound', 'block-out');
			c.delete('xroute', id, 'dnat_target');
		} else if (out === 'nft-reject') {
			c.set('xroute', id, 'action', 'nft_reject');
			c.set('xroute', id, 'outbound', 'nft-reject');
			c.delete('xroute', id, 'dnat_target');
		} else if (out === 'nft-dnat') {
			c.set('xroute', id, 'action', 'dnat');
			c.set('xroute', id, 'outbound', 'nft-dnat');
			c.set('xroute', id, 'dnat_target', norm_dnat);
		} else {
			c.set('xroute', id, 'action', 'route');
			c.set('xroute', id, 'outbound', out);
			c.delete('xroute', id, 'dnat_target');
		}
		const rdns = (new_engine === 'xray') ? normRuleDns(params.dns_server) : 'auto';
		if (rdns !== 'auto') c.set('xroute', id, 'dns_server', rdns);
		else c.delete('xroute', id, 'dns_server');

		if (new_engine === 'xray' && params.dns_fallback != null)
			c.set('xroute', id, 'dns_fallback', normBool(params.dns_fallback, '0'));
		else if (new_engine !== 'xray')
			c.delete('xroute', id, 'dns_fallback');

		if (new_engine !== 'xray')
			c.delete('xroute', id, 'dns_geoip_match');
		else if (params.dns_geoip_match != null)
			c.set('xroute', id, 'dns_geoip_match', normBool(params.dns_geoip_match, '1'));

		if (exists(params, 'dns_expected_geoip')) setList(c, id, 'dns_expected_geoip', new_engine === 'xray' ? params.dns_expected_geoip : []);
		if (exists(params, 'domains')) setList(c, id, 'domains', new_engine === 'xray' ? params.domains : []);
		if (exists(params, 'geosite')) setList(c, id, 'geosite', new_engine === 'xray' ? params.geosite : []);
		if (exists(params, 'geoip')) setList(c, id, 'geoip', params.geoip);
		if (exists(params, 'ip_cidr')) setList(c, id, 'ip_cidr', params.ip_cidr);
		if (exists(params, 'port')) {
			const norm_ports = map(toList(params.port), (p) => replace(p, /:/g, '-'));
			setList(c, id, 'port', norm_ports);
		}
		if (exists(params, 'protocol')) setList(c, id, 'protocol', new_engine === 'xray' ? params.protocol : []);
		if (exists(params, 'rule_list_url')) setList(c, id, 'rule_list_url', params.rule_list_url);
		if (exists(params, 'rule_dat_tags')) setList(c, id, 'rule_dat_tags', new_engine === 'xray' ? params.rule_dat_tags : []);
		if (exists(params, 'rule_list_path')) {
			const lp = (new_engine === 'xray') ? strTrim(params.rule_list_path) : '';
			if (length(lp)) c.set('xroute', id, 'rule_list_path', lp);
			else c.delete('xroute', id, 'rule_list_path');
		}
		if (exists(params, 'network')) {
			const nw = strTrim(params.network);
			if (length(nw)) c.set('xroute', id, 'network', nw);
			else c.delete('xroute', id, 'network');
		}
		for (let leg in ['domain', 'domain_suffix', 'domain_keyword', 'domain_regex', 'port_range', 'ip_is_private'])
			c.delete('xroute', id, leg);

		if (is_new) {
			const anchors = (new_engine === 'nft')
				? ['rule_nft_direct_ip', 'rule_nft_quic', 'rule_nft_proxy_ip', 'rule_xray_ads']
				: ['rule_xray_ads', 'rule_xray_proxy_dom', 'rule_xray_direct_dom', 'rule_xray_final'];
			const idx_map = {};
			c.foreach('xroute', 'routing_rule', (s) => { idx_map[s['.name']] = s['.index']; });
			for (let an in anchors) {
				if (idx_map[an] != null) {
					c.reorder('xroute', id, idx_map[an]);
					break;
				}
			}
		}
		c.commit('xroute');
		return { ok: true, id, apply_mode: smartReload() };
	}

	if (op === 'delete_rule') {
		const id = strTrim(params.id);
		if (!validSid(id) || match(id, /^rule_(nft|xray|sub)_/))
			return { ok: false, error: 'preset rules cannot be deleted' };
		if (c.get('xroute', id) !== 'routing_rule')
			return { ok: false, error: 'rule not found' };
		c.delete('xroute', id);
		c.commit('xroute');
		return { ok: true, apply_mode: smartReload() };
	}

	if (op === 'move_rule') {
		const id = strTrim(params.id);
		const dir = (params.direction === 'down') ? 'down' : 'up';
		if (!validSid(id) || match(id, /^rule_(nft|xray|sub)_/) || c.get('xroute', id) !== 'routing_rule')
			return { ok: false, error: 'only custom rules can be reordered' };
		const customs = [];
		c.foreach('xroute', 'routing_rule', (s) => {
			if (!match(s['.name'], /^rule_(nft|xray|sub)_/))
				push(customs, { id: s['.name'], idx: s['.index'] });
		});
		let pos = -1;
		for (let i = 0; i < length(customs); i++) {
			if (customs[i].id === id) { pos = i; break; }
		}
		if (pos === -1)
			return { ok: false, error: 'rule not found' };
		const target_pos = (dir === 'up') ? (pos - 1) : (pos + 1);
		if (target_pos < 0 || target_pos >= length(customs))
			return { ok: true, apply_mode: 'noop' };
		c.reorder('xroute', id, customs[target_pos].idx);
		c.commit('xroute');
		return { ok: true, apply_mode: smartReload() };
	}

	if (op === 'save_control') {
		if (params.lan_proxy_mode != null && !(params.lan_proxy_mode in ['disabled', 'listed_only', 'except_listed']))
			return { ok: false, error: 'Invalid LAN policy' };
		if (!c.get('xroute', 'control')) c.set('xroute', 'control', 'xroute');
		if (params.lan_proxy_mode != null) c.set('xroute', 'control', 'lan_proxy_mode', '' + params.lan_proxy_mode);
		if (exists(params, 'listen_interfaces')) setList(c, 'control', 'listen_interfaces', params.listen_interfaces);
		if (exists(params, 'bind_interface')) {
			const bi = strTrim(params.bind_interface);
			if (length(bi)) c.set('xroute', 'control', 'bind_interface', bi);
			else c.delete('xroute', 'control', 'bind_interface');
		}
		c.commit('xroute');
		reloadIfRunning();
		return { ok: true };
	}

	if (op === 'save_lan_host') {
		const target = strTrim(params.target);
		if (!match(target, /^([a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2}$/) && !isFastIPv4Cidr(target) &&
			!validation('ip6addr', target) && !validation('cidr6', target))
			return { ok: false, error: 'Invalid device address' };
		if (!(params.mode in ['proxy', 'bypass', 'reject', 'global', 'outbound']))
			return { ok: false, error: 'Invalid device policy' };
		if (normBool(params.enabled, '1') === '1') {
			const conflict = deviceConflict(c, strTrim(params.id), target);
			if (conflict) return conflict;
		}
		if (params.mode === 'outbound' && validSid(params.outbound) && c.get('xroute', params.outbound, 'subscription_missing') === '1' &&
		    (!validSid(params.id) || c.get('xroute', params.id, 'outbound') !== params.outbound))
			return { ok: false, error: 'Select a listed device node' };
		if (params.mode === 'outbound' && !(params.outbound in ['proxy-out', 'preset_main', 'preset_out_proxy']) &&
			(!validSid(params.outbound) || c.get('xroute', params.outbound) !== 'node'))
			return { ok: false, error: 'Select a valid dedicated node' };
		let id = strTrim(params.id);
		if (length(id)) {
			if (!validSid(id) || c.get('xroute', id) !== 'lan_host')
				return { ok: false, error: 'invalid lan_host id' };
		} else {
			id = c.add('xroute', 'lan_host');
		}
		c.set('xroute', id, 'label', strTrim(params.label));
		c.set('xroute', id, 'enabled', normBool(params.enabled, '1'));
		c.set('xroute', id, 'target', target);
		c.set('xroute', id, 'mode', '' + (params.mode || 'proxy'));
		if (params.mode === 'outbound' && length(strTrim(params.outbound))) {
			c.set('xroute', id, 'outbound', strTrim(params.outbound));
			c.set('xroute', id, 'outbound_global', normBool(params.outbound_global, '0'));
		} else {
			c.delete('xroute', id, 'outbound');
			c.delete('xroute', id, 'outbound_global');
		}
		c.commit('xroute');
		reloadIfRunning();
		return { ok: true, id };
	}

	if (op === 'toggle_lan_host') {
		const id = strTrim(params.id);
		if (!validSid(id) || c.get('xroute', id) !== 'lan_host')
			return { ok: false, error: 'lan_host not found' };
		if (normBool(params.enabled, '0') === '1') {
			const conflict = deviceConflict(c, id, c.get('xroute', id, 'target') || c.get('xroute', id, 'macaddr') || '');
			if (conflict) return conflict;
		}
		c.set('xroute', id, 'enabled', normBool(params.enabled, '0'));
		c.commit('xroute');
		reloadIfRunning();
		return { ok: true };
	}

	if (op === 'delete_lan_host') {
		const id = strTrim(params.id);
		if (!validSid(id) || c.get('xroute', id) !== 'lan_host')
			return { ok: false, error: 'lan_host not found' };
		c.delete('xroute', id);
		c.commit('xroute');
		reloadIfRunning();
		return { ok: true };
	}

	return { ok: false, error: 'unknown config_write op: ' + op };
};

function formatDnsSec(sec) {
	if (type(sec) !== 'object' || isEmpty(sec.server) || sec.server === 'local' || sec.server === 'wan')
		return '';
	const host = replace('' + sec.server, /^\[|\]$/g, '');
	const h = (index(host, ':') !== -1) ? `[${host}]` : host;
	if (sec.type === 'https') {
		const pp = (!isEmpty(sec.server_port) && sec.server_port !== '443') ? (':' + sec.server_port) : '';
		const p = !isEmpty(sec.path) ? ((substr(sec.path, 0, 1) === '/') ? sec.path : ('/' + sec.path)) : '/dns-query';
		return `https://${h}${pp}${p}`;
	}
	if (sec.type === 'tcp')
		return `tcp://${h}:${sec.server_port || '53'}`;
	return (!isEmpty(sec.server_port) && sec.server_port !== '53') ? `${h}:${sec.server_port}` : host;
}

function readDhcpLeases() {
	const out = [];
	const raw = readfile('/tmp/dhcp.leases') || '';
	for (let line in split(raw, /[\r\n]+/)) {
		const parts = split(trim(line), /[ \t]+/);
		if (length(parts) >= 4) {
			push(out, {
				mac: parts[1],
				ip: parts[2],
				name: (parts[3] && parts[3] !== '*') ? parts[3] : ''
			});
		}
	}
	return out;
}

function listNetDevices() {
	const out = [];
	const raw = readfile('/proc/net/dev') || '';
	for (let line in split(raw, /[\r\n]+/)) {
		const m = match(line, /^[ \t]*([^: \t]+):/);
		if (m && m[1] !== 'lo')
			push(out, m[1]);
	}
	return sort(out);
}

export function handleConfigRead(helpers) {
	const h = (type(helpers) === 'object') ? helpers : {};
	const c = cursor();
	c.load('xroute');

	const cfg = c.get_all('xroute', 'config') || {};
	const infra = c.get_all('xroute', 'infra') || {};
	const routing = c.get_all('xroute', 'routing') || {};
	const dns = c.get_all('xroute', 'dns') || {};
	const sub = c.get_all('xroute', 'subscription') || {};
	const ctrl = c.get_all('xroute', 'control') || {};

	const nodes = [];
	c.foreach('xroute', 'node', (s) => {
		const item = { id: s['.name'], grouphash: s.grouphash || '', subscription_missing: s.subscription_missing || '0' };
		for (let f in NODE_STR_FIELDS)
			item[f] = s[f] || '';
		if (!length(item.label))
			item.label = length(item.address) ? `${item.address}:${item.port}` : item.id;
		for (let f in NODE_LIST_FIELDS)
			item[f] = toList(s[f]);
		push(nodes, item);
	});

	const rules = [];
	c.foreach('xroute', 'routing_rule', (s) => {
		const domains = toList(s.domains);
		for (let d in toList(s.domain)) push(domains, 'full:' + d);
		for (let d in toList(s.domain_suffix)) push(domains, d);
		for (let d in toList(s.domain_keyword)) push(domains, 'keyword:' + d);
		for (let d in toList(s.domain_regex)) push(domains, 'regexp:' + d);
		const geoip = toList(s.geoip);
		if (s.ip_is_private === '1' && index(geoip, 'private') === -1) push(geoip, 'private');
		const ports = toList(s.port);
		for (let p in toList(s.port_range)) push(ports, p);
		push(rules, {
			id: s['.name'],
			label: s.label || s['.name'],
			enabled: s.enabled || '0',
			engine: s.engine || 'xray',
			action: s.action || 'route',
			outbound: s.outbound || 'proxy-out',
			dnat_target: s.dnat_target || '',
			dns_server: normRuleDns(s.dns_server),
			dns_fallback: s.dns_fallback || '0',
			dns_geoip_match: s.dns_geoip_match || '1',
			dns_expected_geoip: toList(s.dns_expected_geoip),
			domains,
			geosite: toList(s.geosite),
			geoip,
			ip_cidr: toList(s.ip_cidr),
			port: ports,
			network: s.network || '',
			protocol: toList(s.protocol),
			rule_list_url: toList(s.rule_list_url),
			rule_list_path: s.rule_list_path || ''
		});
	});

	const lan_hosts = [];
	c.foreach('xroute', 'lan_host', (s) => {
		push(lan_hosts, {
			id: s['.name'],
			label: s.label || '',
			enabled: s.enabled || '1',
			target: s.target || s.macaddr || '',
			mode: s.mode || 'proxy',
			outbound: s.outbound || '',
			outbound_global: s.outbound_global || '0'
		});
	});

	const d_direct = c.get_all('xroute', 'preset_dns_direct') || c.get_all('xroute', 'preset_dns_china');
	const d_proxy = c.get_all('xroute', 'preset_dns_proxy') || c.get_all('xroute', 'preset_dns_overseas');
	const d_fallback = c.get_all('xroute', 'preset_dns_fallback');
	let fb_dns_str = 'https://8.8.8.8/dns-query';
	if (type(d_fallback) === 'object' && !isEmpty(d_fallback.server)) {
		fb_dns_str = formatDnsSec(d_fallback);
	} else {
		const def_key = dns.default_server || 'preset_dns_proxy';
		const leg_sec = c.get_all('xroute', def_key);
		if (type(leg_sec) === 'object' && !isEmpty(leg_sec.server))
			fb_dns_str = formatDnsSec(leg_sec);
	}

	let proxy_nodes = toList(cfg.proxy_nodes);
	const main_node = proxy_nodes[0] || cfg.main_node || (c.get('xroute', 'preset_main', 'node') || '');
	if (!length(proxy_nodes) && length(main_node))
		proxy_nodes = [main_node];

	let ecs_val = '';
	if (dns.client_subnet_mode === 'off') ecs_val = 'off';
	else if (dns.client_subnet_mode === 'manual' && dns.client_subnet) ecs_val = dns.client_subnet;

	const prx_str = formatDnsSec(d_proxy);
	return {
		features: h.features ? h.features() : {},
		runtime: h.runtime ? h.runtime() : {},
		mode: h.mode ? h.mode() : {},
		geoip: h.res_ver ? h.res_ver('geoip') : {},
		geosite: h.res_ver ? h.res_ver('geosite') : {},
		config: {
			enabled: cfg.enabled || '0',
			routing_mode: cfg.routing_mode || 'proxy',
			routing_preset: cfg.routing_preset || '',
			geodata_source: cfg.geodata_source || 'xtls',
			geoip_source: cfg.geoip_source || cfg.geodata_source || 'xtls',
			geosite_source: cfg.geosite_source || cfg.geodata_source || 'xtls',
			ipv6_support: cfg.ipv6_support || '0',
			proxy_nodes,
			main_node,
			balancer_strategy: cfg.balancer_strategy || 'disabled',
			balancer_probe_url: cfg.balancer_probe_url || '',
			balancer_probe_interval: cfg.balancer_probe_interval || '',
			log_level: cfg.log_level || 'warn',
			gomemlimit: cfg.gomemlimit || '',
			auto_flush_ct: cfg.auto_flush_conntrack || cfg.auto_flush_ct || '0',
			proxy_protocol: cfg.proxy_protocol || 'tcp_udp',
			proxy_router_output: cfg.proxy_router_output || '1',
			sniff_enabled: cfg.sniff_enabled || '1',
			sniff_route_only: cfg.sniff_route_only || '1'
		},
		dns: {
			dns_redirect: infra.dns_redirect || '1',
			direct_dns: formatDnsSec(d_direct),
			proxy_dns: length(prx_str) ? prx_str : 'https://1.1.1.1/dns-query',
			fallback_dns: fb_dns_str,
			fakedns_enabled: dns.fakedns_enabled || '0',
			fakedns_pool_v4: dns.fakedns_pool_v4 || '198.18.0.0/15',
			fakedns_pool_v6: dns.fakedns_pool_v6 || 'fc00::/18',
			fakedns_pool_size: dns.fakedns_pool_size || '65535',
			fakedns_domains: toList(dns.fakedns_domains),
			domain_strategy: routing.domain_strategy || 'auto',
			client_subnet: ecs_val,
			proxy_dns_ipv4_only: dns.proxy_dns_ipv4_only || '0',
			default_strategy: dns.default_strategy || '',
			static_hosts_enabled: dns.static_hosts_enabled || '0',
			static_hosts: toList(dns.static_hosts)
		},
		subscription: {
			auto_update: sub.auto_update || '0',
			auto_update_time: sub.auto_update_time || '2',
			update_via_proxy: sub.update_via_proxy || '0',
			subscription_url: toList(sub.subscription_url),
			filter_nodes: sub.filter_nodes || 'disabled',
			filter_keywords: toList(sub.filter_keywords),
			user_agent: sub.user_agent || '',
			packet_encoding: sub.packet_encoding || 'xudp'
		},
		control: {
			lan_proxy_mode: ctrl.lan_proxy_mode || 'disabled',
			listen_interfaces: toList(ctrl.listen_interfaces),
			bind_interface: ctrl.bind_interface || ''
		},
		net_devices: listNetDevices(),
		nodes,
		rules,
		rule_subs_data: h.rule_subs_status ? h.rule_subs_status() : {},
		geodata_tags: h.geodata_tags ? h.geodata_tags() : {},
		lan_hosts,
		dhcp_leases: readDhcpLeases()
	};
};
