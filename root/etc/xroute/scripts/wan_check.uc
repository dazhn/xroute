#!/usr/bin/ucode
/*
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * Smooth WAN change handler (P4):
 * Only reloads xroute when the WAN public IPv4 /24 prefix (for ECS auto)
 * or active proxy node domain resolutions actually change.
 */

'use strict';

import { open, popen, readfile, writefile } from 'fs';
import { connect } from 'ubus';
import { cursor } from 'uci';
import { getTime, isEmpty, validation, RUN_DIR } from 'xroute';

const STATE_FILE = RUN_DIR + '/wan_state.json';
const LOG_FILE = RUN_DIR + '/xroute.log';

function log(msg) {
	const f = open(LOG_FILE, 'a');
	if (f) {
		f.write(`${getTime()} [WAN-CHECK] ${msg}\n`);
		f.close();
	}
}

const uci = cursor();
uci.load('xroute');

if (uci.get('xroute', 'config', 'enabled') !== '1')
	exit(0);

function ipv6_prefix_56(ip6) {
	const halves = split(lc(ip6), '::');
	if (length(halves) > 2)
		return null;
	const left = length(halves[0]) ? split(halves[0], ':') : [];
	const right = (length(halves) === 2 && length(halves[1])) ? split(halves[1], ':') : [];
	const missing = 8 - length(left) - length(right);
	if (missing < 0)
		return null;
	const full = [...left];
	for (let i = 0; i < missing; i++)
		push(full, '0');
	for (let h in right)
		push(full, h);
	if (length(full) !== 8)
		return null;
	const h0 = hex(full[0]), h1 = hex(full[1]), h2 = hex(full[2]), h3 = hex(full[3]) & 0xff00;
	return sprintf('%x:%x:%x:%x::/56', h0, h1, h2, h3);
}

function get_wan_public_prefix() {
	try {
		const ubus = connect();
		const st = ubus ? ubus.call('network.interface', 'status', { interface: 'wan' }) : null;
		if (st && type(st['ipv4-address']) === 'array') {
			for (let addr in st['ipv4-address']) {
				const ip = addr.address;
				if (!validation('ip4addr', ip))
					continue;
				const oct = map(split(ip, '.'), (p) => int(p));
				if (length(oct) !== 4)
					continue;
				const a = oct[0], b = oct[1], c = oct[2];
				if (a === 0 || a === 10 || a === 127 || a >= 224 ||
				    (a === 100 && b >= 64 && b <= 127) ||
				    (a === 169 && b === 254) ||
				    (a === 172 && b >= 16 && b <= 31) ||
				    (a === 192 && b === 168))
					continue;
				return `${a}.${b}.${c}.0/24`;
			}
		}
		if (uci.get('xroute', 'config', 'ipv6_support') === '1') {
			const st6 = ubus ? ubus.call('network.interface', 'status', { interface: 'wan6' }) : null;
			for (let s in [st6, st]) {
				if (!s || type(s['ipv6-address']) !== 'array')
					continue;
				for (let addr in s['ipv6-address']) {
					const ip6 = lc(addr.address || '');
					if (validation('ip6addr', ip6) && (substr(ip6, 0, 1) === '2' || substr(ip6, 0, 1) === '3')) {
						const p56 = ipv6_prefix_56(ip6);
						if (p56)
							return p56;
					}
				}
			}
		}
	} catch (e) {}
	return null;
}

function resolve_host_ips(host) {
	const ips = [];
	const fd = popen(`nslookup ${replace(host, /[^A-Za-z0-9._-]/g, '')} 2>/dev/null`);
	if (!fd)
		return ips;
	let in_answer = false;
	for (let line = fd.read('line'); length(line); line = fd.read('line')) {
		if (match(line, /^Name:/)) {
			in_answer = true;
			continue;
		}
		if (!in_answer)
			continue;
		const m = match(trim(line), /^Address( [0-9]+)?:[ \t]+([0-9A-Fa-f:.]+)/);
		if (m && (validation('ip4addr', m[2]) || validation('ip6addr', m[2])))
			push(ips, m[2]);
	}
	fd.close();
	return sort(uniq(ips));
}

function has_wan_global_ipv6() {
	try {
		const ubus = connect();
		if (ubus) {
			for (let ifname in ['wan6', 'wan', 'wwan6', 'wwan']) {
				const st = ubus.call('network.interface', 'status', { interface: ifname });
				if (!st || type(st['ipv6-address']) !== 'array')
					continue;
				for (let addr in st['ipv6-address']) {
					const ip6 = lc(addr.address || '');
					if (validation('ip6addr', ip6) && (substr(ip6, 0, 1) === '2' || substr(ip6, 0, 1) === '3'))
						return true;
				}
			}
		}
	} catch (e) {}
	return false;
}

const raw_ecs_mode = uci.get('xroute', 'dns', 'client_subnet_mode');
const manual_ecs = uci.get('xroute', 'dns', 'client_subnet');
const ecs_auto = (!raw_ecs_mode || raw_ecs_mode === 'auto') && isEmpty(manual_ecs);
const cur_prefix = ecs_auto ? get_wan_public_prefix() : null;
const cur_wan_ipv6 = has_wan_global_ipv6();

const raw_nodes = uci.get('xroute', 'config', 'proxy_nodes');
let active_ids = (type(raw_nodes) === 'array') ? [...raw_nodes] : (!isEmpty(raw_nodes) ? [raw_nodes] : []);
const add_node_id = (nid) => {
	if (!isEmpty(nid) && uci.get('xroute', nid) === 'node' && index(active_ids, nid) === -1)
		push(active_ids, nid);
};
add_node_id(uci.get('xroute', 'config', 'main_node'));
add_node_id(uci.get('xroute', 'preset_main', 'node'));
uci.foreach('xroute', 'routing_node', (cfg) => {
	if (cfg.enabled === '1')
		add_node_id(cfg.node);
});
uci.foreach('xroute', 'routing_rule', (cfg) => {
	if (cfg.enabled === '1')
		add_node_id(cfg.outbound);
});
uci.foreach('xroute', 'lan_host', (cfg) => {
	if (cfg.enabled === '1' && cfg.mode === 'outbound')
		add_node_id(cfg.outbound);
});

let prev_state = null;
const raw_prev = readfile(STATE_FILE);
if (!isEmpty(raw_prev)) {
	try {
		prev_state = json(raw_prev);
	} catch (e) {}
}

const node_ips = {};
for (let nid in active_ids) {
	const addr = uci.get('xroute', nid, 'address');
	if (isEmpty(addr))
		continue;
	const clean = replace(addr, /\[|\]/g, '');
	if (!validation('ip4addr', clean) && !validation('ip6addr', clean)) {
		const resolved = resolve_host_ips(clean);
		if (!length(resolved) && prev_state?.node_ips?.[clean] && length(prev_state.node_ips[clean]))
			node_ips[clean] = prev_state.node_ips[clean];
		else
			node_ips[clean] = resolved;
	}
}

const cur_state = {
	wan_prefix24: cur_prefix,
	wan_has_ipv6: cur_wan_ipv6,
	node_ips
};

writefile(STATE_FILE, sprintf('%.J\n', cur_state));

if (!prev_state) {
	log('Initialized WAN state snapshot; skipping unnecessary reload.');
	exit(0);
}

const changed = (sprintf('%J', prev_state) !== sprintf('%J', cur_state));
if (!changed) {
	log('WAN up event: ECS /24 and node IPs unchanged; keeping existing connections.');
	exit(0);
}

log('WAN up event: ECS /24 or node IPs changed; reloading xroute.');
system('/etc/init.d/xroute reload >/dev/null 2>&1');
