#!/usr/bin/ucode
/*
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * Auto-detect IPv6 capability on both local WAN and active proxy node:
 * - Enable proxy DNS IPv6 (AAAA) only when BOTH local network AND proxy exit support IPv6.
 * - If either side lacks IPv6, force proxy DNS to UseIPv4 (direct DNS keeps dual-stack).
 */

'use strict';

import { access, open, popen, readfile, unlink, writefile } from 'fs';
import { connect } from 'ubus';
import { cursor } from 'uci';
import { getTime, isEmpty, validation, RUN_DIR } from 'xroute';

const PROBE_FILE = RUN_DIR + '/proxy_ipv6_probe.json';
const PLAN_FILE = RUN_DIR + '/plan.json';
const LOG_FILE = RUN_DIR + '/xroute.log';
const LOCK_FILE = '/var/lock/xroute_ipv6_probe.lock';

function log(msg) {
	const f = open(LOG_FILE, 'a');
	if (f) {
		f.write(`${getTime()} [IPV6-PROBE] ${msg}\n`);
		f.close();
	}
}

/* Simple non-blocking lock to prevent overlapping probes */
if (access(LOCK_FILE)) {
	const raw_lock = trim(readfile(LOCK_FILE) || '');
	const lock_ts = int(raw_lock) || 0;
	if (lock_ts > 0 && (time() - lock_ts) < 20)
		exit(0);
}
writefile(LOCK_FILE, `${time()}\n`);

function cleanup_and_exit(code) {
	unlink(LOCK_FILE);
	exit(code);
}

const uci = cursor();
uci.load('xroute');

if (uci.get('xroute', 'config', 'enabled') !== '1')
	cleanup_and_exit(0);

const raw_mode = uci.get('xroute', 'dns', 'proxy_dns_ipv4_only');
const mode = (raw_mode === '1' || raw_mode === '0') ? raw_mode : 'auto';
if (mode !== 'auto')
	cleanup_and_exit(0);

const mixed_port = int(uci.get('xroute', 'infra', 'mixed_port') || '5330') || 5330;

function get_active_main_node_id() {
	const raw_pn = uci.get('xroute', 'config', 'proxy_nodes');
	if (type(raw_pn) === 'array' && length(raw_pn) && !isEmpty(raw_pn[0]))
		return '' + raw_pn[0];
	if (type(raw_pn) === 'string' && !isEmpty(raw_pn)) {
		const parts = split(trim(raw_pn), /[ \t\r\n,]+/);
		if (length(parts) && !isEmpty(parts[0]))
			return parts[0];
	}
	return uci.get('xroute', 'config', 'main_node') || uci.get('xroute', 'preset_main', 'node') || '';
}

function has_local_wan_ipv6() {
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

	/* Fallback: check default IPv6 route & global unicast address */
	const fd = popen('ip -6 route show default 2>/dev/null');
	if (fd) {
		const out = trim(fd.read('all') || '');
		fd.close();
		if (length(out)) {
			const afd = popen('ip -6 addr show scope global 2>/dev/null');
			if (afd) {
				const aout = afd.read('all') || '';
				afd.close();
				if (match(aout, /inet6[ \t]+[23][0-9a-fA-F:]+/))
					return true;
			}
		}
	}
	return false;
}

function wait_socks_ready(port) {
	for (let i = 0; i < 8; i++) {
		const fd = popen(`ss -ltn 2>/dev/null | grep -q ":${port} " && echo ok || (netstat -ltn 2>/dev/null | grep -q ":${port} " && echo ok)`);
		if (fd) {
			const res = trim(fd.read('all') || '');
			fd.close();
			if (res === 'ok')
				return true;
		}
		sleep(500);
	}
	return false;
}

function probe_proxy_ipv6(port) {
	if (!wait_socks_ready(port))
		return false;

	const targets = [
		'https://[2606:4700:4700::1111]/cdn-cgi/trace',
		'https://[2001:4860:4860::8888]/'
	];

	for (let url in targets) {
		const fd = popen(`curl -s -o /dev/null -w "%{http_code}" --connect-timeout 2 --max-time 3 -x socks5://127.0.0.1:${port} "${url}" 2>/dev/null`);
		if (!fd)
			continue;
		const code = trim(fd.read('all') || '');
		fd.close();
		if (length(code) === 3 && code !== '000')
			return true;
	}
	return false;
}

const node_id = get_active_main_node_id();
const local_ipv6 = has_local_wan_ipv6();
const proxy_ipv6 = local_ipv6 ? probe_proxy_ipv6(mixed_port) : false;
const effective_ipv4_only = !(local_ipv6 && proxy_ipv6);

const state = {
	node_id,
	local_ipv6,
	proxy_ipv6,
	effective_ipv4_only,
	ts: time()
};
writefile(PROBE_FILE, sprintf('%.J\n', state));

let applied = null;
const raw_plan = readfile(PLAN_FILE);
if (!isEmpty(raw_plan)) {
	try {
		const plan = json(raw_plan);
		if (type(plan) === 'object' && type(plan.proxy_dns_ipv4_only_applied) === 'bool')
			applied = plan.proxy_dns_ipv4_only_applied;
	} catch (e) {}
}

if (applied !== null && applied !== effective_ipv4_only) {
	log(`node=${node_id} local_ipv6=${local_ipv6} proxy_ipv6=${proxy_ipv6} -> proxy_dns_ipv4_only=${effective_ipv4_only} (reloading Xray)`);
	system('XR_FROM_IPV6_PROBE=1 /etc/init.d/xroute fast_reload_xray >/dev/null 2>&1');
} else {
	log(`node=${node_id} local_ipv6=${local_ipv6} proxy_ipv6=${proxy_ipv6} -> proxy_dns_ipv4_only=${effective_ipv4_only}`);
}

cleanup_and_exit(0);
