#!/usr/bin/ucode
/*
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * Copyright (C) 2026 XRoute
 */

'use strict';

import { REGION_PRESETS, getGeoCatalog } from 'geo_catalog';
import { readfile } from 'fs';
import { connect as ubus_connect } from 'ubus';
import { cursor } from 'uci';
import { isEmpty, parseGeoDatTags, parseURL, validation, XR_DIR } from 'xroute';

const env_uci_dir = getenv('XR_UCI_DIR');
const env_res_dir = getenv('XR_RESOURCES_DIR');
const ACTUAL_RES_DIR = !isEmpty(env_res_dir) ? env_res_dir : (XR_DIR + '/resources');

function is_low_mem_device() {
	const raw = readfile('/proc/meminfo');
	if (isEmpty(raw))
		return false;
	const m = match(raw, /MemTotal:\s*([0-9]+)\s*kB/);
	return !!(m && int(m[1]) > 0 && int(m[1]) <= 131072);
}
const LOW_MEM_DEVICE = is_low_mem_device();

const PRESET_ALIASES = {
	bypass_mainland_china: 'china',
	gfwlist: 'china',
	ir_whitelist: 'ir',
	ru_whitelist: 'ru',
	ru_blacklist: 'ru',
};
const LEGACY_DIRECT_FALLBACK_ALIASES = ['gfwlist', 'ru_blacklist'];

const VALID_PRESETS = [
	'china',
	'proxy_mainland_china',
	'ir',
	'ru',
	'global',
	...keys(PRESET_ALIASES)
];

let preset = null;
let node_arg = null;
let from_legacy = false;
let automatic = false;

for (let i = 0; i < length(ARGV); i++) {
	const a = ARGV[i];
	if (a === '--auto')
		automatic = true;
	else if (a === '--from-legacy')
		from_legacy = true;
	else if (!preset)
		preset = a;
	else if (!node_arg)
		node_arg = a;
}

if (!(preset in VALID_PRESETS)) {
	warn(`Usage: apply_preset.uc <${join('|', VALID_PRESETS)}> [node_id] [--from-legacy]\n`);
	exit(1);
}

const force_direct_fallback = (preset in LEGACY_DIRECT_FALLBACK_ALIASES);
const canonical_preset = PRESET_ALIASES[preset] || preset;

const uci = env_uci_dir ? cursor(env_uci_dir) : cursor();
const uciconfig = 'xroute';
if (!uci.load(uciconfig)) die('Could not load XRoute configuration');

/* Recheck after acquiring the preset lock. A download can finish after the user
 * has already selected a mode or the other resource has applied a preset. */
if (automatic) {
	if (uci.get(uciconfig, 'config', 'routing_mode') === 'global' ||
	    !isEmpty(uci.get(uciconfig, 'config', 'routing_preset')))
		exit(2);
	const needs = getGeoCatalog().region_preset_tags[canonical_preset];
	if (!needs) exit(2);
	for (let kind in ['geoip', 'geosite']) {
		const name = kind + '.dat';
		const tags = parseGeoDatTags(readfile(ACTUAL_RES_DIR + '/' + name) || readfile('/usr/share/xray/' + name));
		const required = [...needs[kind]];
		if (kind === 'geosite' && !LOW_MEM_DEVICE) push(required, 'category-ads-all');
		if (kind === 'geoip') push(required, 'private');
		const missing = filter(required, tag => index(tags, tag) < 0);
		if (length(missing)) {
			warn('Automatic preset skipped. Missing ' + kind + ': ' + join(', ', missing) + '\n');
			exit(2);
		}
	}
}

if (node_arg && node_arg !== '-' && node_arg !== 'urltest' &&
    uci.get(uciconfig, node_arg, 'subscription_missing') === '1')
	exit(1);

/* Resolve target proxy node before resetting routing_node 'preset_main' */
let resolved_node = null;
if (!isEmpty(node_arg) && node_arg !== '-') {
	if (node_arg === 'urltest' || uci.get(uciconfig, node_arg))
		resolved_node = node_arg;
}

if (!resolved_node) {
	const cur_pm_node = uci.get(uciconfig, 'preset_main', 'node');
	if (cur_pm_node === 'urltest' || (!isEmpty(cur_pm_node) && uci.get(uciconfig, cur_pm_node)))
		resolved_node = cur_pm_node;
}

if (!resolved_node && from_legacy) {
	const legacy_main = uci.get(uciconfig, 'config', 'main_node');
	if (legacy_main === 'urltest' || (!isEmpty(legacy_main) && uci.get(uciconfig, legacy_main)))
		resolved_node = legacy_main;
}

if (!resolved_node) {
	const first_node = uci.get_first(uciconfig, 'node');
	if (!isEmpty(first_node))
		resolved_node = first_node;
}

const has_node = !isEmpty(resolved_node);

/* Preserve legacy URLTest settings if migrating */
let legacy_ut_nodes = null, legacy_ut_interval = null;
if (resolved_node === 'urltest') {
	if (from_legacy) {
		legacy_ut_nodes = uci.get(uciconfig, 'config', 'main_urltest_nodes');
		legacy_ut_interval = uci.get(uciconfig, 'config', 'main_urltest_interval');
	}
	if (isEmpty(legacy_ut_nodes))
		legacy_ut_nodes = uci.get(uciconfig, 'preset_main', 'urltest_nodes');
	if (isEmpty(legacy_ut_interval))
		legacy_ut_interval = uci.get(uciconfig, 'preset_main', 'urltest_interval');
}

/* Capture legacy DNS strings before touching anything */
const legacy_dns_str = from_legacy ? uci.get(uciconfig, 'config', 'dns_server') : null;
const legacy_cn_dns_str = from_legacy ? uci.get(uciconfig, 'config', 'china_dns_server') : null;

function read_domain_file(path) {
	const raw = readfile(path);
	if (isEmpty(raw))
		return [];
	let list = [];
	for (let line in split(trim(raw), /[\r\n]/)) {
		const s = trim(line);
		if (!isEmpty(s) && !match(s, /^#/))
			push(list, s);
	}
	return list;
}

const legacy_direct_list = from_legacy ? read_domain_file(ACTUAL_RES_DIR + '/direct_list.txt') : [];
const legacy_proxy_list = from_legacy ? read_domain_file(ACTUAL_RES_DIR + '/proxy_list.txt') : [];

function parse_dns_spec(addr_str, def_type, def_server, def_port, def_path) {
	if (isEmpty(addr_str) || type(addr_str) !== 'string' || addr_str === 'wan')
		return { type: def_type, server: def_server, server_port: def_port, path: def_path };

	const clean = replace(addr_str, /\+local:\/\//, '://');
	if (!match(clean, /:\/\//)) {
		const host = replace(clean, /\[|\]/g, '');
		if (validation('ip4addr', host) || validation('ip6addr', host))
			return { type: 'udp', server: host, server_port: '53', path: null };
		return { type: def_type, server: def_server, server_port: def_port, path: def_path };
	}

	const u = parseURL(clean);
	if (!u || isEmpty(u.hostname))
		return { type: def_type, server: def_server, server_port: def_port, path: def_path };

	const host = replace(u.hostname, /\[|\]/g, '');
	switch (u.protocol) {
	case 'https':
		return {
			type: 'https',
			server: host,
			server_port: (u.port && u.port !== '443') ? u.port : null,
			path: (u.pathname && u.pathname !== '/') ? u.pathname : '/dns-query'
		};
	case 'tcp':
		return {
			type: 'tcp',
			server: host,
			server_port: u.port || '53',
			path: null
		};
	case 'udp':
	default:
		return {
			type: 'udp',
			server: host,
			server_port: u.port || '53',
			path: null
		};
	}
}

function set_section_fields(sec_id, sec_type, fields) {
	uci.set(uciconfig, sec_id, sec_type);
	for (let k in keys(fields)) {
		const v = fields[k];
		if (v !== null && v !== '')
			uci.set(uciconfig, sec_id, k, v);
	}
}

function delete_sections_by_type(sec_type) {
	let to_del = [];
	uci.foreach(uciconfig, sec_type, (cfg) => {
		push(to_del, cfg['.name']);
	});
	for (let id in to_del)
		uci.delete(uciconfig, id);
}

/* Global uses the built-in runtime profile. Leave split settings and their order intact. */
if (canonical_preset === 'global') {
	if (!uci.get(uciconfig, 'config')) uci.set(uciconfig, 'config', 'xroute');
	if (node_arg && node_arg !== '-' && node_arg !== 'urltest') {
		if (uci.get(uciconfig, node_arg) !== 'node' || uci.get(uciconfig, node_arg, 'subscription_missing') === '1')
			exit(1);
		const pool = uci.get(uciconfig, 'config', 'proxy_nodes');
		const next = [node_arg];
		if ((uci.get(uciconfig, 'config', 'balancer_strategy') || 'disabled') !== 'disabled' && type(pool) === 'array')
			for (let nid in pool)
				if (nid !== node_arg && uci.get(uciconfig, nid) === 'node' && uci.get(uciconfig, nid, 'subscription_missing') !== '1') push(next, nid);
		uci.set(uciconfig, 'config', 'proxy_nodes', next);
		uci.set(uciconfig, 'config', 'main_node', node_arg);
		if (uci.get(uciconfig, 'preset_main')) uci.set(uciconfig, 'preset_main', 'node', node_arg);
	} else if (from_legacy && has_node && resolved_node !== 'urltest') {
		uci.set(uciconfig, 'config', 'main_node', resolved_node);
		uci.set(uciconfig, 'config', 'proxy_nodes', [resolved_node]);
	}
	uci.set(uciconfig, 'config', 'routing_mode', 'global');
	if (!uci.commit(uciconfig)) die('Cannot commit XRoute preset');
	exit(0);
}

/* 1. Upsert routing_node 'preset_main' while preserving user custom routing_nodes */
if (uci.get(uciconfig, 'preset_main'))
	uci.delete(uciconfig, 'preset_main');

let pm_fields = {
	label: 'Primary Proxy Node',
	enabled: has_node ? '1' : '0'
};
if (has_node)
	pm_fields.node = resolved_node;
if (resolved_node === 'urltest') {
	if (!isEmpty(legacy_ut_nodes)) pm_fields.urltest_nodes = legacy_ut_nodes;
	if (!isEmpty(legacy_ut_interval)) pm_fields.urltest_interval = legacy_ut_interval;
}
set_section_fields('preset_main', 'routing_node', pm_fields);

/* 2. Snapshot user custom rules before resetting preset sections (rule_sub sections are untouched) */
const saved_custom_nft = [];
const saved_custom_xray = [];
uci.foreach(uciconfig, 'routing_rule', (cfg) => {
	const id = cfg['.name'] || '';
	if (match(id, /^rule_(nft|xray|sub)_/))
		return;
	const copy = {};
	for (let k in keys(cfg)) {
		if (substr(k, 0, 1) !== '.')
			copy[k] = cfg[k];
	}
	if (cfg.engine === 'nft')
		push(saved_custom_nft, { id, fields: copy });
	else
		push(saved_custom_xray, { id, fields: copy });
});

delete_sections_by_type('dns_server');
delete_sections_by_type('dns_rule');
delete_sections_by_type('routing_rule');

/* 3. Create visible DNS servers */
const proxy_spec = parse_dns_spec(legacy_dns_str, 'https', '1.1.1.1', null, '/dns-query');
set_section_fields('preset_dns_proxy', 'dns_server', {
	label: (proxy_spec.server === '1.1.1.1' && proxy_spec.type === 'https') ? 'Proxy DoH (Cloudflare)' : `Proxy DNS (${proxy_spec.server})`,
	enabled: '1',
	type: proxy_spec.type,
	server: proxy_spec.server,
	server_port: proxy_spec.server_port,
	path: proxy_spec.path,
	outbound: 'proxy-out'
});

let wan_isp_dns = null;
try {
	const ubus = ubus_connect();
	const wst = ubus ? ubus.call('network.interface', 'status', { interface: 'wan' }) : null;
	wan_isp_dns = wst?.['dns-server']?.[0] || null;
} catch (e) {}

const default_direct_srv = (canonical_preset === 'china')
	? '223.5.5.5'
	: (wan_isp_dns || ((canonical_preset === 'ru') ? '77.88.8.8' : 'local'));
const direct_spec = parse_dns_spec(legacy_cn_dns_str, 'udp', default_direct_srv, '53', null);
set_section_fields('preset_dns_direct', 'dns_server', {
	label: (direct_spec.server === '223.5.5.5' && direct_spec.type === 'udp')
		? 'Direct DNS (Aliyun)'
		: ((direct_spec.server === 'local') ? 'Direct DNS (WAN ISP)' : `Direct DNS (${direct_spec.server})`),
	enabled: '1',
	type: direct_spec.type,
	server: direct_spec.server,
	server_port: direct_spec.server_port,
	path: direct_spec.path,
	outbound: 'direct-out'
});

/* 4. Ensure base sections exist */
if (!uci.get(uciconfig, 'routing'))
	uci.set(uciconfig, 'routing', 'xroute');
if (!uci.get(uciconfig, 'dns'))
	uci.set(uciconfig, 'dns', 'xroute');
if (!uci.get(uciconfig, 'config'))
	uci.set(uciconfig, 'config', 'xroute');
if (!uci.get(uciconfig, 'control'))
	uci.set(uciconfig, 'control', 'xroute');

/* Clean legacy routing/control options */
uci.delete(uciconfig, 'routing', 'bypass_cn_traffic');
uci.delete(uciconfig, 'control', 'wan_direct_geoip');
uci.delete(uciconfig, 'routing', 'block_quic');
uci.delete(uciconfig, 'routing', 'default_outbound');
uci.delete(uciconfig, 'routing', 'default_outbound_dns');

if (isEmpty(uci.get(uciconfig, 'dns', 'fakedns_pool_v4')))
	uci.set(uciconfig, 'dns', 'fakedns_pool_v4', '198.18.0.0/15');
if (isEmpty(uci.get(uciconfig, 'dns', 'fakedns_pool_v6')))
	uci.set(uciconfig, 'dns', 'fakedns_pool_v6', 'fc00::/18');
if (isEmpty(uci.get(uciconfig, 'dns', 'fakedns_pool_size')))
	uci.set(uciconfig, 'dns', 'fakedns_pool_size', '65535');

uci.delete(uciconfig, 'dns', 'default_strategy');
uci.set(uciconfig, 'dns', 'disable_cache', '0');
uci.set(uciconfig, 'dns', 'disable_cache_expire', '0');
uci.set(uciconfig, 'dns', 'non_ip_query', 'skip');
uci.set(uciconfig, 'dns', 'block_types', '64,65');

const PROXY_PUBLIC_DNS_IPS = [
	'1.1.1.1', '1.0.0.1', '2606:4700:4700::1111', '2606:4700:4700::1001',
	'1.1.1.2', '1.0.0.2', '2606:4700:4700::1112', '2606:4700:4700::1002',
	'1.1.1.3', '1.0.0.3', '2606:4700:4700::1113', '2606:4700:4700::1003',
	'8.8.8.8', '8.8.4.4', '2001:4860:4860::8888', '2001:4860:4860::8844',
	'94.140.14.14', '94.140.15.15', '2a10:50c0::ad1:ff', '2a10:50c0::ad2:ff',
	'94.140.14.15', '94.140.15.16', '2a10:50c0::bad1:ff', '2a10:50c0::bad2:ff',
	'94.140.14.140', '94.140.14.141', '2a10:50c0::1:ff', '2a10:50c0::2:ff',
	'208.67.222.222', '208.67.220.220', '2620:119:35::35', '2620:119:53::53',
	'208.67.222.123', '208.67.220.123', '2620:119:35::123', '2620:119:53::123',
	'9.9.9.9', '149.112.112.112', '2620:fe::9', '2620:fe::fe',
	'9.9.9.11', '149.112.112.11', '2620:fe::11', '2620:fe::fe:11',
	'9.9.9.10', '149.112.112.10', '2620:fe::10', '2620:fe::fe:10',
	'77.88.8.8', '77.88.8.1', '2a02:6b8::feed:0ff', '2a02:6b8:0:1::feed:0ff',
	'77.88.8.88', '77.88.8.2', '2a02:6b8::feed:bad', '2a02:6b8:0:1::feed:bad',
	'77.88.8.7', '77.88.8.3', '2a02:6b8::feed:a11', '2a02:6b8:0:1::feed:a11'
];

function add_legacy_rules() {
	if (length(legacy_proxy_list)) {
		set_section_fields('rule_xray_legacy_proxy', 'routing_rule', {
			label: 'Migrated Proxy Domains',
			enabled: '1',
			engine: 'xray',
			domains: legacy_proxy_list,
			action: 'route',
			outbound: 'proxy-out'
		});
	}
	if (length(legacy_direct_list)) {
		set_section_fields('rule_xray_legacy_direct', 'routing_rule', {
			label: 'Migrated Direct Domains',
			enabled: '1',
			engine: 'xray',
			domains: legacy_direct_list,
			action: 'route',
			outbound: 'direct-out'
		});
	}
}

if (!automatic) uci.set(uciconfig, 'config', 'enabled', has_node ? '1' : '0');


const rp = REGION_PRESETS[canonical_preset];
const fb_is_proxy = force_direct_fallback ? false : rp.default_fallback_proxy;
set_section_fields('preset_dns_fallback', 'dns_server', fb_is_proxy ? {
	label: 'Fallback DNS (Google DoH · ECS)',
	enabled: '1',
	type: 'https',
	server: '8.8.8.8',
	path: '/dns-query',
	outbound: 'auto'
} : {
	label: (direct_spec.server === 'local') ? 'Fallback DNS (WAN ISP · ECS)' : `Fallback DNS (${direct_spec.server} · ECS)`,
	enabled: '1',
	type: direct_spec.type,
	server: direct_spec.server,
	server_port: direct_spec.server_port,
	path: direct_spec.path,
	outbound: 'auto'
});

uci.set(uciconfig, 'routing', 'domain_strategy', 'auto');
uci.set(uciconfig, 'dns', 'default_server', 'preset_dns_fallback');
uci.set(uciconfig, 'dns', 'fakedns_domains', rp.fakedns_domains);

/* --- Layer 1: Kernel nftables rules (engine=nft) --- */
set_section_fields('rule_nft_lan', 'routing_rule', {
	label: 'LAN & Private',
	enabled: '1',
	engine: 'nft',
	geoip: ['private'],
	action: 'route',
	outbound: 'direct-out'
});

if (rp.mode !== 'back_to_region') {
	set_section_fields('rule_nft_block_dot', 'routing_rule', {
		label: 'Block DoT/DoQ (853)',
		enabled: '1',
		engine: 'nft',
		port: ['853'],
		action: 'nft_reject',
		outbound: 'nft-reject'
	});
	const proxy_dns_ips = (canonical_preset === 'ru')
		? filter(PROXY_PUBLIC_DNS_IPS, (ip) => !(ip in ['77.88.8.8', '77.88.8.1', '77.88.8.88']))
		: PROXY_PUBLIC_DNS_IPS;
	set_section_fields('rule_nft_proxy_dns_ip', 'routing_rule', {
		label: 'Proxy DNS IPs',
		enabled: '1',
		engine: 'nft',
		ip_cidr: proxy_dns_ips,
		action: 'route',
		outbound: 'proxy-out'
	});
	set_section_fields('rule_nft_vpn_direct', 'routing_rule', {
		label: 'STUN / VPN UDP Direct',
		enabled: '0',
		engine: 'nft',
		network: 'udp',
		port: ['3478', '19302', '51820', '500', '4500'],
		action: 'route',
		outbound: 'direct-out'
	});
}

/* Custom NFT rules (preserved across region switches) */
for (let item in saved_custom_nft)
	set_section_fields(item.id, 'routing_rule', item.fields);

if (length(rp.direct_geoip)) {
	set_section_fields('rule_nft_direct_ip', 'routing_rule', {
		label: 'Direct IPs',
		enabled: '1',
		engine: 'nft',
		geoip: rp.direct_geoip,
		action: 'route',
		outbound: 'direct-out'
	});
}

if (rp.mode !== 'back_to_region') {
	/* Place QUIC block after Direct IPs so domestic UDP 443 returns directly without being dropped */
	set_section_fields('rule_nft_quic', 'routing_rule', {
		label: 'Block QUIC (UDP 443)',
		enabled: '1',
		engine: 'nft',
		network: 'udp',
		port: ['443'],
		action: 'nft_reject',
		outbound: 'nft-reject'
	});
}

if (length(rp.proxy_geoip)) {
	set_section_fields('rule_nft_proxy_ip', 'routing_rule', {
		label: (rp.mode === 'back_to_region') ? 'Target Region IPs' : 'Proxy IPs',
		enabled: '1',
		engine: 'nft',
		geoip: rp.proxy_geoip,
		action: 'route',
		outbound: 'proxy-out'
	});
}

/* --- Layer 2: Application Xray rules (engine=xray) --- */
add_legacy_rules();

if (rp.mode !== 'back_to_region' && length(rp.domestic_doh_domains || [])) {
	set_section_fields('rule_xray_block_doh', 'routing_rule', {
		label: 'Block Local DoH (443)',
		enabled: '1',
		engine: 'xray',
		domains: rp.domestic_doh_domains,
		port: ['443'],
		action: 'reject',
		outbound: 'block-out'
	});
}

if (rp.mode !== 'back_to_region') {
	set_section_fields('rule_xray_block_canary', 'routing_rule', {
		label: 'Block Browser/iCloud Canary',
		enabled: '0',
		engine: 'xray',
		domains: ['use-application-dns.net', 'mask.icloud.com', 'mask-h2.icloud.com'],
		action: 'reject',
		outbound: 'block-out'
	});
	set_section_fields('rule_xray_bt', 'routing_rule', {
		label: 'BT / PT Direct',
		enabled: '1',
		engine: 'xray',
		protocol: ['bittorrent'],
		action: 'route',
		outbound: 'direct-out'
	});
}

/* Restore user rules without injecting diagnostic domains into their policy. */
for (let item in saved_custom_xray)
	set_section_fields(item.id, 'routing_rule', item.fields);

set_section_fields('rule_xray_ads', 'routing_rule', {
	label: 'Block Ads',
	enabled: LOW_MEM_DEVICE ? '0' : '1',
	engine: 'xray',
	geosite: ['category-ads-all'],
	action: 'reject',
	outbound: 'block-out'
});

if (length(rp.proxy_geosite)) {
	set_section_fields('rule_xray_proxy_dom', 'routing_rule', {
		label: (rp.mode === 'back_to_region') ? 'Target Region Domains' : 'Proxy Domains',
		enabled: '1',
		engine: 'xray',
		geosite: rp.proxy_geosite,
		action: 'route',
		outbound: 'proxy-out'
	});
}

if (length(rp.direct_geosite) || length(rp.direct_domains || [])) {
	set_section_fields('rule_xray_direct_dom', 'routing_rule', {
		label: 'Direct Domains',
		enabled: '1',
		engine: 'xray',
		geosite: length(rp.direct_geosite) ? rp.direct_geosite : null,
		domains: length(rp.direct_domains || []) ? rp.direct_domains : null,
		dns_fallback: length(rp.direct_geoip) ? '1' : '0',
		dns_expected_geoip: length(rp.direct_geoip) ? rp.direct_geoip : null,
		action: 'route',
		outbound: 'direct-out'
	});
}

if (rp.mode === 'back_to_region') {
	set_section_fields('rule_xray_bt', 'routing_rule', {
		label: 'BitTorrent',
		enabled: '1',
		engine: 'xray',
		protocol: ['bittorrent'],
		action: 'route',
		outbound: 'direct-out'
	});
}

set_section_fields('rule_xray_final', 'routing_rule', {
	label: 'Unmatched Fallback',
	enabled: '1',
	engine: 'xray',
	port: ['0-65535'],
	action: 'route',
	outbound: (rp.mode === 'back_to_region') ? 'direct-out' : 'auto'
});

uci.set(uciconfig, 'config', 'routing_mode', 'proxy');
uci.set(uciconfig, 'config', 'routing_preset', canonical_preset);
if (!uci.commit(uciconfig)) die('Cannot commit XRoute preset');
