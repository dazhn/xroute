#!/usr/bin/ucode
/*
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * Copyright (C) 2023-2025 ImmortalWrt.org
 */

'use strict';

import { access, open, popen, readfile, writefile } from 'fs';
import { md5 } from 'digest';
import { isnan } from 'math';
import { connect } from 'ubus';
import { cursor } from 'uci';

import {
	getTime, isEmpty, encodeGeoSiteList, parseRuleListContent, parseURL, strToBool, strToInt, strToTime,
	removeBlankAttrs, validation, XR_DIR, RUN_DIR
} from 'xroute';
import { buildOutbound, blockOutbound } from 'gen_outbounds';
import { PRESET_ALIASES, REGION_PRESETS } from 'geo_catalog';
import { loadGeoIPCidrsByTag } from 'geo_parser';

const env_uci_dir = getenv('XR_UCI_DIR');
const env_run_dir = getenv('XR_RUN_DIR');
const env_res_dir = getenv('XR_RESOURCES_DIR');
const env_out_file = getenv('XR_OUTPUT_FILE');
const env_emit_outbound = getenv('XR_EMIT_OUTBOUND');
const env_emit_routing = getenv('XR_EMIT_ROUTING');

const ACTUAL_RUN_DIR = !isEmpty(env_run_dir) ? env_run_dir : RUN_DIR;
const ACTUAL_RES_DIR = !isEmpty(env_res_dir) ? env_res_dir : (XR_DIR + '/resources');
const ACTUAL_OUT_FILE = !isEmpty(env_out_file) ? env_out_file : (ACTUAL_RUN_DIR + '/xray-c.json');

/* Logging helper */
system(['mkdir', '-p', ACTUAL_RUN_DIR]);
function toArray(val) {
	if (type(val) === 'array')
		return val;
	return !isEmpty(val) ? [val] : [];
}
function gen_log(msg) {
	warn(msg + '\n');
	const logfile = open(`${ACTUAL_RUN_DIR}/xroute.log`, 'a');
	if (logfile) {
		logfile.write(`${getTime()} [GENERATOR] ${msg}\n`);
		logfile.close();
	}
}

/* UCI config start */
const uci = env_uci_dir ? cursor(env_uci_dir) : cursor();

const uciconfig = 'xroute';
uci.load(uciconfig);

const uciinfra = 'infra',
      ucimain = 'config',
      ucicontrol = 'control';

const ucidnssetting = 'dns',
      ucidnsserver = 'dns_server',
      ucidnsrule = 'dns_rule';

const uciroutingsetting = 'routing',
      uciroutingnode = 'routing_node',
      uciroutingrule = 'routing_rule';

const uciruleset = 'ruleset';

let wan_dns = null;
let wan_status = null;
let wan6_status = null;
try {
	const ubus = connect();
	if (ubus) {
		wan_status = ubus.call('network.interface', 'status', {'interface': 'wan'});
		wan6_status = ubus.call('network.interface', 'status', {'interface': 'wan6'});
		wan_dns = wan_status?.['dns-server']?.[0];
	}
} catch (e) {}
if (!wan_dns)
	wan_dns = '223.5.5.5';

const api_port = uci.get(uciconfig, uciinfra, 'api_port') || '5329';
const dns_port = uci.get(uciconfig, uciinfra, 'dns_port') || '5333';
const http_port = uci.get(uciconfig, uciinfra, 'http_port') || '5334';
const mixed_port = uci.get(uciconfig, uciinfra, 'mixed_port') || '5330';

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

const local_wan_ipv6 = has_local_wan_ipv6();
const ipv6_support = local_wan_ipv6 ? '1' : '0';
const default_interface = uci.get(uciconfig, ucicontrol, 'bind_interface');
const log_level = uci.get(uciconfig, ucimain, 'log_level') || 'warn';

const has_geoip = !!(access(ACTUAL_RES_DIR + '/geoip.dat') || access('/usr/share/xray/geoip.dat'));
const has_geosite = !!(access(ACTUAL_RES_DIR + '/geosite.dat') || access('/usr/share/xray/geosite.dat'));
const configured_mode = uci.get(uciconfig, ucimain, 'routing_mode') || 'proxy';
const forced_global = (!has_geoip || !has_geosite);
const effective_global = (configured_mode === 'global' || forced_global);

const balancer_strategy_raw = uci.get(uciconfig, ucimain, 'balancer_strategy') || 'disabled';
const balancer_strategy = (balancer_strategy_raw in ['leastPing', 'random', 'roundRobin']) ? balancer_strategy_raw : 'disabled';
const balancer_probe_url = uci.get(uciconfig, ucimain, 'balancer_probe_url') || 'https://www.google.com/generate_204';
const balancer_probe_interval = uci.get(uciconfig, ucimain, 'balancer_probe_interval') || '180';

const self_mark = uci.get(uciconfig, uciinfra, 'self_mark') || '100';
const tproxy_port = uci.get(uciconfig, uciinfra, 'tproxy_port') || '5332';
const tproxy_fake_port = uci.get(uciconfig, uciinfra, 'tproxy_fake_port') || '5331';

const dns_default_strategy = uci.get(uciconfig, ucidnssetting, 'default_strategy');
const raw_proxy_dns_ipv4_only = uci.get(uciconfig, ucidnssetting, 'proxy_dns_ipv4_only');
const dns_proxy_ipv4_only_mode = (raw_proxy_dns_ipv4_only === '1' || raw_proxy_dns_ipv4_only === '0') ? raw_proxy_dns_ipv4_only : 'auto';

function get_active_main_node_id() {
	const raw_pn = uci.get(uciconfig, ucimain, 'proxy_nodes');
	if (type(raw_pn) === 'array' && length(raw_pn) && !isEmpty(raw_pn[0]))
		return '' + raw_pn[0];
	if (type(raw_pn) === 'string' && !isEmpty(raw_pn)) {
		const parts = split(trim(raw_pn), /[ \t\r\n,]+/);
		if (length(parts) && !isEmpty(parts[0]))
			return parts[0];
	}
	return uci.get(uciconfig, ucimain, 'main_node') || uci.get(uciconfig, 'preset_main', 'node') || '';
}

function resolve_proxy_dns_ipv4_only() {
	if (dns_proxy_ipv4_only_mode === '1')
		return true;
	if (dns_proxy_ipv4_only_mode === '0')
		return false;
	if (!local_wan_ipv6)
		return true;
	const probe_raw = readfile(RUN_DIR + '/proxy_ipv6_probe.json');
	if (!isEmpty(probe_raw)) {
		try {
			const probe = json(probe_raw);
			const cur_nid = get_active_main_node_id();
			if (type(probe) === 'object' && probe.node_id === cur_nid && probe.local_ipv6 === true && probe.proxy_ipv6 === true)
				return false;
		} catch (e) {}
	}
	return true;
}

const dns_proxy_ipv4_only = resolve_proxy_dns_ipv4_only();
const dns_default_server = uci.get(uciconfig, ucidnssetting, 'default_server') || 'default-dns';
const dns_disable_cache = '0';
const dns_disable_cache_expire = '0';
const dns_non_ip_query = 'skip';
const parsed_block_types = [64, 65];
const dns_client_subnet_raw = trim('' + (uci.get(uciconfig, ucidnssetting, 'client_subnet') || ''));
const dns_client_subnet_mode_raw = uci.get(uciconfig, ucidnssetting, 'client_subnet_mode');
const dns_client_subnet_mode = (lc(dns_client_subnet_raw) === 'off')
	? 'off'
	: (!isEmpty(dns_client_subnet_raw)
		? 'manual'
		: ((dns_client_subnet_mode_raw === 'off') ? 'off' : 'auto'));
const dns_client_subnet = (dns_client_subnet_mode === 'manual') ? dns_client_subnet_raw : null;
const dns_static_hosts_enabled = uci.get(uciconfig, ucidnssetting, 'static_hosts_enabled') || '0';
const dns_static_hosts = (dns_static_hosts_enabled === '1') ? (uci.get(uciconfig, ucidnssetting, 'static_hosts') || []) : [];
const fakedns_enabled = uci.get(uciconfig, ucidnssetting, 'fakedns_enabled') || '0';
const fakedns_pool_v4 = uci.get(uciconfig, ucidnssetting, 'fakedns_pool_v4') || '198.18.0.0/15';
const fakedns_pool_v6 = uci.get(uciconfig, ucidnssetting, 'fakedns_pool_v6') || 'fc00::/18';
const fakedns_pool_size = strToInt(uci.get(uciconfig, ucidnssetting, 'fakedns_pool_size')) || 65535;
const fakedns_domains = uci.get(uciconfig, ucidnssetting, 'fakedns_domains') || [];

const raw_enabled = uci.get(uciconfig, ucimain, 'enabled');
const legacy_default_outbound = uci.get(uciconfig, uciroutingsetting, 'default_outbound');
const service_enabled = !isEmpty(raw_enabled) ? raw_enabled : ((!isEmpty(legacy_default_outbound) && legacy_default_outbound !== 'nil') ? '1' : '0');
const domain_strategy = uci.get(uciconfig, uciroutingsetting, 'domain_strategy');
const udp_timeout = uci.get(uciconfig, uciroutingsetting, 'udp_timeout') || uci.get(uciconfig, uciinfra, 'udp_timeout');

if (service_enabled !== '1' && isEmpty(env_emit_outbound) && isEmpty(env_emit_routing)) {
	gen_log('service is disabled (config.enabled != 1), skipping Xray client config generation.');
	exit(0);
}
/* UCI config end */

/* Helper functions start */
function map_loglevel(lvl) {
	switch (lvl) {
	case 'trace':
	case 'debug':
		return 'debug';
	case 'info':
		return 'info';
	case 'error':
	case 'fatal':
	case 'panic':
		return 'error';
	case 'warn':
	default:
		return 'warning';
	}
}

function map_dns_strategy(st) {
	switch (st) {
	case 'ipv4_only':
	case 'UseIPv4':
		return 'UseIPv4';
	case 'ipv6_only':
	case 'UseIPv6':
		return 'UseIPv6';
	case 'UseSystem':
		return 'UseSystem';
	case 'prefer_ipv4':
	case 'prefer_ipv6':
	case 'UseIP':
		return (ipv6_support === '1') ? 'UseIP' : 'UseIPv4';
	default:
		return (ipv6_support === '1') ? 'UseIP' : 'UseIPv4';
	}
}

function map_sockopt_strategy(st) {
	switch (st) {
	case 'ipv4_only':
	case 'UseIPv4':
		return 'UseIPv4';
	case 'ipv6_only':
	case 'UseIPv6':
		return 'UseIPv6';
	case 'prefer_ipv4':
	case 'UseIPv4v6':
		return 'UseIPv4v6';
	case 'prefer_ipv6':
	case 'UseIPv6v4':
		return 'UseIPv6v4';
	case 'UseIP':
		return 'UseIP';
	default:
		return null;
	}
}

function map_routing_strategy(st, fallback_is_proxy) {
	if (st in ['AsIs', 'IPIfNonMatch', 'IPOnDemand'])
		return st;
	return fallback_is_proxy ? 'IPIfNonMatch' : 'AsIs';
}

function parse_int_list(strlist) {
	if (type(strlist) !== 'array' || isEmpty(strlist))
		return null;

	let nums = [];
	for (let i in strlist) {
		if (!isnan(int(i)))
			push(nums, int(i));
	}
	return length(nums) ? nums : null;
}

function format_dns_obj(addr_str, default_proto) {
	if (isEmpty(addr_str))
		return null;

	/* Never emit +local or localhost under transparent proxy */
	if (addr_str === 'localhost' || addr_str === 'local')
		return { address: wan_dns, port: 53 };

	addr_str = replace(addr_str, /\+local:\/\//, '://');

	if (!match(addr_str, /:\/\//)) {
		if (default_proto && default_proto !== 'udp') {
			addr_str = default_proto + '://' + (validation('ip6addr', addr_str) ? `[${addr_str}]` : addr_str);
		} else {
			const bm6 = match(addr_str, /^\[([^\]]+)\]:([0-9]+)$/);
			if (bm6)
				return { address: bm6[1], port: strToInt(bm6[2]) || 53 };
			if (!validation('ip6addr', addr_str)) {
				const bm4 = match(addr_str, /^([^:]+):([0-9]+)$/);
				if (bm4)
					return { address: bm4[1], port: strToInt(bm4[2]) || 53 };
			}
			return { address: replace(addr_str, /\[|\]/g, ''), port: 53 };
		}
	}

	const u = parseURL(addr_str);
	if (!u)
		return { address: addr_str, port: 53 };

	const bare_host = replace(u.hostname || '', /\[|\]/g, '');
	const host = validation('ip6addr', bare_host) ? `[${bare_host}]` : bare_host;
	switch (u.protocol) {
	case 'udp':
		return { address: bare_host, port: strToInt(u.port) || 53 };
	case 'tcp':
		return { address: `tcp://${host}`, port: strToInt(u.port) || 53 };
	case 'https': {
		const port_part = (u.port && u.port !== '443') ? `:${u.port}` : '';
		const path_part = (u.pathname && u.pathname !== '/') ? u.pathname : '/dns-query';
		return { address: `https://${host}${port_part}${path_part}` };
	}
	default:
		gen_log(`Unsupported DNS protocol '${u.protocol}', falling back to TCP.`);
		return { address: `tcp://${host}`, port: strToInt(u.port) || 53 };
	}
}

function format_port_spec(ports, port_ranges) {
	let items = [];
	const push_items = (val) => {
		if (type(val) === 'array') {
			for (let p in val)
				if (!isEmpty(p))
					push(items, replace(trim('' + p), /:/g, '-'));
		} else if (!isEmpty(val)) {
			for (let p in split(trim('' + val), /[ \t\r\n,]+/))
				if (!isEmpty(p))
					push(items, replace(p, /:/g, '-'));
		}
	};
	push_items(ports);
	push_items(port_ranges);
	return length(items) ? join(',', uniq(items)) : null;
}

function normalize_client_ip(val) {
	if (isEmpty(val))
		return null;
	return replace(trim(val), /\/[0-9]+$/, '');
}

function get_auto_client_ip() {
	if (wan_status && type(wan_status['ipv4-address']) === 'array') {
		for (let addr in wan_status['ipv4-address']) {
			const ip = addr.address;
			if (!validation('ip4addr', ip))
				continue;

			const octets = map(split(ip, '.'), (part) => int(part));
			if (length(octets) !== 4)
				continue;

			const a = octets[0], b = octets[1], c = octets[2];
			if (a === 0 || a === 10 || a === 127 || a >= 224 ||
			    (a === 100 && b >= 64 && b <= 127) ||
			    (a === 169 && b === 254) ||
			    (a === 172 && b >= 16 && b <= 31) ||
			    (a === 192 && b === 168) ||
			    (a === 192 && b === 0 && c === 0) ||
			    (a === 192 && b === 0 && c === 2) ||
			    (a === 192 && b === 88 && c === 99) ||
			    (a === 198 && (b === 18 || b === 19)) ||
			    (a === 198 && b === 51 && c === 100) ||
			    (a === 203 && b === 0 && c === 113))
				continue;

			return ip;
		}
	}

	/* Optional IPv6 global unicast fallback (2000::/3) when no public IPv4 is available */
	if (ipv6_support === '1') {
		for (let st in [wan6_status, wan_status]) {
			if (!st || type(st['ipv6-address']) !== 'array')
				continue;
			for (let addr in st['ipv6-address']) {
				const ip6 = addr.address;
				if (!validation('ip6addr', ip6))
					continue;
				const l6 = lc(ip6);
				if (substr(l6, 0, 1) === '2' || substr(l6, 0, 1) === '3')
					return ip6;
			}
		}
	}

	return null;
}

const dns_client_ip = (dns_client_subnet_mode === 'manual')
	? normalize_client_ip(dns_client_subnet)
	: ((dns_client_subnet_mode === 'auto') ? get_auto_client_ip() : null);
if (dns_client_subnet_mode === 'auto' && !dns_client_ip)
	gen_log('ECS auto mode is enabled, but WAN has no public IPv4 address.');

const node_domain_set = {};
function record_node_domain(addr) {
	if (isEmpty(addr))
		return;
	const clean_addr = replace(addr, /\[|\]/g, '');
	if (!validation('ip4addr', clean_addr) && !validation('ip6addr', clean_addr))
		node_domain_set['full:' + clean_addr] = true;
}

function generate_outbound(node, custom_tag, extra_sockopt) {
	return buildOutbound(node, custom_tag, extra_sockopt, {
		self_mark,
		gen_log,
		record_node_domain
	});
}

function read_list_ruleset(path) {
	const content = readfile(path);
	if (isEmpty(content))
		return { domains: [], ips: [] };
	const parsed = parseRuleListContent(content);
	return { domains: parsed.domains, ips: parsed.ips };
}
/* Helper functions end */

const config = {};

/* Local Xray gRPC API for hot node switching & upsert/remove */
config.api = {
	tag: 'api',
	listen: `127.0.0.1:${int(api_port)}`,
	services: ['HandlerService', 'RoutingService', 'LoggerService']
};

/* Log: error log follows configured log_level (default warning); dedicated access+dnsLog captures DNS queries without info spam */
const mapped_lvl = map_loglevel(log_level);
config.log = {
	access: RUN_DIR + '/xray-dns.log',
	error: RUN_DIR + '/xray-c.log',
	loglevel: mapped_lvl,
	dnsLog: true
};

/* Policy (memory friendly for embedded routers) */
config.policy = {
	levels: {
		'0': {
			bufferSize: 4,
			connIdle: strToInt(udp_timeout)
		}
	}
};

if (fakedns_enabled === '1') {
	config.fakedns = [
		{
			ipPool: fakedns_pool_v4,
			poolSize: fakedns_pool_size
		}
	];
	if (ipv6_support === '1' && !isEmpty(fakedns_pool_v6)) {
		push(config.fakedns, {
			ipPool: fakedns_pool_v6,
			poolSize: fakedns_pool_size
		});
	}
}

/* Inbounds */
config.inbounds = [];
const used_ports = {};
function config_error(reason) {
	gen_log('Configuration rejected: ' + reason);
	warn(reason + '\n');
	exit(1);
}

function reserve_port(p, label) {
	const pn = int(p);
	if (!pn || pn < 1 || pn > 65535 || used_ports[pn]) {
		config_error('Invalid or conflicting port for ' + label + ': ' + pn);
	}
	used_ports[pn] = label;
	return true;
}

reserve_port(api_port, 'api');
reserve_port(dns_port, 'dns-in');
push(config.inbounds, {
	tag: 'dns-in',
	listen: '::',
	port: int(dns_port),
	protocol: 'tunnel',
	settings: {
		address: wan_dns,
		port: 53,
		network: 'tcp,udp'
	}
});

reserve_port(mixed_port, 'mixed-in');
push(config.inbounds, {
	tag: 'mixed-in',
	listen: '::',
	port: int(mixed_port),
	protocol: 'socks',
	settings: {
		udp: true
	}
});

reserve_port(http_port, 'http-in');
push(config.inbounds, {
	tag: 'http-in',
	listen: '::',
	port: int(http_port),
	protocol: 'http',
	settings: {}
});

const sniff_enabled = (uci.get(uciconfig, ucimain, 'sniff_enabled') !== '0');
const sniff_route_only = (uci.get(uciconfig, ucimain, 'sniff_route_only') !== '0');
const sniff_dest_override = ['http', 'tls', 'quic'];
reserve_port(tproxy_port, 'tproxy-in');
push(config.inbounds, {
	tag: 'tproxy-in',
	listen: '::',
	port: int(tproxy_port),
	protocol: 'tunnel',
	settings: {
		network: 'tcp,udp',
		followRedirect: true
	},
	streamSettings: {
		sockopt: {
			tproxy: 'tproxy',
			tcpKeepAliveIdle: 600,
			tcpKeepAliveInterval: 15
		}
	},
	sniffing: {
		enabled: sniff_enabled,
		destOverride: sniff_dest_override,
		routeOnly: sniff_route_only
	}
});

if (fakedns_enabled === '1' && !effective_global && reserve_port(tproxy_fake_port, 'tproxy-fake')) {
	push(config.inbounds, {
		tag: 'tproxy-fake',
		listen: '::',
		port: int(tproxy_fake_port),
		protocol: 'tunnel',
		settings: {
			network: 'tcp,udp',
			followRedirect: true
		},
		streamSettings: {
			sockopt: {
				tproxy: 'tproxy',
				tcpKeepAliveIdle: 600,
				tcpKeepAliveInterval: 15
			}
		},
		sniffing: {
			enabled: true,
			destOverride: ['fakedns'],
			routeOnly: false
		}
	});
}

/* Outbounds & Observatory & Balancers */
config.outbounds = [
	{
		tag: 'direct-out',
		protocol: 'freedom',
		streamSettings: {
			sockopt: {
				mark: int(self_mark),
				interface: !isEmpty(default_interface) ? default_interface : null,
				tcpKeepAliveIdle: 600,
				tcpKeepAliveInterval: 15
			}
		}
	},
	blockOutbound(),
	{
		tag: 'dns-out',
		protocol: 'dns',
		settings: {
			rules: (dns_non_ip_query === 'drop')
				? [{ qtype: '2-27,29-65535', action: 'drop' }]
				: ((dns_non_ip_query === 'reject')
					? [{ qtype: '2-27,29-65535', action: 'return' }]
					: (parsed_block_types ? [{ qtype: join(',', parsed_block_types), action: 'return' }] : null))
		},
		streamSettings: {
			sockopt: {
				mark: int(self_mark)
			}
		}
	}
];

const added_outbounds = {
	'direct-out': true,
	'block-out': true,
	'dns-out': true
};
const balancer_tags = {};
const balancers = [];
const observatory_subjects = {};
let obs_probe_url = 'https://www.google.com/generate_204';
let obs_probe_interval = '180s';

const node_visit_state = {}; /* 1 = visiting, 2 = visited */
function ensure_child_outbound(node_id, custom_tag, extra_sockopt) {
	const out_tag = custom_tag || ('cfg-' + node_id + '-out');
	if (added_outbounds[out_tag])
		return out_tag;

	if (node_visit_state[node_id] === 1) {
		gen_log(`Error: circular dialer_proxy dependency detected involving node '${node_id}'.`);
		exit(1);
	}

	const node_cfg = uci.get_all(uciconfig, node_id);
	if (isEmpty(node_cfg))
		return null;

	node_visit_state[node_id] = 1;

	let merged_sockopt = (type(extra_sockopt) === 'object') ? { ...extra_sockopt } : {};
	if (node_cfg.type === 'chain') {
		const entry_id = node_cfg.dialer_proxy;
		const exit_id = node_cfg.chain_exit_node;
		if (isEmpty(entry_id) || isEmpty(exit_id) || entry_id === node_id || exit_id === node_id || entry_id === exit_id) {
			gen_log(`Warning: invalid chain node '${node_id}' (entry='${entry_id || ''}', exit='${exit_id || ''}').`);
			node_visit_state[node_id] = 2;
			return null;
		}
		if (uci.get(uciconfig, entry_id) !== 'node' || uci.get(uciconfig, exit_id) !== 'node') {
			gen_log(`Warning: chain node '${node_id}' references missing node(s) (entry='${entry_id}', exit='${exit_id}').`);
			node_visit_state[node_id] = 2;
			return null;
		}
		const exit_cfg = uci.get_all(uciconfig, exit_id);
		if (isEmpty(exit_cfg) || exit_cfg.type === 'chain') {
			gen_log(`Warning: chain node '${node_id}' exit '${exit_id}' must be a concrete protocol node.`);
			node_visit_state[node_id] = 2;
			return null;
		}
		const upstream_tag = ensure_child_outbound(entry_id);
		if (!upstream_tag) {
			gen_log(`Warning: chain node '${node_id}' failed to build entry node '${entry_id}'.`);
			node_visit_state[node_id] = 2;
			return null;
		}
		merged_sockopt.dialerProxy = upstream_tag;
		const chain_obj = generate_outbound(exit_cfg, out_tag, merged_sockopt);
		node_visit_state[node_id] = 2;
		if (!chain_obj)
			return null;
		push(config.outbounds, chain_obj);
		added_outbounds[out_tag] = true;
		return out_tag;
	}

	if (isEmpty(merged_sockopt.dialerProxy) && !isEmpty(node_cfg.dialer_proxy)) {
		const upstream_id = node_cfg.dialer_proxy;
		if (uci.get(uciconfig, upstream_id) === 'node') {
			const upstream_tag = ensure_child_outbound(upstream_id);
			if (upstream_tag)
				merged_sockopt.dialerProxy = upstream_tag;
		}
	}

	const out_obj = generate_outbound(node_cfg, out_tag, merged_sockopt);
	node_visit_state[node_id] = 2;
	if (!out_obj)
		return null;

	if (isEmpty(merged_sockopt.dialerProxy) && node_cfg.tls_fragment === '1') {
		const frag_tag = out_tag + '-frag';
		if (!added_outbounds[frag_tag]) {
			push(config.outbounds, {
				tag: frag_tag,
				protocol: 'freedom',
				settings: {
					fragment: {
						packets: !isEmpty(node_cfg.tls_fragment_packets) ? node_cfg.tls_fragment_packets : 'tlshello',
						length: !isEmpty(node_cfg.tls_fragment_length) ? node_cfg.tls_fragment_length : '100-200',
						interval: !isEmpty(node_cfg.tls_fragment_interval) ? node_cfg.tls_fragment_interval : '10-20'
					}
				},
				streamSettings: {
					sockopt: {
						mark: int(self_mark),
						interface: !isEmpty(merged_sockopt.interface) ? merged_sockopt.interface : (!isEmpty(default_interface) ? default_interface : null),
						tcpKeepAliveIdle: 600,
						tcpKeepAliveInterval: 15
					}
				}
			});
			added_outbounds[frag_tag] = true;
		}
	}

	push(config.outbounds, out_obj);
	added_outbounds[out_tag] = true;
	return out_tag;
}

/* Single-node outbound export mode for xray_hot.uc (zero code duplication across all protocols) */
if (!isEmpty(env_emit_outbound)) {
	config.outbounds = [];
	const target_tag = ensure_child_outbound(env_emit_outbound);
	if (!target_tag || !length(config.outbounds)) {
		gen_log(`Error: failed to emit outbound for node '${env_emit_outbound}'.`);
		exit(1);
	}
	writefile(ACTUAL_OUT_FILE, sprintf('%.J\n', removeBlankAttrs({
		outbounds: config.outbounds
	})));
	exit(0);
}

function add_urltest_balancer(b_tag, node_ids, probe_url, probe_interval) {
	if (isEmpty(node_ids))
		return false;

	let selector = [];
	for (let nid in node_ids) {
		const child_tag = ensure_child_outbound(nid);
		if (child_tag) {
			push(selector, child_tag);
			observatory_subjects[child_tag] = true;
		}
	}
	if (!length(selector))
		return false;

	if (!isEmpty(probe_url))
		obs_probe_url = probe_url;
	if (!isEmpty(probe_interval))
		obs_probe_interval = strToTime(probe_interval);

	push(balancers, {
		tag: b_tag,
		selector,
		strategy: {
			type: 'leastPing'
		},
		fallbackTag: selector[0]
	});
	balancer_tags[b_tag] = true;
	return true;
}

let custom_routing_node_outbounds = {};
let main_proxy_target = null;

function resolve_routing_target(cfg) {
	if (isEmpty(cfg))
		return null;
	if (type(cfg) === 'array')
		cfg = cfg[0];
	switch (cfg) {
	case 'block-out':
	case 'direct-out':
	case 'dns-out':
		return cfg;
	case 'proxy-out':
	case 'preset_main':
	case 'preset_out_proxy':
		return main_proxy_target || custom_routing_node_outbounds[cfg] || null;
	default:
		if (custom_routing_node_outbounds[cfg])
			return custom_routing_node_outbounds[cfg];
		if (uci.get(uciconfig, cfg) === 'node')
			return ensure_child_outbound(cfg);
		return null;
	}
}

function assign_target(rule, target_tag) {
	if (balancer_tags[target_tag])
		rule.balancerTag = target_tag;
	else
		rule.outboundTag = target_tag;
	return rule;
}

/* First resolve static routing_node entries, then dialerProxy chain references */
uci.foreach(uciconfig, uciroutingnode, (cfg) => {
	if (cfg.enabled !== '1')
		return;

	if (cfg.node === 'urltest') {
		const b_tag = 'cfg-' + cfg['.name'] + '-out';
		if (add_urltest_balancer(b_tag, cfg.urltest_nodes, cfg.urltest_url, cfg.urltest_interval))
			custom_routing_node_outbounds[cfg['.name']] = b_tag;
	} else {
		let extra_sockopt = {
			interface: cfg.bind_interface,
			domainStrategy: map_sockopt_strategy(cfg.domain_strategy)
		};
		if (!isEmpty(cfg.outbound) && cfg.outbound !== 'direct-out' && cfg.outbound !== 'block-out' && cfg.outbound !== 'urltest') {
			const up_node = uci.get(uciconfig, cfg.outbound, 'node') || cfg.outbound;
			const dial_target = ensure_child_outbound(up_node);
			if (dial_target)
				extra_sockopt.dialerProxy = dial_target;
		}
		const has_extra = !isEmpty(extra_sockopt.interface) || !isEmpty(extra_sockopt.domainStrategy) || !isEmpty(extra_sockopt.dialerProxy);
		const out_tag = ensure_child_outbound(cfg.node, has_extra ? ('cfg-' + cfg['.name'] + '-out') : null, extra_sockopt);
		if (out_tag)
			custom_routing_node_outbounds[cfg['.name']] = out_tag;
	}
});

/* Resolve main proxy node pool and optional multi-node load balancer */
const raw_proxy_nodes = uci.get(uciconfig, ucimain, 'proxy_nodes');
let main_node_ids = [];
if (type(raw_proxy_nodes) === 'array') {
	for (let nid in raw_proxy_nodes)
		if (!isEmpty(nid) && uci.get(uciconfig, nid) === 'node' && index(main_node_ids, nid) === -1)
			push(main_node_ids, nid);
} else if (!isEmpty(raw_proxy_nodes)) {
	for (let nid in split(trim('' + raw_proxy_nodes), /[ \t\r\n,]+/))
		if (!isEmpty(nid) && uci.get(uciconfig, nid) === 'node' && index(main_node_ids, nid) === -1)
			push(main_node_ids, nid);
}

if (!length(main_node_ids) && !isEmpty(raw_proxy_nodes))
	config_error('Configured main node pool is unavailable.');
if (!length(main_node_ids)) {
	const fallback_id = uci.get(uciconfig, ucimain, 'main_node') || uci.get(uciconfig, 'preset_main', 'node');
	if (!isEmpty(fallback_id) && uci.get(uciconfig, fallback_id) === 'node')
		push(main_node_ids, fallback_id);
}

if (!length(main_node_ids))
	config_error('Select a valid main node before starting XRoute.');

if (balancer_strategy !== 'disabled' && length(main_node_ids) > 1) {
	const selector = [];
	for (let nid in main_node_ids) {
		const child_tag = ensure_child_outbound(nid);
		if (child_tag) {
			push(selector, child_tag);
			if (balancer_strategy === 'leastPing')
				observatory_subjects[child_tag] = true;
		}
	}
	if (length(selector) > 1) {
		if (balancer_strategy === 'leastPing') {
			obs_probe_url = balancer_probe_url;
			obs_probe_interval = strToTime(balancer_probe_interval);
		}
		push(balancers, {
			tag: 'main-proxy-balancer',
			selector,
			strategy: {
				type: balancer_strategy
			},
			fallbackTag: selector[0]
		});
		balancer_tags['main-proxy-balancer'] = true;
		main_proxy_target = 'main-proxy-balancer';
	} else if (length(selector)) {
		main_proxy_target = selector[0];
	}
} else if (length(main_node_ids)) {
	const single_tag = ensure_child_outbound(main_node_ids[0]);
	if (single_tag) {
		/* Always wrap primary proxy in main-proxy-balancer so xray api bo can hot-switch nodes without restart */
		push(balancers, {
			tag: 'main-proxy-balancer',
			selector: [single_tag],
			strategy: {
				type: 'random'
			}
		});
		balancer_tags['main-proxy-balancer'] = true;
		main_proxy_target = 'main-proxy-balancer';
	}
}

/* Pre-register all configured node hostnames into direct DNS so hot-switching never hits a DNS deadlock */
uci.foreach(uciconfig, 'node', (ncfg) => {
	if (!isEmpty(ncfg.address))
		record_node_domain(ncfg.address);
});

if (!main_proxy_target)
	config_error('The selected proxy has no usable outbound.');

/* Pre-register routing_rule outbounds (hostnames -> dns-direct-nodes) and collect dedicated NFT node targets */
let nft_custom_outbound_ids = [];
uci.foreach(uciconfig, uciroutingrule, (rcfg) => {
	if (effective_global || rcfg.enabled !== '1')
		return;
	if (rcfg.action === 'route' && !isEmpty(rcfg.outbound) && !(rcfg.outbound in ['auto', 'nft-reject', 'nft-dnat']) && !resolve_routing_target(rcfg.outbound))
		config_error('Missing outbound for rule ' + rcfg['.name']);
	if (rcfg.engine === 'nft' && !(rcfg.action in ['reject', 'nft_reject', 'dnat']) && !isEmpty(rcfg.outbound) && !(rcfg.outbound in ['direct-out', 'block-out', 'nft-reject', 'nft-dnat', 'proxy-out', 'preset_main', 'preset_out_proxy'])) {
		if (index(nft_custom_outbound_ids, rcfg.outbound) === -1)
			push(nft_custom_outbound_ids, rcfg.outbound);
	}
});
nft_custom_outbound_ids = sort(uniq(nft_custom_outbound_ids));

const nft_proxy_target = main_proxy_target;
const global_proxy_target = main_proxy_target;

const lan_host_rules = [];
if (!effective_global && nft_proxy_target && reserve_port(int(tproxy_port) + 3, 'tproxy-nft-proxy')) {
	push(config.inbounds, {
		tag: 'tproxy-nft-proxy',
		listen: '::',
		port: int(tproxy_port) + 3,
		protocol: 'tunnel',
		settings: {
			network: 'tcp,udp',
			followRedirect: true
		},
		streamSettings: {
			sockopt: {
				tproxy: 'tproxy',
				tcpKeepAliveIdle: 600,
				tcpKeepAliveInterval: 15
			}
		},
		sniffing: (fakedns_enabled === '1') ? {
			enabled: true,
			destOverride: ['fakedns', 'http', 'tls', 'quic'],
			routeOnly: false
		} : {
			enabled: sniff_enabled,
			destOverride: sniff_dest_override,
			routeOnly: sniff_route_only
		}
	});

	push(lan_host_rules, assign_target({ inboundTag: ['tproxy-nft-proxy'] }, nft_proxy_target));
}

let sub_compiled = null;
if (!effective_global) {
	const raw_sc = readfile(`${XR_DIR}/ruleset/sub_compiled.json`);
	if (!isEmpty(raw_sc)) {
		try { sub_compiled = json(raw_sc); } catch (e) {}
	}
	/* Ensure dedicated-node subscription IP buckets get TProxy ports in nft_node_port_map */
	if (sub_compiled && type(sub_compiled.nft?.nodes) === 'object') {
		for (let nid in (sub_compiled.nft.node_order || keys(sub_compiled.nft.nodes))) {
			const bn = sub_compiled.nft.nodes[nid];
			if (bn && (length(bn.v4 || []) || length(bn.v6 || [])) && index(nft_custom_outbound_ids, nid) === -1)
				push(nft_custom_outbound_ids, nid);
		}
		nft_custom_outbound_ids = sort(uniq(nft_custom_outbound_ids));
	}
}

if (!effective_global && length(nft_custom_outbound_ids) > 14)
	config_error('Too many dedicated NFT targets (maximum 14): ' + join(', ', nft_custom_outbound_ids));
const nft_node_port_map = {};
if (!effective_global) {
	for (let idx = 0; idx < length(nft_custom_outbound_ids) && idx < 14; idx++) {
		const out_id = nft_custom_outbound_ids[idx];
		const target_tag = resolve_routing_target(out_id);
		if (!target_tag)
			config_error('Missing NFT target: ' + out_id);

		const nft_port = int(tproxy_port) + 4 + idx;
		const nft_tag = 'tproxy-nft-node-' + out_id;
		if (!reserve_port(nft_port, nft_tag))
			continue;

		nft_node_port_map[out_id] = nft_port;
		push(config.inbounds, {
			tag: nft_tag,
			listen: '::',
			port: nft_port,
			protocol: 'tunnel',
			settings: {
				network: 'tcp,udp',
				followRedirect: true
			},
			streamSettings: {
				sockopt: {
					tproxy: 'tproxy',
					tcpKeepAliveIdle: 600,
					tcpKeepAliveInterval: 15
				}
			},
			sniffing: {
				enabled: sniff_enabled,
				destOverride: sniff_dest_override,
				routeOnly: sniff_route_only
			}
		});

		push(lan_host_rules, assign_target({ inboundTag: [nft_tag] }, target_tag));
	}
}

/* Per-device dedicated outbound inbounds (lan_host mode='outbound': split by default, or global when outbound_global='1') */
let lan_host_split_ids = [];
let lan_host_global_ids = [];
uci.foreach(uciconfig, 'lan_host', (cfg) => {
	if (cfg.enabled === '1' && cfg.mode === 'outbound' && isEmpty(cfg.outbound))
		config_error('Missing device outbound: ' + cfg['.name']);
	if (cfg.enabled === '1' && cfg.mode === 'outbound' && (!isEmpty(cfg.target) || !isEmpty(cfg.macaddr)) && !isEmpty(cfg.outbound)) {
		if (cfg.outbound_global === '1') {
			if (index(lan_host_global_ids, cfg.outbound) === -1)
				push(lan_host_global_ids, cfg.outbound);
		} else {
			if (index(lan_host_split_ids, cfg.outbound) === -1)
				push(lan_host_split_ids, cfg.outbound);
		}
	}
});
lan_host_split_ids = sort(uniq(lan_host_split_ids));
lan_host_global_ids = sort(uniq(lan_host_global_ids));
const dev_outbound_port_map = {};
const dev_outbound_global_port_map = {};
const lan_host_split_targets = [];
let next_dev_port = 5350;

function add_dev_tproxy_inbound(dev_tag, dev_port) {
	if (!reserve_port(dev_port, dev_tag))
		return false;
	push(config.inbounds, {
		tag: dev_tag,
		listen: '::',
		port: dev_port,
		protocol: 'tunnel',
		settings: {
			network: 'tcp,udp',
			followRedirect: true
		},
		streamSettings: {
			sockopt: {
				tproxy: 'tproxy',
				tcpKeepAliveIdle: 600,
				tcpKeepAliveInterval: 15
			}
		},
		sniffing: (fakedns_enabled === '1' && !effective_global) ? {
			enabled: true,
			destOverride: ['fakedns', 'http', 'tls', 'quic'],
			routeOnly: false
		} : {
			enabled: sniff_enabled,
			destOverride: sniff_dest_override,
			routeOnly: sniff_route_only
		}
	});
	return true;
}

for (let out_id in lan_host_split_ids) {
	const target_tag = resolve_routing_target(out_id);
	if (!target_tag)
		config_error('Missing device target: ' + out_id);
	const dev_port = next_dev_port++;
	const dev_tag = 'lan-tproxy-s-' + out_id;
	if (!add_dev_tproxy_inbound(dev_tag, dev_port))
		continue;
	dev_outbound_port_map[out_id] = dev_port;
	push(lan_host_split_targets, { tag: dev_tag, target: target_tag });
	/* Also ensure a force-proxy port exists for this split outbound so nft proxy/K1 rules don't leak */
	if (index(lan_host_global_ids, out_id) === -1)
		push(lan_host_global_ids, out_id);
}
lan_host_global_ids = sort(uniq(lan_host_global_ids));

for (let out_id in lan_host_global_ids) {
	const target_tag = resolve_routing_target(out_id);
	if (!target_tag)
		config_error('Missing device target: ' + out_id);
	const dev_port = next_dev_port++;
	const dev_tag = 'lan-tproxy-g-' + out_id;
	if (!add_dev_tproxy_inbound(dev_tag, dev_port))
		continue;
	dev_outbound_global_port_map[out_id] = dev_port;
	push(lan_host_rules, assign_target({ inboundTag: [dev_tag] }, target_tag));
}

/* Built-in ruleset map */
const ruleset_map = {};
uci.foreach(uciconfig, uciruleset, (cfg) => {
	if (cfg.enabled !== '1')
		return;

	if (cfg.type && cfg.type !== 'local') {
		gen_log(`Skipping non-local ruleset '${cfg.label || cfg['.name']}' (unsupported remote type).`);
		return;
	}

	if (cfg.format === 'dat') {
		if (isEmpty(cfg.path) || isEmpty(cfg.tags))
			return;
		let domains = [], ips = [];
		const is_geoip_file = !!match(cfg.path, /geoip/i);
		const tags = (type(cfg.tags) === 'array') ? cfg.tags : [cfg.tags];
		for (let t in tags) {
			if (isEmpty(t))
				continue;
			if (match(t, /^geoip:/)) {
				push(ips, `ext:${cfg.path}:${substr(t, 6)}`);
			} else if (match(t, /^geosite:/)) {
				push(domains, `ext:${cfg.path}:${substr(t, 8)}`);
			} else if (is_geoip_file) {
				push(ips, `ext:${cfg.path}:${t}`);
			} else {
				push(domains, `ext:${cfg.path}:${t}`);
			}
		}
		ruleset_map[cfg['.name']] = { domains, ips };
	} else if (cfg.format === 'list') {
		if (isEmpty(cfg.path))
			return;
		ruleset_map[cfg['.name']] = read_list_ruleset(cfg.path);
	} else {
		gen_log(`Skipping unsupported ruleset '${cfg.label || cfg['.name']}' (format: ${cfg.format}).`);
	}
});

/* Parse static DNS hosts before scanning DNS server domains */
const parsed_static_hosts = {};
const static_host_lines = (type(dns_static_hosts) === 'array') ? dns_static_hosts : split('' + dns_static_hosts, /[\r\n]/);
const sentinel = 'healthcheck.xroute.internal';
for (let raw_line in static_host_lines) {
	const line = trim(raw_line);
	if (!line || substr(line, 0, 1) === '#') continue;
	let fields = filter(split(line, /[ \t,]+/), v => length(v));
	if (length(fields) < 2) continue;
	let key = shift(fields);
	if (!match(key, /^(regexp|ext):/)) key = lc(key);
	if (replace(key, /^(full:|domain:)|\.$/g, '') === sentinel) continue;
	const prev = parsed_static_hosts[key];
	if (prev && iptoarr(fields[0]) && iptoarr(toArray(prev)[0]))
		fields = uniq([...toArray(prev), ...fields]);
	parsed_static_hosts[key] = length(fields) === 1 ? fields[0] : fields;
}
parsed_static_hosts[sentinel] = '127.0.0.1';

/* Collect DNS server hostnames & pre-register DNS server outbounds before building dns-direct-nodes */
uci.foreach(uciconfig, ucidnsserver, (cfg) => {
	if (cfg.enabled !== '1')
		return;
	if (!isEmpty(cfg.outbound) && cfg.outbound !== 'auto')
		resolve_routing_target(cfg.outbound);
	if (!isEmpty(cfg.server)) {
		const raw_srv = trim('' + cfg.server);
		if (raw_srv === 'local' || raw_srv === 'wan' || raw_srv === 'localhost')
			return;
		const parsed_u = match(raw_srv, /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//) ? parseURL(raw_srv) : null;
		const srv_host = (parsed_u && !isEmpty(parsed_u.hostname)) ? parsed_u.hostname : raw_srv;
		const clean_srv = replace(srv_host, /\[|\]/g, '');
		if (!parsed_static_hosts[clean_srv] && !parsed_static_hosts['full:' + clean_srv])
			record_node_domain(clean_srv);
	}
});

/* DNS Configuration & Internal DNS Routing Rules */
config.dns = {
	tag: 'dns_internal',
	queryStrategy: map_dns_strategy(dns_default_strategy),
	disableCache: strToBool(dns_disable_cache),
	serveStale: strToBool(dns_disable_cache_expire),
	serveExpiredTTL: (dns_disable_cache_expire === '1') ? 86400 : null,
	hosts: { ...parsed_static_hosts },
	servers: []
};

const dns_route_rules = [];
const node_domains_arr = keys(node_domain_set);

/* Always resolve proxy server & DNS server hostnames directly via WAN DNS first to prevent DNS loops */
if (length(node_domains_arr)) {
	push(config.dns.servers, {
		tag: 'dns-direct-nodes',
		address: wan_dns,
		port: 53,
		domains: node_domains_arr,
		clientIp: dns_client_ip,
		finalQuery: true,
		skipFallback: true
	});
	push(dns_route_rules, {
		inboundTag: ['dns-direct-nodes'],
		outboundTag: 'direct-out'
	});
}

const dns_servers_map = {
	'default-dns': {
		addr_obj: { address: wan_dns, port: 53 },
		outbound: 'direct-out'
	},
	'system-dns': {
		addr_obj: { address: wan_dns, port: 53 },
		outbound: 'direct-out'
	}
};

const routing_preset = uci.get(uciconfig, 'config', 'routing_preset') || 'china';
const dns_region = PRESET_ALIASES[routing_preset] || routing_preset;

/* Classify literal resolvers not covered by the well-known server list.
 * Match address bytes, including non-byte-aligned IPv4 and IPv6 prefixes. */
function in_region_geoip(host, tag) {
	const ip = iptoarr(host);
	if (!ip || !tag || effective_global) return false;
	const v6 = length(ip) === 16;
	const country = uc(tag);
	const ranges = loadGeoIPCidrsByTag([country], v6, ACTUAL_RES_DIR)[country];
	if (!ranges) return false;
	for (let cidr in (v6 ? ranges.v6 : ranges.v4)) {
		const pair = split(cidr, '/');
		const net = iptoarr(pair[0]);
		let bits = int(pair[1]);
		if (!net || bits <= 0 || bits > length(ip) * 8) continue;
		let equal = true;
		for (let i = 0; bits > 0; i++) {
			const mask = bits >= 8 ? 255 : (255 << (8 - bits));
			if ((net[i] & mask) !== (ip[i] & mask)) { equal = false; break; }
			bits -= 8;
		}
		if (equal) return true;
	}
	return false;
}

/* Auto-detect whether a Fallback DNS server itself should be queried via direct-out, proxy-out, or Xray's own routing table */
function detect_dns_outbound(raw_host) {
	if (isEmpty(raw_host))
		return 'direct-out';
	let h = lc(trim('' + raw_host));
	if (h === 'local' || h === 'wan' || h === 'localhost')
		return 'direct-out';
	const pu = match(h, /^[a-z0-9+.-]+:\/\//) ? parseURL(h) : null;
	if (pu && !isEmpty(pu.hostname))
		h = lc(pu.hostname);
	h = replace(h, /\[|\]/g, '');

	/* Private / loopback IPv4 & IPv6 */
	if (validation('ip4addr', h)) {
		const o = map(split(h, '.'), (x) => int(x));
		if (o[0] === 0 || o[0] === 10 || o[0] === 127 ||
		    (o[0] === 100 && o[1] >= 64 && o[1] <= 127) ||
		    (o[0] === 169 && o[1] === 254) ||
		    (o[0] === 172 && o[1] >= 16 && o[1] <= 31) ||
		    (o[0] === 192 && o[1] === 168))
			return 'direct-out';
	} else if (validation('ip6addr', h)) {
		if (h === '::1' || match(h, /^(fc|fd|fe8|fe9|fea|feb)/))
			return 'direct-out';
	}

	/* A return route has no local country. Keep its existing direct defaults. */
	const returning = dns_region === 'proxy_mainland_china';
	const ipv6_bytes = validation('ip6addr', h) ? join(',', iptoarr(h)) : null;
	for (let key, preset in REGION_PRESETS) {
		if (preset.mode !== 'region') continue;
		const target = (returning || key === dns_region) ? 'direct-out' : 'proxy-out';
		if ((h in preset.domestic_dns_ips) || (h in preset.domestic_doh_domains))
			return target;
		if (ipv6_bytes) {
			for (let addr in preset.domestic_dns_ips)
				if (index(addr, ':') >= 0 && join(',', iptoarr(addr)) === ipv6_bytes)
					return target;
		}
	}

	/* Well-known overseas / foreign DNS servers */
	const foreign_dns = [
		'8.8.8.8', '8.8.4.4', 'dns.google', 'dns.google.com',
		'1.1.1.1', '1.0.0.1', 'cloudflare-dns.com', 'mozilla.cloudflare-dns.com', 'one.one.one.one',
		'9.9.9.9', '149.112.112.112', '9.9.9.11', '149.112.112.11', 'dns.quad9.net', 'dns11.quad9.net',
		'94.140.14.14', '94.140.15.15', 'dns.adguard-dns.com', 'dns.adguard.com',
		'208.67.222.222', '208.67.220.220', 'dns.opendns.com', 'doh.opendns.com',
		'dns.nextdns.io', 'freedns.controld.com'
	];
	if (h in foreign_dns)
		return 'proxy-out';
	const region = returning ? REGION_PRESETS.china : REGION_PRESETS[dns_region];
	if (region && in_region_geoip(h, region.direct_geoip[0]))
		return 'direct-out';

	/* Unknown custom DNS: let Xray's own routing table (geoip/geosite + final rule) route the DNS query */
	return 'xray-route';
}

/* Determine final routing rule outbound early so empty Fallback DNS knows its default */
let final_rule_outbound = 'proxy-out';
const final_rcfg = uci.get_all(uciconfig, 'rule_xray_final');
if (type(final_rcfg) === 'object' && final_rcfg.enabled === '1' && !isEmpty(final_rcfg.outbound) && final_rcfg.outbound !== 'auto')
	final_rule_outbound = resolve_routing_target(final_rcfg.outbound) || 'proxy-out';

uci.foreach(uciconfig, ucidnsserver, (cfg) => {
	if (cfg.enabled !== '1')
		return;

	const is_fallback_srv = (cfg['.name'] === 'preset_dns_fallback');
	let host = cfg.server;
	let port = cfg.server_port;
	let raw_addr;
	if (isEmpty(host)) {
		if (is_fallback_srv && cfg.outbound === 'proxy-out') {
			raw_addr = 'https://8.8.8.8/dns-query';
			host = '8.8.8.8';
		} else {
			raw_addr = 'local';
		}
	} else if (host === 'wan' || host === 'local' || host === 'localhost') {
		raw_addr = 'local';
	} else if (match(host, /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//)) {
		raw_addr = host;
	} else if (cfg.type === 'https') {
		const bare_h = replace(host, /\[|\]/g, '');
		const h = validation('ip6addr', bare_h) ? `[${bare_h}]` : bare_h;
		const pp = (port && port !== '443') ? `:${port}` : '';
		const p = !isEmpty(cfg.path) ? (match(cfg.path, /^\//) ? cfg.path : `/${cfg.path}`) : '/dns-query';
		raw_addr = `https://${h}${pp}${p}`;
	} else if (cfg.type === 'tcp') {
		const bare_h = replace(host, /\[|\]/g, '');
		const h = validation('ip6addr', bare_h) ? `[${bare_h}]` : bare_h;
		raw_addr = `tcp://${h}${port ? ':' + port : ''}`;
	} else {
		raw_addr = host;
	}

	let addr_obj = format_dns_obj(raw_addr, 'udp');
	if (raw_addr !== 'local' && cfg.type === 'udp' && !isEmpty(port))
		addr_obj.port = strToInt(port) || 53;

	let out_target;
	if (cfg['.name'] === 'preset_dns_proxy' || cfg['.name'] === 'preset_dns_overseas') {
		if (!effective_global && raw_addr === 'local')
			config_error('Proxy DNS must use an explicit resolver.');
		out_target = main_proxy_target;
	} else if (is_fallback_srv && (isEmpty(cfg.outbound) || cfg.outbound === 'auto')) {
		const detected = detect_dns_outbound(raw_addr === 'local' ? 'local' : host);
		out_target = (detected === 'xray-route') ? 'xray-route' : (resolve_routing_target(detected) || 'direct-out');
	} else {
		out_target = resolve_routing_target(cfg.outbound);
		if (!out_target && !isEmpty(cfg.outbound) && cfg.outbound !== 'auto' && !effective_global)
			config_error('Invalid DNS outbound: ' + cfg.outbound);
		out_target = out_target || 'direct-out';
	}
	dns_servers_map[cfg['.name']] = {
		addr_obj,
		outbound: out_target
	};
});

function load_inline_rule_sources(cfg) {
	const domains = [];
	const ips = [];
	const urls = (type(cfg.rule_list_url) === 'array') ? cfg.rule_list_url : (!isEmpty(cfg.rule_list_url) ? [cfg.rule_list_url] : []);
	for (let raw_u in urls) {
		const u = trim('' + raw_u);
		if (isEmpty(u))
			continue;
		const cache_path = `${XR_DIR}/ruleset/sub_${md5(u)}.list`;
		if (access(cache_path)) {
			const parsed = read_list_ruleset(cache_path);
			for (let d in parsed.domains) push(domains, d);
			for (let ip in parsed.ips) push(ips, ip);
		}
	}
	if (!isEmpty(cfg.rule_list_path)) {
		const lp = trim('' + cfg.rule_list_path);
		if (match(lp, /\.dat$/i)) {
			const is_geoip_file = !!match(lp, /geoip/i);
			const tags = (type(cfg.rule_dat_tags) === 'array') ? cfg.rule_dat_tags : (!isEmpty(cfg.rule_dat_tags) ? [cfg.rule_dat_tags] : []);
			for (let raw_t in tags) {
				const t = trim('' + raw_t);
				if (isEmpty(t))
					continue;
				if (match(t, /^geoip:/))
					push(ips, `ext:${lp}:${substr(t, 6)}`);
				else if (match(t, /^geosite:/))
					push(domains, `ext:${lp}:${substr(t, 8)}`);
				else if (is_geoip_file)
					push(ips, `ext:${lp}:${t}`);
				else
					push(domains, `ext:${lp}:${t}`);
			}
		} else if (access(lp)) {
			const parsed = read_list_ruleset(lp);
			for (let d in parsed.domains) push(domains, d);
			for (let ip in parsed.ips) push(ips, ip);
		}
	}
	return { domains, ips };
}

function extract_rule_domains(cfg) {
	let domains = [];
	const raw_domains = (type(cfg.domains) === 'array') ? cfg.domains : (!isEmpty(cfg.domains) ? [cfg.domains] : []);
	for (let raw_d in raw_domains) {
		const d = trim('' + raw_d);
		if (isEmpty(d))
			continue;
		if (substr(d, 0, 8) === 'geosite:' || substr(d, 0, 7) === 'domain:' || substr(d, 0, 5) === 'full:' || substr(d, 0, 7) === 'regexp:' || substr(d, 0, 4) === 'ext:')
			push(domains, d);
		else if (substr(d, 0, 8) === 'keyword:')
			push(domains, substr(d, 8));
		else
			push(domains, `domain:${d}`);
	}
	for (let d in toArray(cfg.domain)) push(domains, `full:${d}`);
	for (let d in toArray(cfg.domain_suffix)) push(domains, `domain:${d}`);
	for (let d in toArray(cfg.domain_keyword)) push(domains, d);
	for (let d in toArray(cfg.domain_regex)) push(domains, `regexp:${d}`);
	for (let gs in toArray(cfg.geosite)) push(domains, `geosite:${gs}`);
	for (let rs in toArray(cfg.rule_set)) {
		if (ruleset_map[rs])
			for (let d in ruleset_map[rs].domains)
				push(domains, d);
	}
	const inline_src = load_inline_rule_sources(cfg);
	for (let raw_d in inline_src.domains) {
		const d = trim('' + raw_d);
		if (isEmpty(d))
			continue;
		if (substr(d, 0, 8) === 'geosite:' || substr(d, 0, 7) === 'domain:' || substr(d, 0, 5) === 'full:' || substr(d, 0, 7) === 'regexp:' || substr(d, 0, 4) === 'ext:')
			push(domains, d);
		else if (substr(d, 0, 8) === 'keyword:')
			push(domains, substr(d, 8));
		else
			push(domains, `domain:${d}`);
	}
	return uniq(domains);
}

const direct_dns_key = dns_servers_map['preset_dns_direct'] ? 'preset_dns_direct'
	: (dns_servers_map['preset_dns_china'] ? 'preset_dns_china' : 'default-dns');
const proxy_dns_key = dns_servers_map['preset_dns_proxy'] ? 'preset_dns_proxy'
	: (dns_servers_map['preset_dns_overseas'] ? 'preset_dns_overseas' : 'default-dns');
if (!effective_global && proxy_dns_key === 'default-dns')
	config_error('Proxy DNS is unavailable. Enable a proxy DNS server.');
const fallback_dns_key = dns_servers_map['preset_dns_fallback'] ? 'preset_dns_fallback' : null;
let resolved_default_dns_key = dns_default_server;
if (fallback_dns_key && (resolved_default_dns_key === 'preset_dns_fallback' || !dns_servers_map[resolved_default_dns_key])) {
	resolved_default_dns_key = fallback_dns_key;
} else if (!dns_servers_map[resolved_default_dns_key]) {
	if (resolved_default_dns_key === 'preset_dns_proxy')
		resolved_default_dns_key = proxy_dns_key;
	else if (resolved_default_dns_key === 'preset_dns_direct')
		resolved_default_dns_key = direct_dns_key;
	else
		resolved_default_dns_key = 'default-dns';
}

const def_srv = dns_servers_map[resolved_default_dns_key] || dns_servers_map['default-dns'];
const def_is_proxy = (def_srv.outbound === 'xray-route')
	? (final_rule_outbound !== 'direct-out')
	: (def_srv.outbound !== 'direct-out');

let dns_rule_idx = 0;
const sub_gs = (!effective_global && access(ACTUAL_RES_DIR + '/sub_geosite.dat') && sub_compiled && type(sub_compiled.geosite) === 'object') ? sub_compiled.geosite : null;
/* A hosts NXDOMAIN preempts routing. Exempt only names fully covered by
 * an earlier custom allow. Keep the routing reject bucket intact. */
function install_subscription_denials() {
	const domains = {}, exact = {};
	function add(name, suffix) {
		const host = lc(replace(trim(name), /^(domain:|full:)/, ''));
		if (!match(host, /^[a-z0-9_.-]+$/)) return;
		if (suffix) domains[host] = true;
		else exact[host] = true;
	}
	for (let k in keys(parsed_static_hosts))
		add(k, index(k, 'domain:') === 0);
	let before = true;
	uci.foreach(uciconfig, uciroutingrule, c => {
		if (!before || c.enabled !== '1' || c.engine === 'nft') return;
		if (c['.name'] in ['rule_xray_ads','rule_xray_proxy_dom','rule_xray_direct_dom','rule_xray_final']) {
			before = false;
			return;
		}
		if (match(c['.name'], /^rule_xray_/) || c.action === 'reject' ||
		    c.outbound === 'block-out' || c.dns_server === 'reject' ||
		    !isEmpty(c.port) || !isEmpty(c.source_port) || !isEmpty(c.network) ||
		    !isEmpty(c.protocol) || !isEmpty(c.source_ip_cidr) || c.source_ip_is_private === '1' ||
		    !isEmpty(c.port_range) || !isEmpty(c.source_port_range) || c.dns_server === 'none') return;
		for (let d in toArray(c.domains)) add(d, index(d, 'full:') !== 0);
		for (let d in toArray(c.domain)) add(d, false);
		for (let d in toArray(c.domain_suffix)) add(d, true);
	});
	const raw = readfile(ACTUAL_RES_DIR + '/sub_geosite.dat');
	const bucket = 'ext:sub_geosite.dat:sub-reject';
	config.dns.hosts[bucket] = '#3';
	if (!raw || !length(filter([...keys(domains), ...keys(exact)], h => index(raw, h) >= 0)))
		return;
	/* Verify the cached list against the exact compiled bucket before using it.
	 * Missing, stale or non-canonical caches retain the original deny policy. */
	let entries = [];
	uci.foreach(uciconfig, 'rule_sub', c => {
		if (c.enabled !== '1' || c.policy !== 'reject') return;
		for (let url in toArray(c.url)) {
			const data = readfile(XR_DIR + '/ruleset/sub_' + md5(trim(url)) + '.list');
			if (data) for (let d in parseRuleListContent(data).domains) push(entries, d);
		}
	});
	entries = uniq(entries);
	if (length(entries) !== sub_gs.reject || index(raw, encodeGeoSiteList({ 'sub-reject': entries })) < 0)
		return;
	const remaining = filter(entries, d => {
		if (!match(d, /^(domain:|full:)/)) return true;
		let h = replace(d, /^(domain:|full:)/, '');
		if (index(d, 'full:') === 0 && exact[h]) return false;
		while (h) {
			if (domains[h]) return false;
			const dot = index(h, '.');
			if (dot < 0) break;
			h = substr(h, dot + 1);
		}
		return true;
	});
	if (length(remaining) === length(entries)) return;
	delete config.dns.hosts[bucket];
	for (let d in remaining) {
		if (match(d, /^(ext|geosite):/)) continue;
		const key = d;
		if (!parsed_static_hosts[key]) config.dns.hosts[key] = '#3';
	}
}
if (sub_gs && (sub_gs.reject || 0) > 0)
	install_subscription_denials();

let fake_doms = [];
if (fakedns_enabled === '1') {
	const raw_fakedns_domains = (type(fakedns_domains) === 'array') ? fakedns_domains : (isEmpty(fakedns_domains) ? [] : [fakedns_domains]);
	for (let fd in raw_fakedns_domains) {
		const s = trim('' + fd);
		if (isEmpty(s))
			continue;
		if (match(s, /^(full|domain|regexp|geosite|ext):/))
			push(fake_doms, s);
		else if (substr(s, 0, 8) === 'keyword:')
			push(fake_doms, substr(s, 8));
		else
			push(fake_doms, `domain:${s}`);
	}
}
let fakedns_inserted = false;

let sub_dns_injected = false;
function inject_sub_dns_servers() {
	if (sub_dns_injected || !sub_gs)
		return;
	sub_dns_injected = true;
	if ((sub_gs.direct || 0) > 0) {
		const d_info = dns_servers_map[direct_dns_key] || dns_servers_map['default-dns'];
		const d_tag = 'dns-sub-direct';
		push(config.dns.servers, {
			...d_info.addr_obj,
			tag: d_tag,
			domains: ['ext:sub_geosite.dat:sub-direct'],
			clientIp: dns_client_ip,
			finalQuery: true,
			skipFallback: true
		});
		if (d_info.outbound !== 'xray-route')
			push(dns_route_rules, assign_target({ inboundTag: [d_tag] }, d_info.outbound));
	}
	const add_proxy_sub_dns = (tag_suffix, dat_tag) => {
		if (fakedns_enabled === '1' && !length(fake_doms)) {
			push(config.dns.servers, {
				address: 'fakedns',
				domains: [dat_tag],
				skipFallback: true
			});
			return;
		}
		if (fakedns_enabled === '1' && length(fake_doms) && !fakedns_inserted) {
			push(config.dns.servers, {
				address: 'fakedns',
				domains: fake_doms,
				skipFallback: true
			});
			fakedns_inserted = true;
		}
		const p_info = dns_servers_map[proxy_dns_key] || dns_servers_map['default-dns'];
		const p_tag = 'dns-sub-' + tag_suffix;
		push(config.dns.servers, {
			...p_info.addr_obj,
			tag: p_tag,
			domains: [dat_tag],
			queryStrategy: dns_proxy_ipv4_only ? 'UseIPv4' : null,
			finalQuery: true,
			skipFallback: true
		});
		if (p_info.outbound !== 'xray-route')
			push(dns_route_rules, assign_target({ inboundTag: [p_tag] }, p_info.outbound));
	};
	if (type(sub_gs.nodes) === 'object') {
		for (let nid in (sub_gs.node_order || keys(sub_gs.nodes))) {
			if ((sub_gs.nodes[nid] || 0) > 0 && resolve_routing_target(nid))
				add_proxy_sub_dns('node-' + lc(nid), 'ext:sub_geosite.dat:sub-node-' + lc(nid));
		}
	}
	if ((sub_gs.proxy || 0) > 0)
		add_proxy_sub_dns('proxy', 'ext:sub_geosite.dat:sub-proxy');
}

uci.foreach(uciconfig, uciroutingrule, (cfg) => {
	if (cfg.enabled !== '1' || cfg.engine === 'nft')
		return;

	if (!sub_dns_injected && (cfg['.name'] in ['rule_xray_ads', 'rule_xray_proxy_dom', 'rule_xray_direct_dom', 'rule_xray_final']))
		inject_sub_dns_servers();

	const domains = extract_rule_domains(cfg);
	if (!length(domains))
		return;

	const dns_mode = cfg.dns_server || 'auto';
	if (dns_mode === 'none')
		return;

	const has_l4_filter = !isEmpty(format_port_spec(cfg.port, cfg.port_range)) ||
		!isEmpty(format_port_spec(cfg.source_port, cfg.source_port_range)) ||
		!isEmpty(cfg.network) || !isEmpty(cfg.protocol);
	const is_reject = (cfg.action === 'reject' || cfg.outbound === 'block-out');
	const target = is_reject
		? 'block-out'
		: ((cfg.outbound === 'auto')
			? (def_is_proxy ? (resolve_routing_target('proxy-out') || 'direct-out') : 'direct-out')
			: (resolve_routing_target(cfg.outbound) || 'direct-out'));

	if (dns_mode === 'reject' || (dns_mode === 'auto' && is_reject && !has_l4_filter)) {
		for (let d in domains)
			if (!parsed_static_hosts[d] && d !== 'full:' + sentinel && d !== 'domain:' + sentinel)
				config.dns.hosts[d] = '#3';
		return;
	}
	if (dns_mode === 'auto' && is_reject && has_l4_filter)
		return;

	let srv_key;
	if (dns_mode === 'auto')
		srv_key = (target === 'direct-out') ? direct_dns_key : proxy_dns_key;
	else if (dns_mode === 'preset_dns_fallback' || dns_mode === 'fallback')
		srv_key = resolved_default_dns_key;
	else if (dns_mode === 'preset_dns_direct' || dns_mode === 'preset_dns_china' || dns_mode === 'direct')
		srv_key = direct_dns_key;
	else if (dns_mode === 'preset_dns_proxy' || dns_mode === 'preset_dns_overseas' || dns_mode === 'proxy')
		srv_key = proxy_dns_key;
	else
		srv_key = dns_servers_map[dns_mode] ? dns_mode : 'default-dns';

	const srv_info = dns_servers_map[srv_key] || dns_servers_map['default-dns'];
	/* Only enable expectedIPs anti-poisoning fallback when Fallback DNS resolves via proxy (clean overseas DNS) */
	const use_fallback = (srv_info.outbound === 'direct-out') && (cfg.dns_fallback === '1') && def_is_proxy;
	const is_proxy_dns = (srv_info.outbound !== 'direct-out');
	/* Proxy DNS strictly never sends ECS; Direct DNS and explicit Fallback DNS carry ECS */
	const send_ecs = (srv_key === 'preset_dns_fallback' || dns_mode === 'preset_dns_fallback')
		? true
		: (srv_info.outbound === 'direct-out');

	/* When FakeDNS is enabled and this rule uses auto Proxy DNS, keep exact rule priority:
	 * - With explicit fakedns_domains: insert fakedns once at the first auto proxy rule so rules above
	 *   (direct rules & explicit dns_server rules) keep priority, and proxy rules stay ahead of lower direct rules.
	 * - With empty fakedns_domains (all non-direct): resolve this auto proxy rule via fakedns in-place. */
	if (fakedns_enabled === '1' && dns_mode === 'auto' && is_proxy_dns) {
		if (!length(fake_doms)) {
			push(config.dns.servers, {
				address: 'fakedns',
				domains,
				skipFallback: true
			});
			return;
		}
		if (!fakedns_inserted) {
			push(config.dns.servers, {
				address: 'fakedns',
				domains: fake_doms,
				skipFallback: true
			});
			fakedns_inserted = true;
		}
	}

	const require_match = cfg.dns_geoip_match !== '0';
	let fallback_ips = null;
	if (use_fallback) {
		const tags = toArray(cfg.dns_expected_geoip);
		fallback_ips = map(length(tags) ? tags : ['cn'], t => index(t, ':') !== -1 ? t : 'geoip:' + t);
		// Preserve the existing private-address exception only for the positive filter.
		if (require_match) push(fallback_ips, 'geoip:private');
		fallback_ips = uniq(fallback_ips);
	}

	dns_rule_idx++;
	const srv_tag = `dns-rule-${dns_rule_idx}-${srv_key}`;
	let srv_obj = {
		...srv_info.addr_obj,
		tag: srv_tag,
		domains,
		queryStrategy: (is_proxy_dns && dns_proxy_ipv4_only) ? 'UseIPv4' : null,
		clientIp: send_ecs ? dns_client_ip : null,
		expectedIPs: require_match ? fallback_ips : null,
		unexpectedIPs: require_match ? null : fallback_ips,
		finalQuery: !use_fallback,
		skipFallback: true
	};
	const rule_obj = (srv_info.outbound !== 'xray-route') ? assign_target({ inboundTag: [srv_tag] }, srv_info.outbound) : null;
	push(config.dns.servers, srv_obj);
	if (rule_obj)
		push(dns_route_rules, rule_obj);
});

inject_sub_dns_servers();

if (fakedns_enabled === '1') {
	if (length(fake_doms) && !fakedns_inserted) {
		push(config.dns.servers, {
			address: 'fakedns',
			domains: fake_doms,
			skipFallback: true
		});
	}
	/* Unmatched names keep using the configured fallback DNS. */
}

/* Catch-all Fallback DNS server at the end (always carries ECS when configured) */
const def_tag = 'dns-default-' + (resolved_default_dns_key || 'default-dns');
push(config.dns.servers, {
	...def_srv.addr_obj,
	tag: def_tag,
	queryStrategy: (def_is_proxy && dns_proxy_ipv4_only) ? 'UseIPv4' : null,
	clientIp: dns_client_ip
});
if (def_srv.outbound !== 'xray-route')
	push(dns_route_rules, assign_target({ inboundTag: [def_tag] }, def_srv.outbound));

if (isEmpty(config.dns.hosts))
	config.dns.hosts = null;

/* Observatory */
const obs_arr = keys(observatory_subjects);
if (length(obs_arr)) {
	config.observatory = {
		subjectSelector: obs_arr,
		probeURL: obs_probe_url,
		probeInterval: obs_probe_interval,
		enableConcurrency: true
	};
}

/* Routing Rules */
let rules = [
	{
		inboundTag: ['dns-in'],
		outboundTag: 'dns-out'
	}
];

for (let dr in dns_route_rules)
	push(rules, dr);

if (main_proxy_target && main_proxy_target !== 'direct-out' && main_proxy_target !== 'block-out') {
	push(rules, assign_target({
		inboundTag: ['mixed-in'],
		ip: ['2606:4700:4700::1111/128', '2001:4860:4860::8888/128']
	}, main_proxy_target));
}

let has_ip_or_source_rules = false;

const nft_quic_block_enabled = (uci.get(uciconfig, 'rule_nft_quic', 'enabled') === '1');
const pre_block_rules = [];
const post_lan_rules = [];
let sub_route_injected = false;

function inject_sub_routing_rules() {
	if (sub_route_injected || !sub_gs)
		return;
	sub_route_injected = true;
	if ((sub_gs.reject || 0) > 0) {
		push(post_lan_rules, assign_target({
			domain: ['ext:sub_geosite.dat:sub-reject']
		}, 'block-out'));
	}
	if ((sub_gs.direct || 0) > 0) {
		push(post_lan_rules, assign_target({
			domain: ['ext:sub_geosite.dat:sub-direct']
		}, 'direct-out'));
	}
	if (type(sub_gs.nodes) === 'object') {
		for (let nid in (sub_gs.node_order || keys(sub_gs.nodes))) {
			if ((sub_gs.nodes[nid] || 0) <= 0)
				continue;
			const n_target = resolve_routing_target(nid);
			if (!n_target)
				config_error('Missing domain subscription target: ' + nid);
			const dat_tag = 'ext:sub_geosite.dat:sub-node-' + lc(nid);
			if (nft_quic_block_enabled && n_target !== 'direct-out' && n_target !== 'block-out') {
				push(post_lan_rules, assign_target({
					domain: [dat_tag],
					network: 'udp',
					port: '443'
				}, 'block-out'));
			}
			push(post_lan_rules, assign_target({
				domain: [dat_tag]
			}, n_target));
		}
	}
	if ((sub_gs.proxy || 0) > 0) {
		const p_target = resolve_routing_target('proxy-out');
		if (p_target) {
			if (nft_quic_block_enabled && p_target !== 'direct-out' && p_target !== 'block-out') {
				push(post_lan_rules, assign_target({
					domain: ['ext:sub_geosite.dat:sub-proxy'],
					network: 'udp',
					port: '443'
				}, 'block-out'));
			}
			if (p_target === main_proxy_target && length(lan_host_split_targets)) {
				for (let st in lan_host_split_targets)
					push(post_lan_rules, assign_target({ domain: ['ext:sub_geosite.dat:sub-proxy'], inboundTag: [st.tag] }, st.target));
			}
			push(post_lan_rules, assign_target({
				domain: ['ext:sub_geosite.dat:sub-proxy']
			}, p_target));
		}
	}
}

uci.foreach(uciconfig, uciroutingrule, (cfg) => {
	if (cfg.enabled !== '1' || cfg.engine === 'nft')
		return;

	if (!sub_route_injected && (cfg['.name'] in ['rule_xray_ads', 'rule_xray_proxy_dom', 'rule_xray_direct_dom', 'rule_xray_final']))
		inject_sub_routing_rules();

	let target = 'direct-out';
	if (cfg.action === 'reject' || cfg.outbound === 'block-out')
		target = 'block-out';
	else if (cfg.action === 'route') {
		if (cfg.outbound === 'auto')
			target = def_is_proxy ? (resolve_routing_target('proxy-out') || 'direct-out') : 'direct-out';
		else
			target = resolve_routing_target(cfg.outbound);
		if (isEmpty(target))
			return;
	} else {
		gen_log(`Skipping routing_rule '${cfg.label || cfg['.name']}' with unsupported action '${cfg.action}'.`);
		return;
	}

	let domains = extract_rule_domains(cfg);

	let ips = [];
	for (let ip in toArray(cfg.ip_cidr)) push(ips, ip);
	if (cfg.ip_is_private === '1') push(ips, 'geoip:private');
	for (let gi in toArray(cfg.geoip)) push(ips, `geoip:${gi}`);

	for (let rs in toArray(cfg.rule_set)) {
		if (ruleset_map[rs]) {
			for (let ip in ruleset_map[rs].ips)
				push(ips, ip);
		}
	}
	const inline_src = load_inline_rule_sources(cfg);
	for (let ip in inline_src.ips)
		push(ips, ip);

	let sources = [];
	for (let sip in toArray(cfg.source_ip_cidr)) push(sources, sip);
	if (cfg.source_ip_is_private === '1') push(sources, 'geoip:private');

	const dst_port = format_port_spec(cfg.port, cfg.port_range);
	const src_port = format_port_spec(cfg.source_port, cfg.source_port_range);

	let protos = null;
	if (!isEmpty(cfg.protocol)) {
		let p_arr = filter(toArray(cfg.protocol), (p) => (p in ['http', 'tls', 'quic', 'bittorrent']));
		if (length(p_arr))
			protos = p_arr;
	}

	if (length(ips) || length(sources))
		has_ip_or_source_rules = true;

	let base_rule = {
		source: length(sources) ? sources : null,
		port: dst_port,
		sourcePort: src_port,
		network: !isEmpty(cfg.network) ? cfg.network : null,
		protocol: protos
	};

	const rule_id = cfg['.name'] || '';
	const is_pre_block = (target === 'block-out' && (rule_id === 'rule_xray_block_doh' || rule_id === 'rule_xray_block_canary'));
	const out_bucket = is_pre_block ? pre_block_rules : post_lan_rules;

	const emit_rule_obj = (obj) => {
		const is_main_proxy_rule = (target === main_proxy_target && target !== 'direct-out' && target !== 'block-out');
		if (is_main_proxy_rule && length(lan_host_split_targets)) {
			for (let st in lan_host_split_targets)
				push(out_bucket, assign_target({ ...obj, inboundTag: [st.tag] }, st.target));
		}
		push(out_bucket, assign_target(obj, target));
	};

	/* Mirror rule_nft_quic into Xray JSON for proxy-bound paths (FakeDNS / SOCKS / fallback) without touching domestic direct rules */
	if (nft_quic_block_enabled && target !== 'direct-out' && target !== 'block-out') {
		if (rule_id === 'rule_xray_proxy_dom' && length(domains)) {
			push(out_bucket, assign_target({
				domain: domains,
				network: 'udp',
				port: '443'
			}, 'block-out'));
		} else if (rule_id === 'rule_xray_final') {
			push(out_bucket, assign_target({
				network: 'udp',
				port: '443'
			}, 'block-out'));
		}
	}

	/* Xray combines domain and ip within one rule with AND; split into two rules to preserve OR semantics */
	if (length(domains) && length(ips)) {
		emit_rule_obj({ ...base_rule, domain: domains });
		emit_rule_obj({ ...base_rule, ip: ips });
	} else if (length(domains)) {
		emit_rule_obj({ ...base_rule, domain: domains });
	} else if (length(ips)) {
		emit_rule_obj({ ...base_rule, ip: ips });
	} else if (length(sources) || !isEmpty(dst_port) || !isEmpty(src_port) || !isEmpty(cfg.network) || !isEmpty(protos)) {
		emit_rule_obj(base_rule);
	} else {
		gen_log(`Skipping routing_rule '${cfg.label || cfg['.name']}' with no active match conditions (update rule subscription first).`);
	}
});

inject_sub_routing_rules();

for (let pbr in pre_block_rules)
	push(rules, pbr);
for (let lhr in lan_host_rules) {
	/* Forced proxy inbounds include dedicated NFT nodes, which may have
	 * already matched a subscription before the kernel UDP/443 rule. */
	if (nft_quic_block_enabled && lhr?.inboundTag &&
	    lhr.outboundTag !== 'direct-out' && lhr.outboundTag !== 'block-out' &&
	    (lhr.inboundTag[0] === 'tproxy-nft-proxy' ||
	     index(lhr.inboundTag[0], 'tproxy-nft-node-') === 0 ||
	     index(lhr.inboundTag[0], 'lan-tproxy-g-') === 0)) {
		push(rules, assign_target({
			inboundTag: lhr.inboundTag,
			network: 'udp',
			port: '443'
		}, 'block-out'));
	}
	push(rules, lhr);
}
for (let plr in post_lan_rules)
	push(rules, plr);

config.routing = {
	domainStrategy: map_routing_strategy(domain_strategy, def_is_proxy),
	balancers: length(balancers) ? balancers : null,
	rules
};

if (effective_global) {
	if (forced_global)
		gen_log('Missing GeoIP/GeoSite data; enforcing immutable Global Mode.');
	else
		gen_log('Global Mode active; using immutable built-in Global Xray configuration.');

	config.fakedns = null;

	const global_dns_servers = [];
	const global_rules = [
		{ inboundTag: ['dns-in'], outboundTag: 'dns-out' }
	];
	if (length(node_domains_arr)) {
		push(global_dns_servers, {
			tag: 'dns-direct-nodes',
			address: wan_dns,
			port: 53,
			domains: node_domains_arr,
			finalQuery: true,
			skipFallback: true
		});
		push(global_rules, {
			inboundTag: ['dns-direct-nodes'],
			outboundTag: 'direct-out'
		});
	}
	push(global_dns_servers, {
		tag: 'dns-global-proxy',
		address: 'https://1.1.1.1/dns-query',
		queryStrategy: dns_proxy_ipv4_only ? 'UseIPv4' : null
	});
	push(global_rules, assign_target({ inboundTag: ['dns-global-proxy'] }, global_proxy_target));

	config.dns = {
		tag: 'dns_internal',
		queryStrategy: (ipv6_support === '1') ? 'UseIP' : 'UseIPv4',
		hosts: {
			'healthcheck.xroute.internal': '127.0.0.1',
			'dns.google': ['8.8.8.8', '8.8.4.4'],
			'cloudflare-dns.com': ['104.16.249.249', '104.16.248.249'],
			...parsed_static_hosts
		},
		servers: global_dns_servers
	};

	push(global_rules, {
		ip: [
			'0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
			'169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16',
			'224.0.0.0/4', '240.0.0.0/4', '::1/128', 'fc00::/7', 'fe80::/10', 'ff00::/8'
		],
		outboundTag: 'direct-out'
	});

	for (let lhr in lan_host_rules)
		push(global_rules, lhr);
	for (let st in lan_host_split_targets)
		push(global_rules, assign_target({ inboundTag: [st.tag] }, st.target));

	push(global_rules, assign_target({ network: 'tcp,udp' }, global_proxy_target));

	config.routing = {
		domainStrategy: 'AsIs',
		balancers: length(balancers) ? balancers : null,
		rules: global_rules
	};
}

/* Routing-only export mode for xray_hot.uc sync_rules (hot-replace routing rules without restart) */
if (!isEmpty(env_emit_routing)) {
	writefile(ACTUAL_OUT_FILE, sprintf('%.J\n', removeBlankAttrs({
		routing: config.routing
	})));
	exit(0);
}

const fallback_dns_addr = (def_srv && def_srv.addr_obj && def_srv.addr_obj.address) ? ('' + def_srv.addr_obj.address) : '';
const direct_dns_addr = (dns_servers_map[direct_dns_key]?.addr_obj?.address) ? ('' + dns_servers_map[direct_dns_key].addr_obj.address) : ('' + wan_dns);
const proxy_dns_addr = (dns_servers_map[proxy_dns_key]?.addr_obj?.address) ? ('' + dns_servers_map[proxy_dns_key].addr_obj.address) : '';
/* Isolate bypass DNS only when a client could otherwise receive a FakeIP. */
let bypass_dns = null;
if (fakedns_enabled === '1' && !effective_global) {
	let needed = uci.get(uciconfig, 'control', 'lan_proxy_mode') === 'listed_only';
	for (let key in ['lan_direct_mac_addrs', 'lan_direct_ipv4_ips', 'lan_direct_ipv6_ips'])
		if (!isEmpty(uci.get(uciconfig, 'control', key))) needed = true;
	uci.foreach(uciconfig, 'lan_host', c => {
		if (c.enabled === '1' && c.mode === 'bypass') needed = true;
	});
	if (needed) {
		const port = 45935;
		reserve_port(port, 'bypass DNS');
		const options = ['port=' + port, 'no-resolv', 'no-poll', 'local-service',
			'pid-file=/var/run/xroute/bypass-dns.pid', 'cache-size=128'];
		const direct = dns_servers_map[direct_dns_key];
		if (direct?.outbound === 'direct-out' && iptoarr(direct_dns_addr) &&
		    !match(direct_dns_addr, /^(127\.|::1$)/))
			push(options, 'server=' + direct_dns_addr + '#' + int(direct.addr_obj.port || 53));
		else
			push(options, 'server=' + wan_dns + '#53');
		const lan = uci.get('dhcp', '@dnsmasq[0]', 'domain') || 'lan';
		if (match(lan, /^[a-zA-Z0-9.-]+$/))
			push(options, 'domain=' + lan, 'local=/' + lan + '/', 'expand-hosts');
		if (access('/tmp/hosts')) push(options, 'addn-hosts=/tmp/hosts');
		for (let key, value in parsed_static_hosts) {
			const name = replace(key, /^full:/, '');
			if (name === sentinel || !match(name, /^[a-zA-Z0-9_.-]+$/)) continue;
			for (let ip in toArray(value))
				if (iptoarr(ip)) push(options, 'host-record=' + name + ',' + ip);
		}
		bypass_dns = { port, options };
	}
}
writefile(ACTUAL_RUN_DIR + '/plan.json', sprintf('%.J\n', {
	effective_global,
	gomemlimit: uci.get(uciconfig, ucimain, 'gomemlimit') || '',
	effective_ipv6_support: local_wan_ipv6,
	bypass_dns,
	region: dns_region,
	api_port: int(api_port),
	fallback_dns_addr,
	fallback_dns_outbound: effective_global ? global_proxy_target : def_srv.outbound,
	fallback_is_proxy: effective_global || def_is_proxy,
	direct_dns_addr,
	direct_dns_port: int(dns_servers_map[direct_dns_key]?.addr_obj?.port || 53),
	proxy_dns_addr,
	proxy_dns_ipv4_only_mode: dns_proxy_ipv4_only_mode,
	proxy_dns_ipv4_only_applied: dns_proxy_ipv4_only,
	tproxy_port: int(tproxy_port),
	tproxy_fake_port: int(tproxy_fake_port),
	tproxy_nft_port: int(tproxy_port) + 3,
	nft_node_port_map,
	dev_outbound_port_map,
	dev_outbound_global_port_map
}));
const rendered = sprintf('%.J\n', removeBlankAttrs(config));
if (writefile(ACTUAL_OUT_FILE, rendered) !== length(rendered) ||
    system(['chmod', '0600', ACTUAL_OUT_FILE]) !== 0)
	config_error('Failed to write Xray configuration.');
