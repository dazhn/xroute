#!/usr/bin/ucode
/*
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * Copyright (C) 2023 ImmortalWrt.org
 */

'use strict';

import { md5 } from 'digest';
import { open } from 'fs';
import { connect } from 'ubus';
import { cursor } from 'uci';

import {
	wGET, decodeBase64Str, getTime, isEmpty, parseURL,
	urldecode, urlencode, validation, XR_DIR, RUN_DIR
} from 'xroute';

/* UCI config start */
const uci = cursor();

const uciconfig = 'xroute';
uci.load(uciconfig);

const ucimain = 'config',
      ucinode = 'node',
      ucirouting = 'routing',
      uciroutingnode = 'routing_node',
      ucisubscription = 'subscription';

const PRESERVED_NODE_FIELDS = [
	'dialer_proxy',
	'tls_fragment', 'tls_fragment_packets', 'tls_fragment_length', 'tls_fragment_interval',
	'tcp_fast_open', 'tcp_multi_path'
];

const filter_mode = uci.get(uciconfig, ucisubscription, 'filter_nodes') || 'disabled',
      filter_keywords = uci.get(uciconfig, ucisubscription, 'filter_keywords') || [],
      packet_encoding = uci.get(uciconfig, ucisubscription, 'packet_encoding') || 'xudp',
      subscription_urls = uci.get(uciconfig, ucisubscription, 'subscription_url') || [],
      user_agent = uci.get(uciconfig, ucisubscription, 'user_agent'),
      via_proxy = uci.get(uciconfig, ucisubscription, 'update_via_proxy') || '0';
/* UCI config end */

/* String helper start */
function filter_check(name) {
	if (isEmpty(name) || filter_mode === 'disabled' || isEmpty(filter_keywords))
		return false;

	let ret = false;
	for (let i in filter_keywords) {
		try {
			const patten = regexp(i);
			if (match(name, patten))
				ret = true;
		} catch (e) {}
	}
	if (filter_mode === 'whitelist')
		ret = !ret;

	return ret;
}
/* String helper end */

/* Common var start */
const node_cache = {},
      node_result = [];

const xray_features = { with_quic: true, with_utls: true, with_grpc: true, with_wireguard: true };
/* Common var end */

/* Log */
system(['mkdir', '-p', RUN_DIR]);
function log(...args) {
	const logfile = open(`${RUN_DIR}/xroute.log`, 'a');
	if (logfile) {
		logfile.write(`${getTime()} [SUBSCRIBE] ${join(' ', args)}\n`);
		logfile.close();
	}
}

function service_action(action) {
	return system([ '/etc/init.d/xroute', action ]);
}

function apply_subscription_changes() {
	/* Reuse the same locked diff and hot paths as interactive changes. */
	return system(['/usr/bin/ucode', '-S', XR_DIR + '/scripts/xray_hot.uc', 'subscription_apply']);
}

function parse_uri(uri) {
	let config, url, params;

	if (type(uri) === 'object') {
		if (uri.nodetype === 'sip008') {
			/* https://shadowsocks.org/guide/sip008.html */
			config = {
				label: uri.remarks,
				type: 'shadowsocks',
				address: uri.server,
				port: uri.server_port,
				shadowsocks_encrypt_method: uri.method,
				password: uri.password,
				shadowsocks_plugin: uri.plugin,
				shadowsocks_plugin_opts: uri.plugin_opts
			};
		}
	} else if (type(uri) === 'string') {
		uri = split(trim(uri), '://', 2);

		switch (uri[0]) {
		case 'anytls':
		case 'tuic':
		case 'hysteria':
			url = parseURL('http://' + uri[1]) || {};
			log(sprintf('Skipping unsupported %s node (not supported by Xray-Core): %s.', uri[0], url.hash ? urldecode(url.hash) : (url.hostname || 'unknown')));
			return null;
		case 'http':
		case 'https':
			url = parseURL(uri[0] + '://' + uri[1]) || {};

			config = {
				label: url.hash ? urldecode(url.hash) : null,
				type: 'http',
				address: url.hostname,
				port: url.port || ((uri[0] === 'https') ? '443' : '80'),
				username: url.username ? urldecode(url.username) : null,
				password: url.password ? urldecode(url.password) : null,
				tls: (uri[0] === 'https') ? '1' : '0'
			};

			break;
		case 'hysteria2':
		case 'hy2':
			/* https://v2.hysteria.network/docs/developers/URI-Scheme/ */
			url = parseURL('https://' + uri[1]) || {};
			params = url.searchParams || {};

			config = {
				label: url.hash ? urldecode(url.hash) : null,
				type: 'hysteria2',
				address: url.hostname,
				port: url.port || '443',
				password: url.username ? (
					urldecode(url.username + (url.password ? (':' + url.password) : ''))
				) : null,
				hysteria_hopping_port: params.mport ? map(split(params.mport, ','), (p) => replace(p, /-/g, ':')) : null,
				hysteria_obfs_type: params.obfs,
				hysteria_obfs_password: params['obfs-password'],
				tls: '1',
				tls_sni: params.sni
			};

			break;
		case 'socks':
		case 'socks4':
		case 'socks4a':
		case 'socks5':
		case 'socks5h':
			url = parseURL('http://' + uri[1]) || {};

			config = {
				label: url.hash ? urldecode(url.hash) : null,
				type: 'socks',
				address: url.hostname,
				port: url.port,
				username: url.username ? urldecode(url.username) : null,
				password: url.password ? urldecode(url.password) : null,
				socks_version: (match(uri[0], /4/)) ? '4' : '5'
			};

			break;
		case 'ss':
			/* "Lovely" Shadowrocket format */
			const ss_suri = split(uri[1], '#');
			let ss_slabel = '';
			if (length(ss_suri) <= 2) {
				if (length(ss_suri) === 2)
					ss_slabel = '#' + ss_suri[1];
				if (decodeBase64Str(ss_suri[0]))
					uri[1] = decodeBase64Str(ss_suri[0]) + ss_slabel;
			}

			/* Legacy format is not supported, it should be never appeared in modern subscriptions */
			/* https://github.com/shadowsocks/shadowsocks-org/commit/78ca46cd6859a4e9475953ed34a2d301454f579e */

			/* SIP002 format https://shadowsocks.org/guide/sip002.html */
			url = parseURL('http://' + uri[1]) || {};

			let ss_userinfo = [];
			if (url.username && url.password)
				/* User info encoded with URIComponent */
				ss_userinfo = [url.username, urldecode(url.password)];
			else if (url.username) {
				/* User info encoded with base64 */
				const dec_ui = decodeBase64Str(urldecode(url.username));
				ss_userinfo = dec_ui ? split(dec_ui, ':', 2) : [];
			}
			if (!ss_userinfo || !ss_userinfo[0])
				return null;

			let ss_plugin;
			if (url.search && url.searchParams.plugin)
				ss_plugin = split(url.searchParams.plugin, ';', 2)[0];

			if (ss_plugin) {
				log(sprintf('Skipping Shadowsocks node with unsupported plugin (%s): %s.', ss_plugin, urldecode(url.hash) || url.hostname));
				return null;
			}

			config = {
				label: url.hash ? urldecode(url.hash) : null,
				type: 'shadowsocks',
				address: url.hostname,
				port: url.port,
				shadowsocks_encrypt_method: ss_userinfo[0],
				password: ss_userinfo[1]
			};

			break;
		case 'trojan':
			/* https://p4gefau1t.github.io/trojan-go/developer/url/ */
			url = parseURL('http://' + uri[1]) || {};
			params = url.searchParams || {};

			if (params.type in ['kcp', 'quic', 'http', 'h2']) {
				log(sprintf('Skipping %s node with unsupported transport (%s): %s.', uri[0], params.type, urldecode(url.hash) || url.hostname));
				return null;
			}

			let trojan_net = (params.type && params.type !== 'tcp' && params.type !== 'raw') ? ((params.type === 'splithttp') ? 'xhttp' : params.type) : null;
			config = {
				label: url.hash ? urldecode(url.hash) : null,
				type: 'trojan',
				address: url.hostname,
				port: url.port || '443',
				password: url.username ? (urldecode(url.username) + (url.password ? (':' + urldecode(url.password)) : '')) : null,
				transport: trojan_net,
				tls: '1',
				tls_sni: params.sni
			};
			switch(trojan_net) {
			case 'grpc':
				config.grpc_servicename = params.serviceName;
				break;
			case 'httpupgrade':
				config.httpupgrade_host = params.host || null;
				config.http_path = params.path || null;
				break;
			case 'xhttp':
				config.xhttp_mode = params.mode || 'auto';
				config.xhttp_host = params.host || null;
				config.xhttp_path = params.path || null;
				config.xhttp_extra = params.extra || null;
				break;
			case 'ws':
				config.ws_host = params.host || null;
				config.ws_path = params.path || null;
				if (config.ws_path && match(config.ws_path, /\?ed=/)) {
					config.websocket_early_data_header = 'Sec-WebSocket-Protocol';
					config.websocket_early_data = split(config.ws_path, '?ed=')[1];
					config.ws_path = split(config.ws_path, '?ed=')[0];
				}
				break;
			}

			break;
		case 'vless':
			/* https://github.com/XTLS/Xray-core/discussions/716 */
			url = parseURL('http://' + uri[1]) || {};
			params = url.searchParams || {};

			/* Unsupported transport in Xray 26.x */
			if (params.type in ['kcp', 'quic', 'http', 'h2']) {
				log(sprintf('Skipping unsupported %s node (%s): %s.', uri[0], params.type, urldecode(url.hash) || url.hostname));
				return null;
			}

			let vless_net = (params.type && params.type !== 'tcp' && params.type !== 'raw') ? ((params.type === 'splithttp') ? 'xhttp' : params.type) : null;
			config = {
				label: url.hash ? urldecode(url.hash) : null,
				type: 'vless',
				address: url.hostname,
				port: url.port,
				uuid: url.username,
				transport: vless_net,
				tls: (params.security in ['tls', 'xtls', 'reality']) ? '1' : '0',
				tls_sni: params.sni,
				tls_alpn: params.alpn ? split(params.alpn, ',') : null,
				tls_reality: (params.security === 'reality') ? '1' : '0',
				tls_reality_public_key: params.pbk || null,
				tls_reality_short_id: params.sid,
				tls_utls: xray_features.with_utls ? (params.fp || ((params.security === 'reality') ? 'chrome' : null)) : null,
				vless_flow: (params.security in ['tls', 'reality']) ? params.flow : null
			};
			switch(vless_net) {
			case 'grpc':
				config.grpc_servicename = params.serviceName;
				break;
			case 'httpupgrade':
				config.httpupgrade_host = params.host || null;
				config.http_path = params.path || null;
				break;
			case 'xhttp':
				config.xhttp_mode = params.mode || 'auto';
				config.xhttp_host = params.host || null;
				config.xhttp_path = params.path || null;
				config.xhttp_extra = params.extra || null;
				break;
			case 'ws':
				config.ws_host = params.host || null;
				config.ws_path = params.path || null;
				if (config.ws_path && match(config.ws_path, /\?ed=/)) {
					config.websocket_early_data_header = 'Sec-WebSocket-Protocol';
					config.websocket_early_data = split(config.ws_path, '?ed=')[1];
					config.ws_path = split(config.ws_path, '?ed=')[0];
				}
				break;
			}

			break;
		case 'vmess': {
			const vmess_scheme = uri[0];
			/* "Lovely" shadowrocket format */
			if (match(uri[1] || '', /&/)) {
				log(sprintf('Skipping unsupported %s format.', vmess_scheme));
				return null;
			}

			/* https://github.com/2dust/v2rayN/wiki/Description-of-VMess-share-link */
			try {
				uri = json(decodeBase64Str(uri[1])) || {};
			} catch(e) {
				log(sprintf('Skipping unsupported %s format.', vmess_scheme));
				return null;
			}

			if (uri.v != '2') {
				log(sprintf('Skipping unsupported %s format.', vmess_scheme));
				return null;
			/* Unsupported transport in Xray 26.x */
			} else if (uri.net in ['kcp', 'quic', 'h2', 'http']) {
				log(sprintf('Skipping unsupported %s node (%s): %s.', vmess_scheme, uri.net, uri.ps || uri.add));
				return null;
			}

			let vmess_net = (uri.net && uri.net !== 'tcp' && uri.net !== 'raw') ? ((uri.net === 'splithttp') ? 'xhttp' : uri.net) : null;
			config = {
				label: uri.ps ? ('' + uri.ps) : null,
				type: 'vmess',
				address: uri.add,
				port: uri.port,
				uuid: uri.id,
				vmess_encrypt: uri.scy || 'auto',
				transport: vmess_net,
				tls: (uri.tls === 'tls') ? '1' : '0',
				tls_sni: uri.sni || uri.host,
				tls_alpn: uri.alpn ? split(uri.alpn, ',') : null,
				tls_utls: xray_features.with_utls ? uri.fp : null
			};
			switch (vmess_net) {
			case 'grpc':
				config.grpc_servicename = uri.path;
				break;
			case 'httpupgrade':
				config.httpupgrade_host = uri.host;
				config.http_path = uri.path;
				break;
			case 'xhttp':
				config.xhttp_mode = uri.type || 'auto';
				config.xhttp_host = uri.host;
				config.xhttp_path = uri.path;
				break;
			case 'ws':
				config.ws_host = uri.host;
				config.ws_path = uri.path;
				if (config.ws_path && match(config.ws_path, /\?ed=/)) {
					config.websocket_early_data_header = 'Sec-WebSocket-Protocol';
					config.websocket_early_data = split(config.ws_path, '?ed=')[1];
					config.ws_path = split(config.ws_path, '?ed=')[0];
				}
				break;
			}

			break;
		}
		}
	}

	if (!isEmpty(config)) {
		if (config.address)
			config.address = replace(config.address, /\[|\]/g, '');

		if (!validation('host', config.address) || !validation('port', config.port)) {
			log(sprintf('Skipping invalid %s node: %s.', config.type, config.label || 'NULL'));
			return null;
		} else if (!config.label)
			config.label = (validation('ip6addr', config.address) ?
				`[${config.address}]` : config.address) + ':' + config.port;
	}

	return config;
}

function parse_clash_yaml_proxies(raw) {
	let out = [];
	for (let line in split(raw, /[\r\n]+/)) {
		const t = trim(line);
		const m = match(t, /^-[ \t]*\{(.+)\}[ \t]*$/);
		if (!m)
			continue;
		let obj = {};
		for (let kv in split(m[1], /,[ \t]*/)) {
			const pm = match(trim(kv), /^([A-Za-z0-9_-]+)[ \t]*:[ \t]*(.+)$/);
			if (!pm)
				continue;
			let val = trim(pm[2]);
			val = replace(val, /^["']|["']$/g, '');
			obj[pm[1]] = val;
		}
		if (isEmpty(obj.type) || isEmpty(obj.server) || isEmpty(obj.port))
			continue;
		const clean_addr = replace('' + obj.server, /\[|\]/g, '');
		if (!validation('host', clean_addr) || !validation('port', '' + obj.port))
			continue;
		const net_raw = !isEmpty(obj.network) ? lc(obj.network) : '';
		if (net_raw in ['kcp', 'quic', 'h2', 'http'])
			continue;
		const norm_net = (net_raw && net_raw !== 'tcp' && net_raw !== 'raw') ? ((net_raw === 'splithttp') ? 'xhttp' : net_raw) : null;
		let cfg = {
			label: obj.name || `${clean_addr}:${obj.port}`,
			address: clean_addr,
			port: '' + obj.port
		};
		switch (lc(obj.type)) {
		case 'ss':
			cfg.type = 'shadowsocks';
			cfg.shadowsocks_encrypt_method = obj.cipher;
			cfg.password = obj.password;
			break;
		case 'trojan':
			cfg.type = 'trojan';
			cfg.password = obj.password;
			cfg.tls = '1';
			cfg.tls_sni = obj.sni || obj.servername || null;
			if (norm_net)
				cfg.transport = norm_net;
			break;
		case 'vmess':
			cfg.type = 'vmess';
			cfg.uuid = obj.uuid;
			cfg.vmess_encrypt = obj.cipher || 'auto';
			cfg.tls = (obj.tls === 'true') ? '1' : '0';
			cfg.tls_sni = obj.servername || obj.sni || null;
			if (norm_net)
				cfg.transport = norm_net;
			break;
		case 'vless':
			cfg.type = 'vless';
			cfg.uuid = obj.uuid;
			cfg.vless_flow = obj.flow || null;
			cfg.tls = (obj.tls === 'true') ? '1' : '0';
			cfg.tls_sni = obj.servername || obj.sni || null;
			if (norm_net)
				cfg.transport = norm_net;
			break;
		case 'hysteria2':
			cfg.type = 'hysteria2';
			cfg.password = obj.password;
			cfg.tls = '1';
			cfg.tls_sni = obj.sni || null;
			break;
		default:
			cfg = null;
			break;
		}
		if (cfg)
			push(out, cfg);
	}
	return out;
}

function subscription_id(group, label) {
	const legacy = md5(label);
	if (uci.get(uciconfig, legacy, 'grouphash') === group)
		return legacy;
	return md5(group + ':' + label);
}

function main() {
	let failed = 0, missing = 0;
	const refs = {};
	for (let section in ['xroute', 'node', 'routing_node', 'routing_rule', 'lan_host', 'rule_sub', 'dns_server'])
		uci.foreach(uciconfig, section, (cfg) => {
			for (let key in ['main_node', 'proxy_nodes', 'node', 'urltest_nodes', 'dialer_proxy', 'chain_exit_node', 'outbound', 'policy']) {
				const v = cfg[key];
				for (let id in (type(v) === 'array' ? v : [v]))
					if (id) refs[id] = true;
			}
		});
	const raw_http_port = int(uci.get(uciconfig, 'infra', 'http_port'));
	const http_port = (raw_http_port >= 1 && raw_http_port <= 65535) ? raw_http_port : 5334;
	const svc_enabled = (uci.get(uciconfig, ucimain, 'enabled') === '1');
	const fetch_opts = (via_proxy === '1' && svc_enabled)
		? { proxy: `http://127.0.0.1:${http_port}` }
		: { direct: true };

	for (let url in subscription_urls) {
		url = replace(url, /#.*$/, '');
		const groupHash = md5(url);
		if (node_cache[groupHash]) continue;
		node_cache[groupHash] = {};

		const res = wGET(url, user_agent, fetch_opts);
		if (isEmpty(res)) {
			failed++;
			log('Failed to fetch subscription ' + groupHash);
			continue;
		}

		let nodes;
		try {
			nodes = json(res).servers || json(res);

			/* Shadowsocks SIP008 format */
			if (nodes[0].server && nodes[0].method)
				map(nodes, (_, i) => nodes[i].nodetype = 'sip008');
		} catch(e) {
			if (match(res, /(^|\n)proxies:[ \t]*(\r?\n)/)) {
				nodes = parse_clash_yaml_proxies(res);
			} else {
				nodes = decodeBase64Str(res);
				nodes = nodes ? split(trim(replace(nodes, / /g, '_')), '\n') : [];
			}
		}

		let count = 0;
		for (let node in nodes) {
			let config;
			if (type(node) === 'object' && !isEmpty(node.type) && !isEmpty(node.address))
				config = node;
			else if (!isEmpty(node))
				config = parse_uri(node);
			if (isEmpty(config))
				continue;

			const label = config.label;
			config.label = null;
			const confHash = md5(sprintf('%J', config)),
			      nameHash = subscription_id(groupHash, label);
			config.label = label;
			delete config.subscription_missing;
			delete config.isExisting;

			if (filter_check(config.label))
				log(sprintf('Skipping blacklist node: %s.', config.label));
			else if (node_cache[groupHash][confHash] || node_cache[groupHash][nameHash])
				log(sprintf('Skipping duplicate node: %s.', config.label));
			else {
				if (config.type in ['vless', 'vmess'])
					config.packet_encoding = packet_encoding;

				config.grouphash = groupHash;
				push(node_result, []);
				push(node_result[length(node_result)-1], config);
				node_cache[groupHash][confHash] = config;
				node_cache[groupHash][nameHash] = config;

				count++;
			}
		}

		if (!count) failed++;
		log(sprintf('Subscription %s: %d valid nodes.', groupHash, count));
	}

	if (isEmpty(node_result)) {
		log('Failed to update subscriptions: no valid node found.');
		return false;
	}

	let added = 0, removed = 0, updated = 0;
	const is_blank = (x) => (x === null || x === '' || (type(x) === 'array' && length(x) === 0));
	const uci_val_eq = (a, b) => {
		if (type(a) === 'array' || type(b) === 'array') {
			const aa = (type(a) === 'array') ? map(a, (x) => '' + x) : (a != null ? ['' + a] : []);
			const bb = (type(b) === 'array') ? map(b, (x) => '' + x) : (b != null ? ['' + b] : []);
			return sprintf('%J', aa) === sprintf('%J', bb);
		}
		return ('' + (a ?? '')) === ('' + (b ?? ''));
	};
	uci.foreach(uciconfig, ucinode, (cfg) => {
		/* Nodes created by the user */
		if (!cfg.grouphash)
			return null;

		/* Empty object - failed to fetch nodes */
		if (!node_cache[cfg.grouphash] || !length(node_cache[cfg.grouphash]))
			return null;

		if (!node_cache[cfg.grouphash][cfg['.name']]) {
			if (refs[cfg['.name']]) {
				if (cfg.subscription_missing !== '1')
					uci.set(uciconfig, cfg['.name'], 'subscription_missing', '1');
				log('Subscription no longer lists referenced node: ' + cfg['.name']);
				missing++;
				return null;
			}
			uci.delete(uciconfig, cfg['.name']);
			removed++;

			log(sprintf('Removing node: %s.', cfg.label || cfg['.name']));
		} else {
			let node_changed = false;
			map(keys(cfg), (v) => {
				if (v === 'subscription_missing') {
					uci.delete(uciconfig, cfg['.name'], v);
					return;
				}
				if (v in PRESERVED_NODE_FIELDS || substr(v, 0, 1) === '.')
					return;
				const new_val = node_cache[cfg.grouphash][cfg['.name']][v];
				if (v in node_cache[cfg.grouphash][cfg['.name']] && !is_blank(new_val)) {
					if (!uci_val_eq(cfg[v], new_val)) {
						uci.set(uciconfig, cfg['.name'], v, new_val);
						node_changed = true;
					}
				} else {
					uci.delete(uciconfig, cfg['.name'], v);
					node_changed = true;
				}
			});
			map(keys(node_cache[cfg.grouphash][cfg['.name']]), (v) => {
				const new_val = node_cache[cfg.grouphash][cfg['.name']][v];
				if (!(v in cfg) && !is_blank(new_val)) {
					uci.set(uciconfig, cfg['.name'], v, new_val);
					node_changed = true;
				}
			});
			if (node_changed)
				updated++;
			node_cache[cfg.grouphash][cfg['.name']].isExisting = true;
		}
	});
	for (let nodes in node_result)
		map(nodes, (node) => {
			if (node.isExisting)
				return null;

			const nameHash = subscription_id(node.grouphash, node.label);
			uci.set(uciconfig, nameHash, 'node');
			map(keys(node), (v) => uci.set(uciconfig, nameHash, v, node[v]));

			added++;
			log(sprintf('Adding node: %s.', node.label));
		});
	let need_restart = (added > 0 || removed > 0 || updated > 0);
	const first_server = uci.get_first(uciconfig, ucinode);
	/* Referenced nodes are retained until explicitly reassigned. */

	if (!first_server) {
		uci.set(uciconfig, ucimain, 'enabled', '0');
		need_restart = true;
		log('No available node, disable transparent proxy.');
	}
	uci.commit(uciconfig);

	if (need_restart) {
		if (!first_server) {
			service_action('stop');
		} else if (uci.get(uciconfig, ucimain, 'enabled') === '1') {
			log('Applying changed subscription nodes.');
			if (apply_subscription_changes() !== 0) {
				log('Node changes saved but runtime update failed.');
				return 2;
			}
		}
	}

	log(sprintf('%s nodes added, %s updated, %s removed.', added, updated, removed));
	return failed ? 2 : (missing ? 3 : 0);
}

if (isEmpty(subscription_urls)) {
	log('No subscription URLs configured.');
	exit(1);
}
try {
	const result = main();
	exit(result === false ? 1 : result);
} catch (e) {
	log('Subscription update failed: ' + e.type);
	exit(1);
}
