/*
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * Copyright (C) 2023-2026 ImmortalWrt.org / XRoute
 *
 * Modular Xray-Core 26.x protocol outbound builder extracted from generate_client.uc.
 */

'use strict';

import { popen } from 'fs';
import { xrayPath, isEmpty, strToBool, strToInt, validation } from 'xroute';

// Resolve once per generation, including hot node updates. The installer supplies
// the candidate version before it becomes the active Xray executable.
function coreVersion() {
	let version = getenv('XR_CORE_VERSION');
	if (!version) {
		const fd = popen(xrayPath() + ' version 2>/dev/null');
		if (fd) {
			version = split(trim(fd.read('line') || ''), ' ')[1];
			fd.close();
		}
	}
	const v = match(version || '', /^v?([0-9]+)\.([0-9]+)\.([0-9]+)/);
	return v ? int(v[1]) * 10000 + int(v[2]) * 100 + int(v[3]) : 0;
}

const CORE_VERSION = coreVersion();
const FLAT_OUTBOUND = CORE_VERSION >= 261200;

// Older cores may silently ignore freedom.firewall, which would allow traffic.
export function blockOutbound() {
	if (CORE_VERSION < 261222)
		return { tag: 'block-out', protocol: 'blackhole' };
	return { tag: 'block-out', protocol: 'freedom', settings: { firewall: [{ action: 'block' }] } };
};
const UNSUPPORTED_NODE_TYPES = ['anytls', 'shadowtls', 'ssh', 'tuic', 'hysteria', 'direct'];
const UNSUPPORTED_TRANSPORTS = ['http', 'h2', 'quic', 'kcp'];

function toArray(val) {
	if (type(val) === 'array')
		return val;
	return !isEmpty(val) ? [val] : [];
}

function parseIntList(strlist) {
	if (isEmpty(strlist))
		return null;
	let res = [];
	for (let item in toArray(strlist)) {
		for (let part in split('' + item, /[,\s]+/)) {
			const v = strToInt(part);
			if (v !== null)
				push(res, v);
		}
	}
	return length(res) ? res : null;
}

export function buildOutbound(node, custom_tag, extra_sockopt, ctx) {
	if (type(node) !== 'object' || isEmpty(node))
		return null;

	const gen_log = (ctx && ctx.gen_log) || ((m) => {});
	const record_node_domain = (ctx && ctx.record_node_domain) || ((a) => {});
	const self_mark = (ctx && ctx.self_mark != null) ? ctx.self_mark : 100;

	const ntype = node.type;
	const nlabel = node.label || node['.name'] || 'unknown';
	if (ntype in UNSUPPORTED_NODE_TYPES || !(ntype in ['vless', 'vmess', 'trojan', 'shadowsocks', 'hysteria2', 'wireguard', 'socks', 'http'])) {
		gen_log(`Skipping unsupported node '${nlabel}' (type: ${ntype || 'unknown'}).`);
		return null;
	}

	if (ntype === 'shadowsocks' && !isEmpty(node.shadowsocks_plugin)) {
		gen_log(`Skipping Shadowsocks node '${nlabel}' with unsupported plugin '${node.shadowsocks_plugin}'.`);
		return null;
	}

	if ((ntype in ['vless', 'vmess', 'trojan']) && !isEmpty(node.transport) && (node.transport in UNSUPPORTED_TRANSPORTS)) {
		gen_log(`Skipping node '${nlabel}' with unsupported transport '${node.transport}'.`);
		return null;
	}

	record_node_domain(node.address);

	const out_tag = custom_tag || ('cfg-' + node['.name'] + '-out');
	let settings = {};
	const has_dialer_proxy = (type(extra_sockopt) === 'object' && !isEmpty(extra_sockopt.dialerProxy));
	const enable_fragment = (!has_dialer_proxy && node.tls_fragment === '1');
	let stream = {
		sockopt: {
			mark: (!has_dialer_proxy && !enable_fragment) ? int(self_mark) : null,
			tcpFastOpen: strToBool(node.tcp_fast_open),
			tcpMptcp: strToBool(node.tcp_multi_path),
			tcpKeepAliveIdle: (!has_dialer_proxy && !enable_fragment) ? 600 : null,
			tcpKeepAliveInterval: (!has_dialer_proxy && !enable_fragment) ? 15 : null
		}
	};

	if (type(extra_sockopt) === 'object') {
		if (!isEmpty(extra_sockopt.dialerProxy))
			stream.sockopt.dialerProxy = extra_sockopt.dialerProxy;
		if (!isEmpty(extra_sockopt.interface))
			stream.sockopt.interface = extra_sockopt.interface;
		if (!isEmpty(extra_sockopt.domainStrategy))
			stream.sockopt.domainStrategy = extra_sockopt.domainStrategy;
	}

	if (enable_fragment)
		stream.sockopt.dialerProxy = out_tag + '-frag';

	switch (ntype) {
	case 'vless':
		settings = {
			vnext: [{
				address: node.address,
				port: strToInt(node.port),
				users: [{
					id: node.uuid,
					encryption: 'none',
					flow: ((node.tls === '1' || node.tls_reality === '1') && !isEmpty(node.vless_flow)) ? node.vless_flow : null
				}]
			}]
		};
		break;
	case 'vmess':
		settings = {
			vnext: [{
				address: node.address,
				port: strToInt(node.port),
				users: [{
					id: node.uuid,
					security: node.vmess_encrypt || 'auto'
				}]
			}]
		};
		break;
	case 'trojan':
		settings = {
			servers: [{
				address: node.address,
				port: strToInt(node.port),
				password: node.password
			}]
		};
		break;
	case 'shadowsocks':
		settings = {
			servers: [{
				address: node.address,
				port: strToInt(node.port),
				method: node.shadowsocks_encrypt_method,
				password: node.password,
				uot: (node.udp_over_tcp === '1') ? true : null,
				UoTVersion: (node.udp_over_tcp === '1') ? (strToInt(node.udp_over_tcp_version) || 2) : null
			}]
		};
		break;
	case 'socks':
		settings = {
			servers: [{
				address: node.address,
				port: strToInt(node.port),
				users: (!isEmpty(node.username) || !isEmpty(node.password)) ? [{
					user: node.username || '',
					pass: node.password || ''
				}] : null
			}]
		};
		break;
	case 'http':
		settings = {
			servers: [{
				address: node.address,
				port: strToInt(node.port),
				users: (!isEmpty(node.username) || !isEmpty(node.password)) ? [{
					user: node.username || '',
					pass: node.password || ''
				}] : null
			}]
		};
		break;
	case 'hysteria2':
		settings = {
			version: 2,
			address: node.address,
			port: strToInt(node.port)
		};
		stream.network = 'hysteria';
		stream.hysteriaSettings = {
			version: 2,
			auth: node.password || '',
			up: !isEmpty(node.hysteria_up_mbps) ? `${node.hysteria_up_mbps} mbps` : null,
			down: !isEmpty(node.hysteria_down_mbps) ? `${node.hysteria_down_mbps} mbps` : null
		};
		if (!isEmpty(node.hysteria_hopping_port)) {
			const hop_ports = map(toArray(node.hysteria_hopping_port), (p) => replace('' + p, /:/g, '-'));
			stream.hysteriaSettings.udphop = {
				ports: join(',', hop_ports),
				interval: strToInt(node.hysteria_hop_interval) || 30
			};
		}
		if (node.hysteria_obfs_type === 'salamander' && !isEmpty(node.hysteria_obfs_password)) {
			stream.finalmask = {
				udp: [{
					type: 'salamander',
					settings: {
						password: node.hysteria_obfs_password
					}
				}]
			};
		}
		break;
	case 'wireguard': {
		const wg_addr = validation('ip6addr', node.address) ? `[${node.address}]` : node.address;
		settings = {
			secretKey: node.wireguard_private_key,
			address: toArray(node.wireguard_local_address),
			peers: [{
				publicKey: node.wireguard_peer_public_key,
				preSharedKey: !isEmpty(node.wireguard_pre_shared_key) ? node.wireguard_pre_shared_key : null,
				endpoint: `${wg_addr}:${node.port}`,
				keepAlive: strToInt(node.wireguard_persistent_keepalive_interval),
				allowedIPs: ['0.0.0.0/0', '::/0']
			}],
			mtu: strToInt(node.wireguard_mtu),
			reserved: parseIntList(node.wireguard_reserved),
			noKernelTun: true
		};
		break;
	}
	}

	/* Transport & Security for non-WireGuard nodes */
	if (ntype !== 'wireguard') {
		if (ntype in ['vless', 'vmess', 'trojan']) {
			let net = node.transport;
			if (isEmpty(net) || net === 'tcp')
				net = 'raw';
			else if (net === 'splithttp')
				net = 'xhttp';

			stream.network = net;

			switch (net) {
			case 'ws': {
				let ws_path = node.ws_path || '';
				if (!isEmpty(node.websocket_early_data) && !match(ws_path, /[?&]ed=/))
					ws_path = (ws_path || '/') + (index(ws_path || '/', '?') !== -1 ? '&' : '?') + `ed=${node.websocket_early_data}`;
				stream.wsSettings = {
					path: !isEmpty(ws_path) ? ws_path : null,
					host: !isEmpty(node.ws_host) ? node.ws_host : null
				};
				break;
			}
			case 'grpc':
				stream.grpcSettings = {
					serviceName: !isEmpty(node.grpc_servicename) ? node.grpc_servicename : null,
					idle_timeout: strToInt(node.http_idle_timeout),
					health_check_timeout: strToInt(node.http_ping_timeout),
					permit_without_stream: strToBool(node.grpc_permit_without_stream)
				};
				break;
			case 'httpupgrade':
				stream.httpupgradeSettings = {
					path: !isEmpty(node.http_path) ? node.http_path : null,
					host: !isEmpty(node.httpupgrade_host) ? node.httpupgrade_host : null
				};
				break;
			case 'xhttp': {
				let xhttp_extra = null;
				if (!isEmpty(node.xhttp_extra)) {
					try {
						xhttp_extra = json(node.xhttp_extra);
					} catch (e) {
						gen_log(`Node '${nlabel}' has invalid JSON in xhttp_extra; ignored.`);
					}
				}
				stream.xhttpSettings = {
					mode: !isEmpty(node.xhttp_mode) ? node.xhttp_mode : 'auto',
					host: !isEmpty(node.xhttp_host) ? node.xhttp_host : null,
					path: !isEmpty(node.xhttp_path) ? node.xhttp_path : null,
					extra: xhttp_extra
				};
				break;
			}
			}
		}

		if (node.tls === '1' || node.tls_reality === '1' || ntype === 'hysteria2') {
			if (node.tls_reality === '1') {
				stream.security = 'reality';
				stream.realitySettings = {
					serverName: node.tls_sni || node.address,
					fingerprint: !isEmpty(node.tls_utls) ? node.tls_utls : 'chrome',
					publicKey: node.tls_reality_public_key,
					shortId: !isEmpty(node.tls_reality_short_id) ? node.tls_reality_short_id : null
				};
			} else {
				stream.security = 'tls';
				if (node.tls_insecure === '1')
					gen_log(`Warning: node '${nlabel}' had tls_insecure enabled, but allowInsecure was removed in Xray 26.x. Configure pinnedPeerCertSha256 / verifyPeerCertByName instead.`);

				stream.tlsSettings = {
					serverName: !isEmpty(node.tls_sni) ? node.tls_sni : (ntype === 'hysteria2' ? node.address : null),
					alpn: !isEmpty(node.tls_alpn) ? toArray(node.tls_alpn) : null,
					fingerprint: !isEmpty(node.tls_utls) ? node.tls_utls : null,
					minVersion: !isEmpty(node.tls_min_version) ? node.tls_min_version : null,
					maxVersion: !isEmpty(node.tls_max_version) ? node.tls_max_version : null,
					cipherSuites: !isEmpty(node.tls_cipher_suites) ? join(':', toArray(node.tls_cipher_suites)) : null,
					echConfigList: (node.tls_ech === '1' && !isEmpty(node.tls_ech_config)) ? node.tls_ech_config : null,
					pinnedPeerCertSha256: !isEmpty(node.tls_cert_sha256) ? node.tls_cert_sha256 : null,
					verifyPeerCertByName: !isEmpty(node.tls_verify_name) ? node.tls_verify_name : null
				};
			}
		}
	}

	// Each node represents a single server and at most one account.
	if (FLAT_OUTBOUND && (settings.vnext || settings.servers)) {
		const server = (settings.vnext || settings.servers)[0];
		const user = server.users?.[0] || {};
		delete server.users;
		settings = { ...server, ...user };
	}

	let mux = null;
	if ((ntype in ['vless', 'vmess', 'trojan', 'shadowsocks']) && !(ntype === 'vless' && !isEmpty(node.vless_flow))) {
		if (node.multiplex === '1') {
			mux = {
				enabled: true,
				concurrency: strToInt(node.multiplex_max_streams) || 8,
				xudpConcurrency: (node.packet_encoding === 'xudp') ? 16 : null,
				xudpProxyUDP443: (node.packet_encoding === 'xudp') ? 'reject' : null
			};
		} else if (node.packet_encoding === 'xudp' && (ntype in ['vless', 'vmess'])) {
			mux = {
				enabled: false,
				xudpConcurrency: 8
			};
		}
	}

	return {
		tag: out_tag,
		protocol: (ntype === 'hysteria2') ? 'hysteria' : ntype,
		settings,
		streamSettings: stream,
		mux
	};
};
