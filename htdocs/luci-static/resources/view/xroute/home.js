/*
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * Copyright (C) 2022-2026 ImmortalWrt.org / XRoute
 */

'use strict';
'require dom';
'require form';
'require fs';
'require poll';
'require uci';
'require ui';
'require view';

'require xroute as xr';
'require xroute_ui as xr_ui';
'require xr_qrcode as xr_qr';
'require tools.widgets as widgets';

const homePageCss = `
.xr-home-nodes .cbi-section-table th,
.xr-home-nodes .cbi-section-table td {
	vertical-align: middle;
}
.xr-home-nodes .cbi-section-table td[data-name="_activate_node"],
.xr-home-nodes .cbi-section-table td[data-name="type"],
.xr-home-nodes .cbi-section-table td[data-name="port"] {
	white-space: nowrap;
}
.xr-home-nodes .cbi-section-table td[data-name="address"] {
	max-width: 260px;
	overflow: hidden;
	text-overflow: ellipsis;
	white-space: nowrap;
	font-family: ui-monospace, SFMono-Regular, Consolas, Monaco, monospace;
	font-size: 12px;
	opacity: 0.85;
}
.xr-home-nodes .cbi-section-table tr.xr-active-row {
	background: rgba(128, 128, 128, 0.09) !important;
}
.xr-home-nodes .cbi-section-table tr.xr-active-row td:first-child {
	box-shadow: inset 2px 0 0 rgba(128, 128, 128, 0.55);
	font-weight: 600;
}
.xr-home-nodes .cbi-section-table td.cbi-section-actions > div {
	display: inline-flex;
	flex-wrap: nowrap;
	gap: 4px;
	white-space: nowrap;
}
`;

function parseShareLink(uri, features) {
	let config, url, params;

	try {
	uri = String(uri || '').trim();
	const sepIdx = uri.indexOf('://');
	if (sepIdx <= 0)
		return null;
	uri = [uri.slice(0, sepIdx), uri.slice(sepIdx + 3)];
	if (uri[0] && uri[1]) {
		switch (uri[0]) {
		case 'anytls':
		case 'tuic':
		case 'hysteria':
			return null;
		case 'http':
		case 'https':
			url = new URL(uri[0] + '://' + uri[1]);

			config = {
				label: url.hash ? decodeURIComponent(url.hash.slice(1)) : null,
				type: 'http',
				address: url.hostname,
				port: url.port || ((uri[0] === 'https') ? '443' : '80'),
				username: url.username ? decodeURIComponent(url.username) : null,
				password: url.password ? decodeURIComponent(url.password) : null,
				tls: (uri[0] === 'https') ? '1' : '0'
			};

			break;
		case 'hysteria2':
		case 'hy2':
			/* https://v2.hysteria.network/docs/developers/URI-Scheme/ */
			url = new URL('http://' + uri[1]);
			params = url.searchParams;

			config = {
				label: url.hash ? decodeURIComponent(url.hash.slice(1)) : null,
				type: 'hysteria2',
				address: url.hostname,
				port: url.port || '443',
				password: url.username ? (
					decodeURIComponent(url.username + (url.password ? (':' + url.password) : ''))
				) : null,
				hysteria_hopping_port: params.get('mport') ? decodeURIComponent(params.get('mport')).split(',').map((p) => p.replace(/-/g, ':')) : null,
				hysteria_obfs_type: params.get('obfs'),
				hysteria_obfs_password: params.get('obfs-password'),
				tls: '1',
				tls_sni: params.get('sni')
			};

			break;
		case 'socks':
		case 'socks4':
		case 'socks4a':
		case 'socks5':
		case 'socks5h':
			url = new URL('http://' + uri[1]);

			config = {
				label: url.hash ? decodeURIComponent(url.hash.slice(1)) : null,
				type: 'socks',
				address: url.hostname,
				port: url.port || '80',
				username: url.username ? decodeURIComponent(url.username) : null,
				password: url.password ? decodeURIComponent(url.password) : null
			};

			break;
		case 'ss':
			try {
				/* "Lovely" Shadowrocket format */
				try {
					let suri = uri[1].split('#'), slabel = '';
					if (suri.length <= 2) {
						if (suri.length === 2)
							slabel = '#' + suri[1];
						uri[1] = xr.decodeBase64Str(suri[0]) + slabel;
					}
				} catch(e) { }

				/* SIP002 format https://shadowsocks.org/guide/sip002.html */
				url = new URL('http://' + uri[1]);

				let userinfo;
				if (url.username && url.password) {
					userinfo = [url.username, decodeURIComponent(url.password)];
				} else if (url.username) {
					userinfo = xr.decodeBase64Str(decodeURIComponent(url.username)).split(':');
					if (userinfo.length > 1)
						userinfo = [userinfo[0], userinfo.slice(1).join(':')];
				}

				if (!xr.shadowsocks_encrypt_methods.includes(userinfo[0]))
					return null;

				let plugin;
				if (url.search && url.searchParams.get('plugin')) {
					let plugin_info = url.searchParams.get('plugin').split(';');
					plugin = plugin_info[0];
				}

				if (plugin)
					return null;

				config = {
					label: url.hash ? decodeURIComponent(url.hash.slice(1)) : null,
					type: 'shadowsocks',
					address: url.hostname,
					port: url.port || '80',
					shadowsocks_encrypt_method: userinfo[0],
					password: userinfo[1]
				};
			} catch(e) {
				uri = uri[1].split('@');
				if (uri.length < 2)
					return null;
				else if (uri.length > 2)
					uri = [ uri.slice(0, -1).join('@'), uri.slice(-1).toString() ];

				config = {
					type: 'shadowsocks',
					address: uri[1].split(':')[0],
					port: uri[1].split(':')[1],
					shadowsocks_encrypt_method: uri[0].split(':')[0],
					password: uri[0].split(':').slice(1).join(':')
				};
			}

			break;
		case 'trojan':
			url = new URL('http://' + uri[1]);
			params = url.searchParams;

			if (!url.username)
				return null;

			if (['kcp', 'quic', 'http', 'h2'].includes(params.get('type')))
				return null;

			let trojanNet = (params.get('type') && !['tcp', 'raw'].includes(params.get('type')))
				? (params.get('type') === 'splithttp' ? 'xhttp' : params.get('type')) : null;
			config = {
				label: url.hash ? decodeURIComponent(url.hash.slice(1)) : null,
				type: 'trojan',
				address: url.hostname,
				port: url.port || '80',
				password: decodeURIComponent(url.username),
				transport: trojanNet,
				tls: '1',
				tls_sni: params.get('sni')
			};
			switch (trojanNet) {
			case 'grpc':
				config.grpc_servicename = params.get('serviceName');
				break;
			case 'httpupgrade':
				config.httpupgrade_host = params.get('host') ? decodeURIComponent(params.get('host')) : null;
				config.http_path = params.get('path') ? decodeURIComponent(params.get('path')) : null;
				break;
			case 'xhttp':
				config.xhttp_mode = params.get('mode') || 'auto';
				config.xhttp_host = params.get('host') ? decodeURIComponent(params.get('host')) : null;
				config.xhttp_path = params.get('path') ? decodeURIComponent(params.get('path')) : null;
				config.xhttp_extra = params.get('extra') ? decodeURIComponent(params.get('extra')) : null;
				break;
			case 'ws':
				config.ws_host = params.get('host') ? decodeURIComponent(params.get('host')) : null;
				config.ws_path = params.get('path') ? decodeURIComponent(params.get('path')) : null;
				if (config.ws_path && config.ws_path.includes('?ed=')) {
					config.websocket_early_data_header = 'Sec-WebSocket-Protocol';
					config.websocket_early_data = config.ws_path.split('?ed=')[1];
					config.ws_path = config.ws_path.split('?ed=')[0];
				}
				break;
			}

			break;
		case 'vless':
			url = new URL('http://' + uri[1]);
			params = url.searchParams;

			if (['kcp', 'quic', 'http', 'h2'].includes(params.get('type')))
				return null;
			if (!url.username)
				return null;

			let vlessNet = (params.get('type') && !['tcp', 'raw'].includes(params.get('type')))
				? (params.get('type') === 'splithttp' ? 'xhttp' : params.get('type')) : null;
			config = {
				label: url.hash ? decodeURIComponent(url.hash.slice(1)) : null,
				type: 'vless',
				address: url.hostname,
				port: url.port || '80',
				uuid: url.username,
				transport: vlessNet,
				tls: ['tls', 'xtls', 'reality'].includes(params.get('security')) ? '1' : '0',
				tls_sni: params.get('sni'),
				tls_alpn: params.get('alpn') ? decodeURIComponent(params.get('alpn')).split(',') : null,
				tls_reality: (params.get('security') === 'reality') ? '1' : '0',
				tls_reality_public_key: params.get('pbk') ? decodeURIComponent(params.get('pbk')) : null,
				tls_reality_short_id: params.get('sid'),
				tls_utls: params.get('fp') || ((params.get('security') === 'reality') ? 'chrome' : null),
				vless_flow: ['tls', 'reality'].includes(params.get('security')) ? params.get('flow') : null
			};
			switch (vlessNet) {
			case 'grpc':
				config.grpc_servicename = params.get('serviceName');
				break;
			case 'httpupgrade':
				config.httpupgrade_host = params.get('host') ? decodeURIComponent(params.get('host')) : null;
				config.http_path = params.get('path') ? decodeURIComponent(params.get('path')) : null;
				break;
			case 'xhttp':
				config.xhttp_mode = params.get('mode') || 'auto';
				config.xhttp_host = params.get('host') ? decodeURIComponent(params.get('host')) : null;
				config.xhttp_path = params.get('path') ? decodeURIComponent(params.get('path')) : null;
				config.xhttp_extra = params.get('extra') ? decodeURIComponent(params.get('extra')) : null;
				break;
			case 'ws':
				config.ws_host = params.get('host') ? decodeURIComponent(params.get('host')) : null;
				config.ws_path = params.get('path') ? decodeURIComponent(params.get('path')) : null;
				if (config.ws_path && config.ws_path.includes('?ed=')) {
					config.websocket_early_data_header = 'Sec-WebSocket-Protocol';
					config.websocket_early_data = config.ws_path.split('?ed=')[1];
					config.ws_path = config.ws_path.split('?ed=')[0];
				}
				break;
			}

			break;
		case 'vmess':
			if (uri[1].includes('&'))
				return null;

			uri = JSON.parse(xr.decodeBase64Str(uri[1]));

			if (uri.v != '2')
				return null;
			else if (['kcp', 'quic', 'http', 'h2'].includes(uri.net))
				return null;

			let vmessNet = (uri.net && !['tcp', 'raw'].includes(uri.net))
				? (uri.net === 'splithttp' ? 'xhttp' : uri.net) : null;
			config = {
				label: uri.ps,
				type: 'vmess',
				address: uri.add,
				port: uri.port,
				uuid: uri.id,
				vmess_encrypt: uri.scy || 'auto',
				transport: vmessNet,
				tls: uri.tls === 'tls' ? '1' : '0',
				tls_sni: uri.sni || uri.host,
				tls_alpn: uri.alpn ? uri.alpn.split(',') : null,
				tls_utls: uri.fp || null
			};
			switch (vmessNet) {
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
				if (config.ws_path && config.ws_path.includes('?ed=')) {
					config.websocket_early_data_header = 'Sec-WebSocket-Protocol';
					config.websocket_early_data = config.ws_path.split('?ed=')[1];
					config.ws_path = config.ws_path.split('?ed=')[0];
				}
				break;
			}

			break;
		}
	}

	if (config) {
		if (!config.address || !config.port)
			return null;
		else if (!config.label)
			config.label = config.address + ':' + config.port;

		config.address = config.address.replace(/\[|\]/g, '');
	}

	return config;
	} catch (e) {
		return null;
	}
}

function encodeBase64Utf8(str) {
	let bytes = (typeof TextEncoder !== 'undefined')
		? new TextEncoder().encode(String(str || ''))
		: unescape(encodeURIComponent(String(str || ''))).split('').map((c) => c.charCodeAt(0));
	let bin = '';
	for (let i = 0; i < bytes.length; i++)
		bin += String.fromCharCode(bytes[i]);
	return btoa(bin);
}

function buildShareLink(cfg) {
	if (!cfg || !cfg.type || cfg.type === 'chain' || !cfg.address || !cfg.port)
		return null;
	let host = String(cfg.address).includes(':') && !String(cfg.address).startsWith('[')
		? ('[' + cfg.address + ']') : String(cfg.address);
	let port = String(cfg.port);
	let label = cfg.label || (cfg.address + ':' + port);
	let frag = '#' + encodeURIComponent(label);
	let q = new URLSearchParams();
	let setIf = (k, v) => { if (v != null && String(v) !== '') q.set(k, String(v)); };

	switch (cfg.type) {
	case 'vless': {
		setIf('encryption', 'none');
		let sec = (cfg.tls === '1') ? (cfg.tls_reality === '1' ? 'reality' : 'tls') : 'none';
		setIf('security', sec);
		if (sec !== 'none') {
			setIf('sni', cfg.tls_sni);
			setIf('fp', cfg.tls_utls);
			if (Array.isArray(cfg.tls_alpn) && cfg.tls_alpn.length)
				setIf('alpn', cfg.tls_alpn.join(','));
			if (sec === 'reality') {
				setIf('pbk', cfg.tls_reality_public_key);
				setIf('sid', cfg.tls_reality_short_id);
			}
			setIf('flow', cfg.vless_flow);
		}
		let net = cfg.transport || 'tcp';
		setIf('type', net);
		if (net === 'ws') {
			setIf('host', cfg.ws_host);
			setIf('path', cfg.ws_path);
		} else if (net === 'grpc') {
			setIf('serviceName', cfg.grpc_servicename);
		} else if (net === 'httpupgrade') {
			setIf('host', cfg.httpupgrade_host);
			setIf('path', cfg.http_path);
		} else if (net === 'xhttp') {
			setIf('mode', cfg.xhttp_mode || 'auto');
			setIf('host', cfg.xhttp_host);
			setIf('path', cfg.xhttp_path);
			setIf('extra', cfg.xhttp_extra);
		}
		return `vless://${encodeURIComponent(cfg.uuid || '')}@${host}:${port}?${q.toString()}${frag}`;
	}
	case 'vmess': {
		let net = cfg.transport || 'tcp';
		let obj = {
			v: '2',
			ps: label,
			add: String(cfg.address),
			port: port,
			id: cfg.uuid || '',
			aid: '0',
			scy: cfg.vmess_encrypt || 'auto',
			net: net,
			type: (net === 'xhttp') ? (cfg.xhttp_mode || 'auto') : 'none',
			host: (net === 'ws') ? (cfg.ws_host || '') : ((net === 'httpupgrade') ? (cfg.httpupgrade_host || '') : ((net === 'xhttp') ? (cfg.xhttp_host || '') : '')),
			path: (net === 'ws') ? (cfg.ws_path || '') : ((net === 'grpc') ? (cfg.grpc_servicename || '') : ((net === 'httpupgrade') ? (cfg.http_path || '') : ((net === 'xhttp') ? (cfg.xhttp_path || '') : ''))),
			tls: (cfg.tls === '1') ? 'tls' : '',
			sni: cfg.tls_sni || '',
			alpn: Array.isArray(cfg.tls_alpn) ? cfg.tls_alpn.join(',') : '',
			fp: cfg.tls_utls || ''
		};
		return 'vmess://' + encodeBase64Utf8(JSON.stringify(obj));
	}
	case 'trojan': {
		let sec = (cfg.tls === '1') ? 'tls' : 'none';
		setIf('security', sec);
		if (sec === 'tls') {
			setIf('sni', cfg.tls_sni);
			setIf('fp', cfg.tls_utls);
			if (Array.isArray(cfg.tls_alpn) && cfg.tls_alpn.length)
				setIf('alpn', cfg.tls_alpn.join(','));
		}
		let net = cfg.transport || 'tcp';
		setIf('type', net);
		if (net === 'ws') {
			setIf('host', cfg.ws_host);
			setIf('path', cfg.ws_path);
		} else if (net === 'grpc') {
			setIf('serviceName', cfg.grpc_servicename);
		} else if (net === 'httpupgrade') {
			setIf('host', cfg.httpupgrade_host);
			setIf('path', cfg.http_path);
		} else if (net === 'xhttp') {
			setIf('mode', cfg.xhttp_mode || 'auto');
			setIf('host', cfg.xhttp_host);
			setIf('path', cfg.xhttp_path);
			setIf('extra', cfg.xhttp_extra);
		}
		return `trojan://${encodeURIComponent(cfg.password || '')}@${host}:${port}?${q.toString()}${frag}`;
	}
	case 'shadowsocks': {
		let auth = encodeBase64Utf8((cfg.shadowsocks_encrypt_method || 'aes-256-gcm') + ':' + (cfg.password || ''));
		return `ss://${auth}@${host}:${port}${frag}`;
	}
	case 'hysteria2': {
		setIf('sni', cfg.tls_sni);
		if (cfg.hysteria_obfs_type) {
			setIf('obfs', cfg.hysteria_obfs_type);
			setIf('obfs-password', cfg.hysteria_obfs_password);
		}
		if (Array.isArray(cfg.hysteria_hopping_port) && cfg.hysteria_hopping_port.length)
			setIf('mport', cfg.hysteria_hopping_port.map((p) => String(p).replace(/:/g, '-')).join(','));
		let qs = q.toString();
		return `hysteria2://${encodeURIComponent(cfg.password || '')}@${host}:${port}${qs ? ('?' + qs) : ''}${frag}`;
	}
	case 'socks': {
		let auth = cfg.username ? (encodeURIComponent(cfg.username) + (cfg.password ? (':' + encodeURIComponent(cfg.password)) : '') + '@') : '';
		return `socks5://${auth}${host}:${port}${frag}`;
	}
	case 'http': {
		let scheme = (cfg.tls === '1') ? 'https' : 'http';
		let auth = cfg.username ? (encodeURIComponent(cfg.username) + (cfg.password ? (':' + encodeURIComponent(cfg.password)) : '') + '@') : '';
		return `${scheme}://${auth}${host}:${port}${frag}`;
	}
	default:
		return null;
	}
}

function showQrModal(title, link) {
	let svgStr = xr_qr.renderSvg(link, 240);
	let qrBox = E('div', {
		'style': 'display:flex; justify-content:center; margin:10px 0 12px 0;'
	});
	if (svgStr) {
		let wrap = E('div', {
			'style': 'padding:8px; background:#ffffff; border-radius:8px; border:1px solid rgba(128,128,128,0.25); line-height:0;'
		});
		wrap.innerHTML = svgStr;
		qrBox.appendChild(wrap);
	} else {
		qrBox.appendChild(E('span', { 'class': 'xr-badge xr-badge-warn' }, _('Link is too long for QR code; please copy below.')));
	}

	let ta = E('textarea', {
		'readonly': '',
		'rows': 3,
		'class': 'cbi-input-textarea',
		'style': 'width:100%; font-family:monospace; font-size:12px; word-break:break-all;',
		'click': function() { this.select(); }
	}, link);

	let copyBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button cbi-button-action',
		'click': () => xr_ui.copyTextWithFallback(link, copyBtn)
	}, _('Copy Link'));

	ui.showModal(_('QR Code') + ' · ' + title, [
		qrBox,
		ta,
		E('div', { 'class': 'right', 'style': 'margin-top:12px; display:flex; gap:8px; justify-content:flex-end;' }, [
			copyBtn,
			E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, _('Close'))
		])
	]);
}

function renderNodeSettings(section, data, features, activeNodeId, proxyNodes) {
	let s = section, o;
	s.rowcolors = true;
	s.sortable = true;
	s.nodescriptions = true;
	s.modaltitle = L.bind(xr.loadModalTitle, this, _('Node'), _('Add a node'), data[0]);
	s.sectiontitle = L.bind(xr.loadDefaultLabel, this, data[0]);
	s.renderRowActions = function(section_id) {
		let tdEl = form.GridSection.prototype.renderRowActions.apply(this, arguments);
		let cfg = uci.get(data[0], section_id);
		if (tdEl && tdEl.firstElementChild && (!cfg || cfg.type !== 'chain')) {
			let qrBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-neutral',
				'title': _('QR Code / Share Link'),
				'click': (ev) => {
					ev.preventDefault();
					ev.stopPropagation();
					let cur = uci.get(data[0], section_id);
					let link = buildShareLink(cur);
					if (!link) {
						xr_ui.showToast(_('Share link / QR code is not supported for this node type.'), 'err');
						return;
					}
					showQrModal((cur && cur.label) || section_id, link);
				}
			}, _('QR'));
			tdEl.firstElementChild.insertBefore(qrBtn, tdEl.firstElementChild.firstChild);
		}
		return tdEl;
	};

	o = s.option(form.DummyValue, '_activate_node', _('Active Node'));
	o.modalonly = false;
	o.rawhtml = true;
	o.cfgvalue = function(section_id) {
		if (uci.get(data[0], section_id, 'subscription_missing') === '1') {
			return E('span', { 'class': 'xr-badge', 'style': 'color:#c46b15' },
				(activeNodeId === section_id ? _('Current') + ' / ' : '') + _('Removed from subscription'));
		}
		if (activeNodeId && activeNodeId === section_id) {
			return E('span', { 'class': 'xr-badge xr-badge-ok' }, '● ' + _('Current'));
		}
		let bal = uci.get('xroute', 'config', 'balancer_strategy') || 'disabled';
		let btnLabel = (bal !== 'disabled') ? _('Add & Switch') : _('Switch');
		let btn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-action xr-btn-compact',
			'click': (ev) => {
				ev.preventDefault();
				ev.stopPropagation();
				btn.disabled = true;
				xr_ui.callSetMainNode(section_id, '1').then((res) => {
					if (res && res.result) {
						xr_ui.showToast(res.apply_mode === 'stopped' ? _('Node saved. Service remains stopped.') : res.hot
							? _('Hot-switched active node (no restart)')
							: _('Active node switched and reloading'), 'ok');
						setTimeout(() => window.location.reload(), res.hot ? 350 : 900);
					} else {
						btn.disabled = false;
						xr_ui.showToast((res && res.error) || _('Failed to switch active node.'), 'err');
					}
				}).catch((err) => {
					btn.disabled = false;
					xr_ui.showToast(String(err), 'err');
				});
			}
		}, btnLabel);
		return btn;
	};

	o = s.option(form.Value, 'label', _('Label'));
	o.placeholder = _('Auto-generated for Chain nodes if left empty');
	o.rmempty = false;
	o.load = function(section_id) {
		let lbl = uci.get(data[0], section_id, 'label');
		return lbl || '';
	};
	o.validate = function(section_id, value) {
		if (!section_id)
			return true;
		let type = this.section.formvalue(section_id, 'type');
		if (type === 'chain' && !String(value || '').trim())
			return true;
		return xr.validateUniqueValue(data[0], 'node', 'label', section_id, value);
	};
	o.write = function(section_id, formvalue) {
		let val = String(formvalue || '').trim();
		let type = this.section.formvalue(section_id, 'type');
		if (!val && type === 'chain') {
			let entryId = this.section.formvalue(section_id, '_chain_entry');
			let exitId = this.section.formvalue(section_id, 'chain_exit_node');
			let e1 = (entryId && uci.get(data[0], entryId, 'label')) || entryId || '';
			let e2 = (exitId && uci.get(data[0], exitId, 'label')) || exitId || '';
			val = (e1 && e2) ? (e1 + ' → ' + e2) : section_id;
		}
		uci.set(data[0], section_id, 'label', val || section_id);
	};
	o.modalonly = true;

	o = s.option(form.ListValue, 'type', _('Type'));
	o.value('vless', _('VLESS'));
	o.value('vmess', _('VMess'));
	o.value('trojan', _('Trojan'));
	o.value('shadowsocks', _('Shadowsocks'));
	o.value('hysteria2', _('Hysteria2'));
	o.value('wireguard', _('WireGuard'));
	o.value('socks', _('Socks'));
	o.value('http', _('HTTP'));
	o.value('chain', _('Chain (Node-over-Node)'));
	o.rawhtml = true;
	o.textvalue = function(section_id) {
		let t = uci.get(data[0], section_id, 'type') || 'node';
		let short = (t === 'shadowsocks') ? 'SS' : ((t === 'hysteria2') ? 'HY2' : ((t === 'wireguard') ? 'WG' : t.toUpperCase()));
		return E('span', { 'class': 'xr-proto' + (t === 'chain' ? ' xr-proto-chain' : '') }, short);
	};
	o.rmempty = false;

	let hasDialerCycle = (startId, nextId) => {
		let cur = nextId, steps = 0;
		while (cur && steps < 32) {
			if (cur === startId)
				return true;
			cur = uci.get(data[0], cur, 'dialer_proxy') || '';
			steps++;
		}
		return false;
	};

	/* Chain (Node-over-Node) config start */
	o = s.option(form.ListValue, '_chain_entry', _('Entry Node (Hop 1)'),
		_('Upstream transit node (first hop). Traffic is relayed through this node to the Exit Node.'));
	o.depends('type', 'chain');
	o.load = function(section_id) {
		delete this.keylist;
		delete this.vallist;
		this.value('', _('-- Select entry node --'));
		uci.sections(data[0], 'node', (n) => {
			if (n['.name'] === section_id || n.subscription_missing === '1')
				return;
			this.value(n['.name'], proxyNodes[n['.name']] || n.label || n['.name']);
		});
		return uci.get(data[0], section_id, 'dialer_proxy') || '';
	};
	o.cfgvalue = function(section_id) {
		return uci.get(data[0], section_id, 'dialer_proxy') || '';
	};
	o.validate = function(section_id, value) {
		if (!section_id)
			return true;
		let type = this.section.formvalue(section_id, 'type');
		if (type !== 'chain')
			return true;
		if (!value)
			return _('Please select an entry node.');
		if (value === section_id || hasDialerCycle(section_id, value))
			return _('Circular chain dependency detected.');
		let exitId = this.section.formvalue(section_id, 'chain_exit_node');
		if (exitId && exitId === value)
			return _('Entry and exit nodes must be different.');
		return true;
	};
	o.write = function(section_id, formvalue) {
		if (this.section.formvalue(section_id, 'type') !== 'chain')
			return;
		if (formvalue)
			uci.set(data[0], section_id, 'dialer_proxy', formvalue);
		else
			uci.unset(data[0], section_id, 'dialer_proxy');
		uci.unset(data[0], section_id, 'address');
		uci.unset(data[0], section_id, 'port');
		uci.unset(data[0], section_id, 'tls');
		uci.unset(data[0], section_id, 'tls_fragment');
	};
	o.remove = function() {};
	o.modalonly = true;

	o = s.option(form.ListValue, 'chain_exit_node', _('Exit Node (Final Hop)'),
		_('Does not modify original subscription nodes (safe across subscription updates). To chain custom protocols such as WireGuard or local Tor SOCKS5, create them in Default Nodes first, then combine here.'));
	o.depends('type', 'chain');
	o.load = function(section_id) {
		delete this.keylist;
		delete this.vallist;
		this.value('', _('-- Select exit node --'));
		uci.sections(data[0], 'node', (n) => {
			if (n['.name'] === section_id || n.type === 'chain')
				return;
			this.value(n['.name'], proxyNodes[n['.name']] || n.label || n['.name']);
		});
		return this.super('load', section_id);
	};
	o.validate = function(section_id, value) {
		if (!section_id)
			return true;
		let type = this.section.formvalue(section_id, 'type');
		if (type !== 'chain')
			return true;
		if (!value)
			return _('Please select an exit node.');
		if (value === section_id)
			return _('Exit node cannot reference itself.');
		let entryId = this.section.formvalue(section_id, '_chain_entry');
		if (entryId && entryId === value)
			return _('Entry and exit nodes must be different.');
		return true;
	};
	o.write = function(section_id, formvalue) {
		if (this.section.formvalue(section_id, 'type') !== 'chain') {
			uci.unset(data[0], section_id, 'chain_exit_node');
			return;
		}
		if (formvalue)
			uci.set(data[0], section_id, 'chain_exit_node', formvalue);
		else
			uci.unset(data[0], section_id, 'chain_exit_node');
	};
	o.modalonly = true;
	/* Chain config end */

	o = s.option(form.Value, 'address', _('Address'));
	o.datatype = 'host';
	o.depends({ 'type': 'chain', '!reverse': true });
	o.textvalue = function(section_id) {
		let cfg = uci.get(data[0], section_id);
		if (cfg && cfg.type === 'chain') {
			let e1 = proxyNodes[cfg.dialer_proxy] || cfg.dialer_proxy || '?';
			let e2 = proxyNodes[cfg.chain_exit_node] || cfg.chain_exit_node || '?';
			return e1 + ' → ' + e2;
		}
		return (cfg && cfg.address) || '-';
	};
	o.validate = function(section_id, value) {
		if (!section_id)
			return true;
		if (this.section.formvalue(section_id, 'type') === 'chain')
			return true;
		if (!value)
			return _('Expecting: %s').format(_('non-empty value'));
		return true;
	};
	o.rmempty = true;

	o = s.option(form.Value, 'port', _('Port'));
	o.datatype = 'port';
	o.depends({ 'type': 'chain', '!reverse': true });
	o.textvalue = function(section_id) {
		let cfg = uci.get(data[0], section_id);
		if (cfg && cfg.type === 'chain')
			return '-';
		return (cfg && cfg.port) || '-';
	};
	o.validate = function(section_id, value) {
		if (!section_id)
			return true;
		if (this.section.formvalue(section_id, 'type') === 'chain')
			return true;
		if (!value)
			return _('Expecting: %s').format(_('non-empty value'));
		return true;
	};
	o.rmempty = true;

	o = s.option(form.Value, 'username', _('Username'));
	o.depends('type', 'http');
	o.depends('type', 'socks');
	o.modalonly = true;

	o = s.option(form.Value, 'password', _('Password'));
	o.password = true;
	o.depends('type', 'http');
	o.depends('type', 'hysteria2');
	o.depends('type', 'shadowsocks');
	o.depends('type', 'trojan');
	o.depends('type', 'socks');
	o.validate = function(section_id, value) {
		if (section_id) {
			let type = this.section.formvalue(section_id, 'type');
			let required_type = [ 'shadowsocks', 'trojan' ];

			if (required_type.includes(type)) {
				if (type === 'shadowsocks') {
					let encmode = this.section.formvalue(section_id, 'shadowsocks_encrypt_method');
					if (encmode === 'none')
						return true;
				}
				if (!value)
					return _('Expecting: %s').format(_('non-empty value'));
			}
		}

		return true;
	};
	o.modalonly = true;

	/* Hysteria2 config start */
	o = s.option(form.DynamicList, 'hysteria_hopping_port', _('Hopping port'));
	o.depends('type', 'hysteria2');
	o.validate = xr.validatePortRange;
	o.modalonly = true;

	o = s.option(form.Value, 'hysteria_hop_interval', _('Hop interval'),
		_('Port hopping interval in seconds.'));
	o.datatype = 'uinteger';
	o.placeholder = '30';
	o.depends({'type': 'hysteria2', 'hysteria_hopping_port': /[\s\S]/});
	o.modalonly = true;

	o = s.option(form.ListValue, 'hysteria_obfs_type', _('Obfuscate type'));
	o.value('', _('Disable'));
	o.value('salamander', _('Salamander'));
	o.depends('type', 'hysteria2');
	o.modalonly = true;

	o = s.option(form.Value, 'hysteria_obfs_password', _('Obfuscate password'));
	o.password = true;
	o.depends({'type': 'hysteria2', 'hysteria_obfs_type': /[\s\S]/});
	o.modalonly = true;

	o = s.option(form.Value, 'hysteria_down_mbps', _('Max download speed'),
		_('Max download speed in Mbps.'));
	o.datatype = 'uinteger';
	o.depends('type', 'hysteria2');
	o.modalonly = true;

	o = s.option(form.Value, 'hysteria_up_mbps', _('Max upload speed'),
		_('Max upload speed in Mbps.'));
	o.datatype = 'uinteger';
	o.depends('type', 'hysteria2');
	o.modalonly = true;
	/* Hysteria2 config end */

	/* Shadowsocks config start */
	o = s.option(form.ListValue, 'shadowsocks_encrypt_method', _('Encrypt method'));
	for (let i of xr.shadowsocks_encrypt_methods)
		o.value(i);
	o.default = 'aes-128-gcm';
	o.depends('type', 'shadowsocks');
	o.rmempty = false;
	o.modalonly = true;
	/* Shadowsocks config end */

	/* VMess / VLESS config start */
	o = s.option(form.Value, 'uuid', _('UUID'));
	o.password = true;
	o.depends('type', 'vless');
	o.depends('type', 'vmess');
	o.rmempty = false;
	o.modalonly = true;

	o = s.option(form.ListValue, 'vless_flow', _('Flow'));
	o.value('', _('none'));
	o.value('xtls-rprx-vision');
	o.value('xtls-rprx-vision-udp443');
	o.depends('type', 'vless');
	o.modalonly = true;

	o = s.option(form.ListValue, 'vmess_encrypt', _('Encrypt method'));
	o.value('auto');
	o.value('none');
	o.value('zero');
	o.value('aes-128-gcm');
	o.value('chacha20-poly1305');
	o.default = 'auto';
	o.depends('type', 'vmess');
	o.rmempty = false;
	o.modalonly = true;
	/* VMess / VLESS config end */

	/* Transport config start */
	o = s.option(form.ListValue, 'transport', _('Transport'));
	o.value('', _('RAW (TCP)'));
	o.value('xhttp', _('XHTTP'));
	o.value('ws', _('WebSocket'));
	o.value('grpc', _('gRPC'));
	o.value('httpupgrade', _('HTTPUpgrade'));
	o.depends('type', 'trojan');
	o.depends('type', 'vless');
	o.depends('type', 'vmess');
	o.modalonly = true;

	/* XHTTP config start */
	o = s.option(form.ListValue, 'xhttp_mode', _('XHTTP mode'));
	o.value('auto', _('auto'));
	o.value('packet-up', _('packet-up'));
	o.value('stream-up', _('stream-up'));
	o.value('stream-one', _('stream-one'));
	o.default = 'auto';
	o.depends('transport', 'xhttp');
	o.modalonly = true;

	o = s.option(form.Value, 'xhttp_host', _('Host'));
	o.depends('transport', 'xhttp');
	o.modalonly = true;

	o = s.option(form.Value, 'xhttp_path', _('Path'));
	o.placeholder = '/';
	o.depends('transport', 'xhttp');
	o.modalonly = true;

	o = s.option(form.TextValue, 'xhttp_extra', _('XHTTP extra JSON'),
		_('Optional XHTTP <code>extra</code> object in JSON format.'));
	o.rows = 3;
	o.monospace = true;
	o.depends('transport', 'xhttp');
	o.validate = function(section_id, value) {
		if (section_id && value) {
			try {
				JSON.parse(value);
			} catch (e) {
				return _('Expecting: %s').format(_('valid JSON'));
			}
		}
		return true;
	};
	o.modalonly = true;
	/* XHTTP config end */

	/* gRPC config start */
	o = s.option(form.Value, 'grpc_servicename', _('gRPC service name'));
	o.depends('transport', 'grpc');
	o.modalonly = true;

	o = s.option(form.Flag, 'grpc_permit_without_stream', _('gRPC permit without stream'),
		_('If enabled, the client transport sends keepalive pings even with no active connections.'));
	o.depends('transport', 'grpc');
	o.modalonly = true;
	/* gRPC config end */

	/* HTTPUpgrade config start */
	o = s.option(form.Value, 'httpupgrade_host', _('Host'));
	o.datatype = 'hostname';
	o.depends('transport', 'httpupgrade');
	o.modalonly = true;

	o = s.option(form.Value, 'http_path', _('Path'));
	o.depends('transport', 'httpupgrade');
	o.modalonly = true;

	o = s.option(form.Value, 'http_idle_timeout', _('Idle timeout'), _('In seconds.'));
	o.datatype = 'uinteger';
	o.depends('transport', 'grpc');
	o.modalonly = true;

	o = s.option(form.Value, 'http_ping_timeout', _('Ping timeout'), _('In seconds.'));
	o.datatype = 'uinteger';
	o.depends('transport', 'grpc');
	o.modalonly = true;
	/* HTTPUpgrade / gRPC timeouts end */

	/* WebSocket config start */
	o = s.option(form.Value, 'ws_host', _('Host'));
	o.depends('transport', 'ws');
	o.modalonly = true;

	o = s.option(form.Value, 'ws_path', _('Path'));
	o.depends('transport', 'ws');
	o.modalonly = true;

	o = s.option(form.Value, 'websocket_early_data', _('Early data'),
		_('Allowed payload size appended as <code>?ed=</code> in Xray.'));
	o.datatype = 'uinteger';
	o.value('2048');
	o.depends('transport', 'ws');
	o.modalonly = true;
	/* WebSocket config end */

	o = s.option(form.ListValue, 'packet_encoding', _('Packet encoding'));
	o.value('', _('none'));
	o.value('xudp', _('Xudp (Xray-core)'));
	o.depends('type', 'vless');
	o.depends('type', 'vmess');
	o.modalonly = true;
	/* Transport config end */

	/* Wireguard config start */
	o = s.option(form.DynamicList, 'wireguard_local_address', _('Local address'),
		_('List of IP (v4 or v6) addresses prefixes to be assigned to the interface.'));
	o.datatype = 'cidr';
	o.depends('type', 'wireguard');
	o.rmempty = false;
	o.modalonly = true;

	o = s.option(form.Value, 'wireguard_private_key', _('Private key'),
		_('WireGuard requires base64-encoded private keys.'));
	o.password = true;
	o.depends('type', 'wireguard');
	o.validate = L.bind(xr.validateBase64Key, this, 44);
	o.rmempty = false;
	o.modalonly = true;

	o = s.option(form.Value, 'wireguard_peer_public_key', _('Peer public key'),
		_('WireGuard peer public key.'));
	o.depends('type', 'wireguard');
	o.validate = L.bind(xr.validateBase64Key, this, 44);
	o.rmempty = false;
	o.modalonly = true;

	o = s.option(form.Value, 'wireguard_pre_shared_key', _('Pre-shared key'),
		_('WireGuard pre-shared key.'));
	o.password = true;
	o.depends('type', 'wireguard');
	o.validate = L.bind(xr.validateBase64Key, this, 44);
	o.modalonly = true;

	o = s.option(form.DynamicList, 'wireguard_reserved', _('Reserved field bytes'));
	o.datatype = 'integer';
	o.depends('type', 'wireguard');
	o.modalonly = true;

	o = s.option(form.Value, 'wireguard_mtu', _('MTU'));
	o.datatype = 'range(0,9000)';
	o.placeholder = '1420';
	o.depends('type', 'wireguard');
	o.modalonly = true;

	o = s.option(form.Value, 'wireguard_persistent_keepalive_interval', _('Persistent keepalive interval'),
		_('In seconds. Disabled by default.'));
	o.datatype = 'uinteger';
	o.depends('type', 'wireguard');
	o.modalonly = true;
	/* Wireguard config end */

	/* Mux config start */
	o = s.option(form.Flag, 'multiplex', _('Multiplex'));
	o.depends('type', 'shadowsocks');
	o.depends('type', 'trojan');
	o.depends('type', 'vless');
	o.depends('type', 'vmess');
	o.modalonly = true;

	o = s.option(form.Value, 'multiplex_max_streams', _('Mux concurrency'),
		_('Xray mux concurrency (default: 8).'));
	o.datatype = 'uinteger';
	o.placeholder = '8';
	o.depends('multiplex', '1');
	o.modalonly = true;
	/* Mux config end */

	/* TLS config start */
	o = s.option(form.Flag, 'tls', _('TLS'));
	o.depends('type', 'http');
	o.depends('type', 'hysteria2');
	o.depends('type', 'trojan');
	o.depends('type', 'vless');
	o.depends('type', 'vmess');
	o.validate = function(section_id, _value) {
		if (section_id) {
			let typeOpt = this.map.lookupOption('type', section_id);
			let type = typeOpt && typeOpt[0] ? typeOpt[0].formvalue(section_id) : '';
			let tlsWrap = this.map.findElement('id', 'cbid.xroute.%s.tls'.format(section_id));
			let tls = tlsWrap && tlsWrap.firstElementChild;

			if (tls) {
				if (['hysteria2'].includes(type)) {
					tls.checked = true;
					tls.disabled = true;
				} else {
					tls.disabled = null;
				}
			}
		}

		return true;
	};
	o.modalonly = true;

	o = s.option(form.Value, 'tls_sni', _('TLS SNI'),
		_('Used to verify the hostname on the returned certificates.'));
	o.depends('tls', '1');
	o.modalonly = true;

	o = s.option(form.DynamicList, 'tls_alpn', _('TLS ALPN'),
		_('List of supported application level protocols, in order of preference.'));
	o.depends('tls', '1');
	o.modalonly = true;

	o = s.option(form.Value, 'tls_cert_sha256', _('Pinned Peer Cert SHA256'),
		_('Replaces removed allowInsecure in Xray 26.x for self-signed server certificates.'));
	o.depends('tls', '1');
	o.modalonly = true;

	o = s.option(form.Value, 'tls_verify_name', _('Verify Peer Cert By Name'),
		_('Alternative domain name to verify the server certificate against.'));
	o.depends('tls', '1');
	o.modalonly = true;

	o = s.option(form.ListValue, 'tls_min_version', _('Minimum TLS version'),
		_('The minimum TLS version that is acceptable.'));
	o.value('', _('default'));
	for (let i of xr.tls_versions)
		o.value(i);
	o.depends('tls', '1');
	o.modalonly = true;

	o = s.option(form.ListValue, 'tls_max_version', _('Maximum TLS version'),
		_('The maximum TLS version that is acceptable.'));
	o.value('', _('default'));
	for (let i of xr.tls_versions)
		o.value(i);
	o.depends('tls', '1');
	o.modalonly = true;

	o = s.option(xr.CBIStaticList, 'tls_cipher_suites', _('Cipher suites'),
		_('The elliptic curves that will be used in an ECDHE handshake, in preference order. If empty, the default will be used.'));
	for (let i of xr.tls_cipher_suites)
		o.value(i);
	o.depends('tls', '1');
	o.optional = true;
	o.modalonly = true;

	o = s.option(form.Flag, 'tls_ech', _('Enable ECH'),
		_('ECH (Encrypted Client Hello) is a TLS extension that allows a client to encrypt the first part of its ClientHello message.'));
	o.depends('tls', '1');
	o.modalonly = true;

	o = s.option(form.Value, 'tls_ech_config', _('ECH config list'),
		_('Xray ECH configuration string (<code>echConfigList</code>).'));
	o.depends('tls_ech', '1');
	o.modalonly = true;

	o = s.option(form.ListValue, 'tls_utls', _('uTLS fingerprint'),
		_('uTLS provides ClientHello fingerprinting resistance (required for REALITY).'));
	o.value('', _('Disable'));
	o.value('chrome');
	o.value('firefox');
	o.value('safari');
	o.value('ios');
	o.value('android');
	o.value('edge');
	o.value('360');
	o.value('qq');
	o.value('random');
	o.value('randomized');
	o.depends({'tls': '1', 'type': /^((?!hysteria2$|chain$).)+$/});
	o.validate = function(section_id, value) {
		if (section_id) {
			let realityWrap = this.map.findElement('id', 'cbid.xroute.%s.tls_reality'.format(section_id));
			let tls_reality = realityWrap && realityWrap.firstElementChild;
			if (tls_reality && tls_reality.checked && !value)
				return _('Expecting: %s').format(_('non-empty value'));

			let flowOpt = this.map.lookupOption('vless_flow', section_id);
			let vless_flow = flowOpt && flowOpt[0] ? flowOpt[0].formvalue(section_id) : '';
			if (((tls_reality && tls_reality.checked) || vless_flow) && ['360', 'android'].includes(value))
				return _('Unsupported fingerprint!');
		}

		return true;
	};
	o.modalonly = true;

	o = s.option(form.Flag, 'tls_reality', _('REALITY'));
	o.depends({'tls': '1', 'type': 'vless'});
	o.modalonly = true;

	o = s.option(form.Value, 'tls_reality_public_key', _('REALITY public key'));
	o.password = true;
	o.depends('tls_reality', '1');
	o.rmempty = false;
	o.modalonly = true;

	o = s.option(form.Value, 'tls_reality_short_id', _('REALITY short ID'));
	o.password = true;
	o.depends('tls_reality', '1');
	o.modalonly = true;
	/* TLS config end */

	/* Extra settings start */
	o = s.option(form.Flag, 'tcp_fast_open', _('TCP fast open'));
	o.depends({ 'type': 'chain', '!reverse': true });
	o.modalonly = true;

	o = s.option(form.Flag, 'tcp_multi_path', _('MultiPath TCP'));
	o.depends({ 'type': 'chain', '!reverse': true });
	o.modalonly = true;

	o = s.option(form.Flag, 'udp_over_tcp', _('UDP over TCP'),
		_('Enable the SUoT protocol for Shadowsocks. Conflict with multiplex.'));
	o.depends({'type': 'shadowsocks', 'multiplex': '0'});
	o.modalonly = true;

	o = s.option(form.ListValue, 'udp_over_tcp_version', _('SUoT version'));
	o.value('1', _('v1'));
	o.value('2', _('v2'));
	o.default = '2';
	o.depends('udp_over_tcp', '1');
	o.modalonly = true;

	o = s.option(form.ListValue, 'dialer_proxy', _('Chain Proxy (Dialer Proxy)'),
		_('Optional upstream transit node for multi-hop chaining. Cycles are automatically rejected.'));
	o.depends({ 'type': 'chain', '!reverse': true });
	o.load = function(section_id) {
		delete this.keylist;
		delete this.vallist;
		this.value('', _('None (Direct to WAN)'));
		uci.sections(data[0], 'node', (n) => {
			if (n['.name'] === section_id || n.subscription_missing === '1')
				return;
			let lbl = n.label || ((n.address || '') + ':' + (n.port || ''));
			this.value(n['.name'], String.format('[%s] %s', n.type || 'node', lbl));
		});
		return this.super('load', section_id);
	};
	o.validate = function(section_id, value) {
		if (!section_id || !value)
			return true;
		if (this.section.formvalue(section_id, 'type') === 'chain')
			return true;
		if (value === section_id || hasDialerCycle(section_id, value))
			return _('Circular chain dependency detected.');
		return true;
	};
	o.write = function(section_id, formvalue) {
		if (this.section.formvalue(section_id, 'type') === 'chain')
			return;
		if (formvalue)
			uci.set(data[0], section_id, 'dialer_proxy', formvalue);
		else
			uci.unset(data[0], section_id, 'dialer_proxy');
	};
	o.remove = function(section_id) {
		if (this.section.formvalue(section_id, 'type') === 'chain')
			return;
		uci.unset(data[0], section_id, 'dialer_proxy');
	};
	o.modalonly = true;

	o = s.option(form.Flag, 'tls_fragment', _('TLS Fragment (Anti-DPI)'),
		_('Split TLS ClientHello packets via a companion freedom outbound to bypass DPI. Applies only to direct entry nodes.'));
	o.depends({ 'dialer_proxy': '', 'type': /^((?!chain$).)+$/ });
	o.modalonly = true;

	o = s.option(form.Value, 'tls_fragment_packets', _('Fragment packets'));
	o.value('tlshello', 'tlshello');
	o.value('1-3', '1-3');
	o.placeholder = 'tlshello';
	o.depends('tls_fragment', '1');
	o.modalonly = true;

	o = s.option(form.Value, 'tls_fragment_length', _('Fragment length'));
	o.placeholder = '100-200';
	o.depends('tls_fragment', '1');
	o.modalonly = true;

	o = s.option(form.Value, 'tls_fragment_interval', _('Fragment interval (ms)'));
	o.placeholder = '10-20';
	o.depends('tls_fragment', '1');
	o.modalonly = true;
	/* Extra settings end */

	return s;
}

function softwareUpdates(call, draw, notify, alive, zh) {
  var versions = {}, busy = false, job = null, misses = 0;
  var stages = zh ? {
    metadata: '获取发布信息', version: '版本核对', verify: '校验文件', download: '下载中',
    platform: '架构或解压工具', space: '可用空间或内存', config: '配置校验', install: '安装中',
    gl: 'GL 界面安装', reload: '内核重载', timeout: '等待超时'
  } : {
    metadata: 'Release info', version: 'Version check', verify: 'Verifying', download: 'Downloading',
    platform: 'Platform or unzip', space: 'Storage or RAM', config: 'Config check', install: 'Installing',
    gl: 'GL UI install', reload: 'Reloading', timeout: 'Timeout'
  };
  function render() {
    var rows = ['plugin', 'xray'].map(function (id) {
      var v = versions[id] || {}, active = job && job.component === id;
      var name = id === 'plugin' ? (zh ? '插件' : 'XRoute') : (zh ? 'Xray 内核' : 'Xray');
      var action = v.status === 'update' ? (zh ? '更新' : 'Update') :
        v.status === 'current' ? (zh ? '最新' : 'Current') :
        v.status === 'ahead' ? (zh ? '较新' : 'Newer') :
        v.status === 'stale' ? (zh ? '缓存 · 重查' : 'Cached · Retry') :
        v.status === 'unknown' ? (zh ? '本地版本未知' : 'Unknown') : (zh ? '重新查询' : 'Retry');
      return { id: id, name: name, version: v.installed || '—',
        latest: (v.status === 'update' || (v.status === 'stale' && v.installed !== v.latest)) ? v.latest : '', disabled: busy || !!job,
        label: active ? stages[job.stage] || '…' : busy ? '…' : action };
    });
    draw(rows);
  }
  function check(force) {
    busy = true;
    render();
    call('check_updates', { refresh: force ? '1' : '0' }).then(function (data) {
      if (!data || (!data.plugin && !data.xray)) throw Error();
      versions = data;
    }).catch(function () { notify(zh ? '版本查询失败，请重新查询' : 'Version check failed', true); }).then(function () { busy = false; render(); });
  }
  function poll() {
    if (!alive()) return;
    call('software_status').then(function (data) {
      if (!data || !data.state || (job && data.state === 'idle')) throw Error();
      misses = 0;
      if (data.state === 'busy') {
        job = data;
        busy = false;
        render();
        setTimeout(poll, 1800);
        return;
      }
      if (job) {
        if (data.state === 'done') notify(zh ? '更新完成' : 'Update installed', false);
        else notify(data.stage === 'config'
          ? (zh ? '新内核未通过配置校验，已保留原内核' : 'Config check failed. Existing core retained.')
          : (zh ? '更新失败 · ' : 'Update failed · ') + (stages[data.stage] || data.stage), true);
      }
      job = null;
      check();
    }).catch(function () {
      if (job && ++misses < 20) { setTimeout(poll, 2000); return; }
      if (job) notify(zh ? '无法确认更新结果，请刷新页面' : 'Cannot confirm update. Refresh the page.', true);
      job = null;
      check();
    });
  }
  busy = true;
  render();
  setTimeout(poll, 100);
  return function (id) {
    if (busy || job) return;
    var v = versions[id];
    if (!v || v.status !== 'update') return check(true);
    job = { component: id, stage: 'metadata' };
    render();
    call('install_update', { component: id, version: v.latest }).then(function (r) {
      if (!r || !r.ok) throw Error();
      setTimeout(poll, 800);
    }).catch(function () {
      job = null;
      notify(zh ? '无法启动更新，请检查后台任务' : 'Could not start update. Check background jobs.', true);
      poll();
    });
  };
}

function buildDashboard(ucidata, features, proxyNodes, modeStatus, onLocateActiveNode) {
	let rawPool = uci.get(ucidata, 'config', 'proxy_nodes');
	let nodePool = Array.isArray(rawPool)
		? rawPool.filter((n) => proxyNodes[n])
		: (rawPool && proxyNodes[rawPool] ? [rawPool] : []);
	let pmNodeId = nodePool[0] || uci.get(ucidata, 'config', 'main_node') || uci.get(ucidata, 'preset_main', 'node') || '';
	if (!pmNodeId) {
		uci.sections(ucidata, 'routing_node', (rn) => {
			if (!pmNodeId && rn.enabled === '1' && rn.node)
				pmNodeId = rn.node;
		});
	}
	if (!nodePool.length && pmNodeId && proxyNodes[pmNodeId])
		nodePool = [pmNodeId];

	let cfgEnabled = (uci.get(ucidata, 'config', 'enabled') === '1');
	let balStrategy = uci.get(ucidata, 'config', 'balancer_strategy') || 'disabled';
	let isBalActive = (balStrategy !== 'disabled');

	let activeFullLbl = proxyNodes[pmNodeId] || (pmNodeId === 'urltest' ? _('URLTest') : '') || _('None');
	if (nodePool.length > 1 && isBalActive) {
		activeFullLbl += String.format(' (+%d)', nodePool.length - 1);
	}

	/* === Card 1 (Left): Unified Proxy Control Center === */
	let statusTxtEl = E('span', {}, _('Collecting data...'));
	let statusWrapEl = E('span', {
		'style': 'display:inline-flex; align-items:center; gap:5px; font-size:13px; font-weight:600; white-space:nowrap;'
	}, [ statusTxtEl ]);
	let metaEl = E('span', {
		'style': 'font-size:11.5px; opacity:0.7; white-space:nowrap; overflow:hidden; text-overflow:ellipsis;'
	}, features.version ? ('v' + features.version) : '');

	let actionBtns = [];
	let toggleBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button xr-btn-compact ' + (cfgEnabled ? 'cbi-button-negative' : 'cbi-button-positive'),
		'click': () => {
			let act = cfgEnabled ? 'stop' : 'start';
			actionBtns.forEach((b) => { b.disabled = true; });
			xr_ui.callServiceAction(act).then((res) => {
				if (res && res.result === false) {
					xr_ui.showToast(res.error || _('Action failed'), 'err');
					actionBtns.forEach((b) => { b.disabled = false; });
					return;
				}
				cfgEnabled = (act !== 'stop');
				toggleBtn.className = 'btn cbi-button xr-btn-compact ' + (cfgEnabled ? 'cbi-button-negative' : 'cbi-button-positive');
				toggleBtn.textContent = cfgEnabled ? _('Stop') : _('Start');
				xr_ui.showToast(cfgEnabled ? _('Starting XRoute...') : _('Stopping XRoute...'), 'ok');
				setTimeout(() => { actionBtns.forEach((b) => { b.disabled = false; }); }, 1800);
			}).catch(() => {
				actionBtns.forEach((b) => { b.disabled = false; });
				xr_ui.showToast(_('Action failed'), 'err');
			});
		}
	}, cfgEnabled ? _('Stop') : _('Start'));
	actionBtns.push(toggleBtn);

	let reloadBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button cbi-button-neutral xr-btn-compact',
		'click': () => {
			actionBtns.forEach((b) => { b.disabled = true; });
			xr_ui.callServiceAction('reload').then((res) => {
				if (res && res.result === false)
					xr_ui.showToast(res.error || _('Action failed'), 'err');
				else
					xr_ui.showToast(_('Reloading XRoute...'), 'ok');
				setTimeout(() => { actionBtns.forEach((b) => { b.disabled = false; }); }, 1800);
			}).catch(() => {
				actionBtns.forEach((b) => { b.disabled = false; });
			});
		}
	}, _('Reload'));
	actionBtns.push(reloadBtn);

	let flushBtn = null;
	if (features.xr_has_conntrack) {
		flushBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-neutral xr-btn-compact',
			'title': _('Flush kernel conntrack table so existing connections immediately follow updated rules'),
			'click': () => {
				flushBtn.disabled = true;
				xr_ui.callConntrackFlush().then((res) => {
					xr_ui.showToast((res && res.result)
						? _('Conntrack table flushed.')
						: _('Failed to flush conntrack: %s').format((res && res.error) || 'unknown'), (res && res.result) ? 'ok' : 'err');
					setTimeout(() => { flushBtn.disabled = false; }, 1200);
				}).catch(() => {
					flushBtn.disabled = false;
				});
			}
		}, _('Flush CT'));
	}

	let lowMemHint = (features.mem_total_mb && features.mem_total_mb <= 128)
		? E('div', { 'style': 'font-size:11.5px; color:#b45309;' },
			_('Low RAM (%d MB): GOMEMLIMIT is automatically configured (48MiB) to prevent OOM.').format(features.mem_total_mb))
		: null;

	/* Left Card Row 1: Mode segmented toggle + Region + Apply */
	let st = modeStatus || {};
	let effMode = st.effective_mode || ((uci.get(ucidata, 'config', 'routing_mode') === 'global') ? 'global' : 'proxy');
	let isForcedGlobal = !!st.forced_global;
	let isGlobal = (effMode === 'global');
	let selMode = effMode;

	let presetLabels = xr_ui.getPresetLabels();
	let regionKeys = Object.keys(presetLabels).filter((k) => k !== 'global');
	let savedPreset = xr_ui.normalizePresetKey(uci.get(ucidata, 'config', 'routing_preset') || '');
	let selRegion = regionKeys.includes(savedPreset) ? savedPreset : 'china';

	let btnModeProxy = E('button', Object.assign({
		'type': 'button',
		'class': 'xr-seg-btn' + (selMode !== 'global' ? ' active' : '')
	}, isForcedGlobal ? { 'disabled': '' } : {}), _('Proxy Mode'));

	let btnModeGlobal = E('button', {
		'type': 'button',
		'class': 'xr-seg-btn' + (selMode === 'global' ? ' active' : '')
	}, _('Global Mode'));

	let regionSelect = E('select', {
		'class': 'cbi-input-select',
		'aria-label': _('Region'),
		'style': 'width:152px; min-width:130px; height:28px; padding:0 6px; font-size:12px;'
	}, regionKeys.map((key) =>
		E('option', Object.assign({ 'value': key }, (selRegion === key) ? { 'selected': '' } : {}), presetLabels[key])
	));
	let regionHintEl = E('span', {
		'style': 'width:152px; font-size:12px; opacity:0.75; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; display:none;'
	}, '');
	let regionSlotEl = E('div', { 'style': 'display:flex; align-items:center;' }, [ regionSelect, regionHintEl ]);

	let modeApplyBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button cbi-button-neutral xr-btn-compact',
		'style': 'min-width:54px; flex-shrink:0;'
	}, _('Apply'));

	let installedGeo = null;
	let regionWarning = E('div', { 'role': 'alert', 'style': 'display:none; font-size:12px; color:#b45309; overflow-wrap:anywhere;' });
	let syncModeUi = () => {
		let modeDirty = ((selMode === 'global') !== isGlobal);
		let regionDirty = (!isGlobal && selMode !== 'global' && selRegion !== savedPreset);
		btnModeProxy.className = 'xr-seg-btn' + (selMode !== 'global' ? ' active' : '');
		btnModeGlobal.className = 'xr-seg-btn' + (selMode === 'global' ? ' active' : '');
		if (isForcedGlobal) {
			regionSelect.style.display = 'none';
			regionHintEl.style.display = '';
			regionHintEl.style.color = '#b45309';
			regionHintEl.textContent = _('Update GeoData');
		} else if (selMode === 'global') {
			regionSelect.style.display = 'none';
			regionHintEl.style.display = '';
			regionHintEl.style.color = '';
			regionHintEl.textContent = modeDirty ? _('Click Apply') : _('Global Mode');
		} else {
			regionSelect.style.display = '';
			regionHintEl.style.display = 'none';
		}
		let missing = selMode === 'global' && !isForcedGlobal ? [] :
			xr_ui.missingRegionTags(selRegion, installedGeo);
		let presetOnly = (!modeDirty || selRegion !== savedPreset) && selMode !== 'global' && !missing.length;
		if (presetOnly) missing = xr_ui.missingRegionTags(selRegion, installedGeo, true);
		regionWarning.style.display = missing.length ? '' : 'none';
		regionWarning.textContent = /^zh/i.test(document.documentElement.lang || L.env.lang || '')
			? (presetOnly ? '加载预设将缺少 ' : '缺少 ') + missing.join('、') + '，请在「基础分流设置」切换 GeoData 数据源。'
			: (presetOnly ? _('Loading this preset requires %s. Switch GeoData source in Basic Routing Settings.') :
				_('Missing %s. Switch GeoData source in Basic Routing Settings.')).format(missing.join(', '));
		modeApplyBtn.disabled = (isForcedGlobal && !modeDirty) || (missing.length > 0 && selMode !== 'global');
		modeApplyBtn.className = 'btn cbi-button xr-btn-compact ' + ((modeDirty || regionDirty) ? 'cbi-button-action' : 'cbi-button-neutral');
	};

	btnModeProxy.addEventListener('click', () => {
		if (isForcedGlobal) return;
		selMode = 'proxy';
		syncModeUi();
	});
	btnModeGlobal.addEventListener('click', () => {
		selMode = 'global';
		syncModeUi();
	});
	regionSelect.addEventListener('change', () => {
		selRegion = regionSelect.value;
		syncModeUi();
	});
	modeApplyBtn.addEventListener('click', () => {
		let modeDirty = ((selMode === 'global') !== isGlobal);
		if (modeDirty && selMode === 'proxy' && selRegion !== savedPreset) {
			xr_ui.openPresetModal(selRegion, proxyNodes);
			return;
		}
		if (modeDirty) {
			modeApplyBtn.disabled = true;
			xr_ui.callSetMode(selMode).then((res) => {
				if (!res || !res.result) {
					modeApplyBtn.disabled = false;
					xr_ui.showToast((res && res.error) || _('Failed to switch mode.'), 'err');
					return;
				}
				xr_ui.showToast(_('Running mode switched'), 'ok');
				setTimeout(() => window.location.reload(), 700);
			}).catch((err) => {
				modeApplyBtn.disabled = false;
				xr_ui.showToast(String(err), 'err');
			});
		} else if (!isForcedGlobal && selMode !== 'global') {
			xr_ui.openPresetModal(selRegion, proxyNodes);
		}
	});
	syncModeUi();

	/* Left Card Row 2: Active Node + Balancer + Apply */
	let selBalancer = balStrategy;
	let balSelect = E('select', {
		'class': 'cbi-input-select',
		'aria-label': _('Balancer'),
		'style': 'width:152px; min-width:130px; height:28px; padding:0 6px; font-size:12px;'
	}, [
		['disabled', _('Disabled (Primary node only)')],
		['leastPing', _('Least Ping (Auto fastest)')],
		['roundRobin', _('Round Robin')],
		['random', _('Random')]
	].map(([v, lbl]) => E('option', Object.assign({ 'value': v }, (selBalancer === v) ? { 'selected': '' } : {}), lbl)));

	let balApplyBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button cbi-button-neutral xr-btn-compact',
		'style': 'min-width:54px; flex-shrink:0;'
	}, _('Apply'));

	let syncBalUi = () => {
		let balDirty = (selBalancer !== balStrategy);
		balApplyBtn.className = 'btn cbi-button xr-btn-compact ' + (balDirty ? 'cbi-button-action' : 'cbi-button-neutral');
	};
	balSelect.addEventListener('change', () => {
		selBalancer = balSelect.value;
		syncBalUi();
	});
	balApplyBtn.addEventListener('click', () => {
		balApplyBtn.disabled = true;
		uci.set('xroute', 'config', 'balancer_strategy', selBalancer);
		xr_ui.commitAndReloadIfRunning().then(() => {
			xr_ui.showToast(_('Load balancing saved and reloading'), 'ok');
			setTimeout(() => window.location.reload(), 650);
		}).catch((err) => {
			balApplyBtn.disabled = false;
			xr_ui.showToast(String(err), 'err');
		});
	});
	syncBalUi();

	let canLocateNode = !!pmNodeId && typeof onLocateActiveNode === 'function';
	let activeNodeClickWrap = E(canLocateNode ? 'button' : 'div', {
		'class': 'xr-row xr-dashboard-node',
		'type': canLocateNode ? 'button' : null,
		'style': 'flex:1; min-width:0; gap:6px; flex-wrap:nowrap;' + (canLocateNode ? ' cursor:pointer;' : ''),
		'title': activeFullLbl + (pmNodeId ? (' (' + _('click to locate') + ')') : ''),
		'click': () => {
			if (canLocateNode)
				onLocateActiveNode(pmNodeId);
		}
	}, [
		E('span', { 'class': 'xr-dashboard-label' }, _('Active Node')),
		xr_ui.nodeLabel(activeFullLbl)
	]);

	let leftCard = E('div', { 'class': 'xr-card' }, [
		E('div', { 'class': 'xr-card-head' }, [
			E('div', { 'class': 'xr-row', 'style': 'gap:7px; min-width:0; flex-wrap:nowrap;' }, [
				statusWrapEl,
				metaEl
			]),
			E('div', { 'class': 'xr-row', 'style': 'gap:5px; flex-shrink:0; flex-wrap:nowrap;' }, [
				toggleBtn,
				reloadBtn,
				flushBtn
			].filter(Boolean))
		]),
		lowMemHint,
		E('div', { 'class': 'xr-rowbox', 'style': 'min-height:38px;' }, [
			E('div', { 'class': 'xr-seg' }, [ btnModeProxy, btnModeGlobal ]),
			E('div', { 'class': 'xr-row', 'style': 'gap:6px; flex-wrap:nowrap; flex-shrink:0;' }, [
				E('span', { 'class': 'xr-dashboard-label xr-dashboard-align' }, _('Region')),
				regionSlotEl,
				modeApplyBtn
			])
		]),
		regionWarning,
		E('div', { 'class': 'xr-rowbox', 'style': 'flex:1; min-height:44px;' }, [
			activeNodeClickWrap,
			E('div', { 'class': 'xr-row', 'style': 'gap:6px; flex-wrap:nowrap; flex-shrink:0;' }, [
				E('span', { 'class': 'xr-dashboard-label xr-dashboard-align' }, _('Balancer')),
				balSelect,
				balApplyBtn
			])
		])
	].filter(Boolean));

	/* === Card 2 (Right): GeoData & Connectivity === */
	let fallbackGeoSrc = uci.get(ucidata, 'config', 'geodata_source') || 'xtls';
	let geoSources = {
		geoip: uci.get(ucidata, 'config', 'geoip_source') || fallbackGeoSrc,
		geosite: uci.get(ucidata, 'config', 'geosite_source') || fallbackGeoSrc
	};
	let geoWarnEl = E('div', { 'class': 'alert-message warning', 'style': 'display:none; margin-bottom:12px; font-size:12.5px;' }, '');
	let checkGeoUnsupported = (showToastOnWarn) => {
		L.resolveDefault(xr_ui.callGeoDataTags(), null).then((gt) => {
			if (gt && gt.catalog)
				xr_ui.applyGeoCatalog(gt.catalog);
			if (gt) installedGeo = gt;
			syncModeUi();
			let list = (gt && Array.isArray(gt.unsupported)) ? gt.unsupported : [];
			if (list.length) {
				let summary = list.map((u) => `${xr_ui.translateRuleLabel(u.rule_label || u.label)} [${u.kind}:${u.tag}]`).join(', ');
				let msg = _('Current GeoData does not support the following active tags: %s. Edit your routing rules or switch GeoData source in Routing Settings.').format(summary);
				let cleanBtn;
				cleanBtn = E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-action xr-btn-compact',
					'style': 'flex-shrink:0;',
					'click': () => {
						cleanBtn.disabled = true;
						cleanBtn.textContent = '...';
						xr_ui.callCleanUnsupportedGeoTags().then((r) => {
							if (r && r.ok) {
								xr_ui.showToast(_('Removed %d unsupported tag(s)').format(r.removed || 0) + xr_ui.applyModeHint(r.apply_mode), 'ok');
								checkGeoUnsupported(false);
							} else {
								cleanBtn.disabled = false;
								cleanBtn.textContent = _('Remove Unsupported Tags');
								xr_ui.showToast((r && r.error) || _('Failed to clean unsupported tags'), 'err');
							}
						}).catch((err) => {
							cleanBtn.disabled = false;
							cleanBtn.textContent = _('Remove Unsupported Tags');
							xr_ui.showToast(String(err), 'err');
						});
					}
				}, _('Remove Unsupported Tags'));
				dom.content(geoWarnEl, [
					E('div', { 'style': 'display:flex; align-items:center; justify-content:space-between; gap:10px; flex-wrap:wrap;' }, [
						E('span', { 'style': 'flex:1; min-width:200px;' }, msg),
						cleanBtn
					])
				]);
				geoWarnEl.style.display = '';
				if (showToastOnWarn)
					xr_ui.showToast(msg, 'err');
			} else {
				dom.content(geoWarnEl, []);
				geoWarnEl.style.display = 'none';
			}
		});
	};
	checkGeoUnsupported(false);

	let resTypes = [
		{ id: 'geoip', label: 'GeoIP' },
		{ id: 'geosite', label: 'GeoSite' }
	];
	let resTiles = resTypes.map((rt) => {
		let verEl = E('span', { 'style': 'font-size:12px; font-weight:600; font-variant-numeric:tabular-nums; opacity:0.7;' }, '...');
		let srcEl = E('span', { 'style': 'font-size:11px; opacity:0.65; white-space:nowrap;' }, '');
		let updBtn;
		let updating = false;
		let cfgSrc = geoSources[rt.id] || 'xtls';

		let applyVerInfo = (res) => {
			if (res && res.version) {
				verEl.style.color = '#059669';
				verEl.style.opacity = '1';
				verEl.textContent = xr_ui.formatVersionDate(res.version);
				verEl.title = res.version + (res.source ? (' (' + res.source + ')') : '');
				srcEl.textContent = '[' + xr_ui.getGeoSourceShortLabel(res.source || cfgSrc) + ']';
				srcEl.style.color = (res.source && res.source !== cfgSrc) ? '#b45309' : '';
			} else {
				verEl.style.color = '#dc2626';
				verEl.style.opacity = '1';
				verEl.textContent = _('not found');
				verEl.title = '';
				srcEl.textContent = '';
			}
		};
		let refreshVer = () => L.resolveDefault(xr_ui.callResVersion(rt.id), {}).then((res) => {
			applyVerInfo(res);
			return res;
		});
		refreshVer();

		let finishRes = (info) => {
			updating = false;
			updBtn.disabled = false;
			updBtn.textContent = _('Update');
			if (info && info.auto_region) {
				xr_ui.showToast(_('GeoData ready — automatically switched to region: %s').format(presetLabels[info.auto_region] || info.auto_region), 'ok');
				setTimeout(() => window.location.reload(), 1200);
			} else if (info && info.update_state === 'done') {
				xr_ui.showToast(rt.label + ' ' + _('updated'), 'ok');
				if (isForcedGlobal)
					setTimeout(() => window.location.reload(), 900);
			} else if (info && info.update_state === 'uptodate') {
				xr_ui.showToast(rt.label + ' ' + _('already up to date'), 'ok');
				if (isForcedGlobal)
					setTimeout(() => window.location.reload(), 900);
			} else {
				xr_ui.showToast(rt.label + ' ' + _('update failed, check logs'), 'err');
			}
			refreshVer();
			checkGeoUnsupported(true);
		};

		let pollRes = (tries) => {
			if (tries > 90) {
				updating = false;
				updBtn.disabled = false;
				updBtn.textContent = _('Update');
				xr_ui.showToast(rt.label + ' ' + _('update timed out'), 'err');
				return;
			}
			setTimeout(() => {
				L.resolveDefault(xr_ui.callResVersion(rt.id), {}).then((info) => {
					applyVerInfo(info);
					if (info && info.update_state && info.update_state !== 'running')
						finishRes(info);
					else
						pollRes(tries + 1);
				}).catch(() => pollRes(tries + 1));
			}, 1500);
		};

		let triggerUpdate = () => {
			if (updating) return;
			updating = true;
			updBtn.disabled = true;
			updBtn.textContent = '...';
			L.resolveDefault(xr_ui.callResUpdate(rt.id, navigator.language || '', '1', cfgSrc), {}).then((res) => {
				if (res && res.async) {
					if (res.status === 2)
						xr_ui.showToast(rt.label + ' ' + _('update already running...'), 'ok');
					else
						xr_ui.showToast(_('Updating %s in background...').format(rt.label), 'ok');
					pollRes(0);
				} else {
					updating = false;
					updBtn.disabled = false;
					updBtn.textContent = _('Update');
					if (res && res.auto_region) {
						xr_ui.showToast(_('GeoData ready — automatically switched to region: %s').format(presetLabels[res.auto_region] || res.auto_region), 'ok');
						setTimeout(() => window.location.reload(), 1200);
					} else if (res && (res.status === 0 || res.status === 3)) {
						xr_ui.showToast(rt.label + ' ' + (res.status === 3 ? _('already up to date') : _('updated')), 'ok');
						refreshVer();
						if (res.geo_ready)
							setTimeout(() => window.location.reload(), 800);
					} else {
						xr_ui.showToast(rt.label + ' ' + _('update failed, check logs'), 'err');
					}
				}
			}).catch(() => {
				updating = false;
				updBtn.disabled = false;
				updBtn.textContent = _('Update');
				xr_ui.showToast(rt.label + ' ' + _('update failed, check logs'), 'err');
			});
		};

		updBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-neutral xr-btn-compact',
			'click': () => triggerUpdate()
		}, _('Update'));

		return E('div', { 'class': 'xr-geo-tile' }, [
			E('div', { 'class': 'xr-row', 'style': 'gap:5px; min-width:0; flex-wrap:nowrap;' }, [
				E('span', { 'style': 'font-size:11.5px; opacity:0.7;' }, rt.label),
				verEl,
				srcEl
			]),
			updBtn
		]);
	});

	let latColor = (cls) => {
		if (cls === 'ok') return '#059669';
		if (cls === 'warn') return '#b45309';
		if (cls === 'err') return '#dc2626';
		return 'inherit';
	};

	let baiduValEl = E('span', { 'class': 'xr-lat-val', 'style': 'opacity:0.65;' }, _('Click to test'));
	let googleValEl = E('span', { 'class': 'xr-lat-val', 'style': 'opacity:0.65;' }, _('Click to test'));
	let exitValEl = E('span', { 'class': 'xr-lat-val', 'style': 'opacity:0.65;' }, _('Click to check'));
	let exitTileEl;

	const latencySeq = { baidu: 0, google: 0 }, latencyTimers = {};
	let testSingleLatency = (site) => {
		const seq = ++latencySeq[site];
		clearTimeout(latencyTimers[site]);
		let el = (site === 'baidu') ? baiduValEl : googleValEl;
		el.textContent = '...';
		el.style.color = '';
		el.style.opacity = '0.65';
		return L.resolveDefault(xr_ui.callLatencyCheck(site), { ok: false, ms: 0 }).then((ret) => {
			if (seq !== latencySeq[site]) return;
			latencyTimers[site] = setTimeout(() => {
				el.textContent = _('Click to test');
				el.style.color = '';
			}, 30000);
			el.style.opacity = '1';
			if (ret && ret.ok) {
				let ms = ret.ms || 0;
				el.textContent = ms + ' ms';
				el.style.color = latColor(ms < 250 ? 'ok' : (ms < 600 ? 'warn' : 'err'));
			} else {
				el.textContent = _('timeout');
				el.style.color = latColor('err');
			}
		});
	};

	testSingleLatency('baidu');
	testSingleLatency('google');

	let refreshEgressIp = () => {
		exitValEl.textContent = '...';
		exitValEl.style.color = '';
		exitValEl.style.opacity = '0.65';
		return L.resolveDefault(xr_ui.callEgressIp(), { ok: false }).then((res) => {
			exitValEl.style.opacity = '1';
			if (res && res.ok && res.ip) {
				let loc = [res.cc, res.country].filter(Boolean).join(' ');
				exitValEl.textContent = loc ? `${res.ip} · ${loc}` : res.ip;
				exitValEl.style.color = latColor('ok');
				if (res.isp && exitTileEl)
					exitTileEl.title = res.isp;
			} else {
				exitValEl.textContent = _('unavailable');
				exitValEl.style.color = latColor('err');
			}
		});
	};

	let baiduTileEl = E('div', {
		'class': 'xr-lat-tile',
		'title': _('Click to test Baidu latency'),
		'click': () => testSingleLatency('baidu')
	}, [
		E('span', { 'class': 'xr-lat-lbl' }, _('BaiDu (Direct)')),
		baiduValEl
	]);

	let googleTileEl = E('div', {
		'class': 'xr-lat-tile',
		'title': _('Click to test Google latency'),
		'click': () => testSingleLatency('google')
	}, [
		E('span', { 'class': 'xr-lat-lbl' }, _('Google (Proxy)')),
		googleValEl
	]);

	exitTileEl = E('div', {
		'class': 'xr-lat-tile',
		'title': _('Click to refresh proxy exit IP'),
		'click': refreshEgressIp
	}, [
		E('span', { 'class': 'xr-lat-lbl' }, _('Exit IP')),
		exitValEl
	]);

	const zhUpdates = /^zh/i.test(document.documentElement.lang || L.env.lang || '');
	const softwareGrid = E('div', { 'class': 'xr-geo-grid', 'aria-live': 'polite' });
	const updateSoftware = softwareUpdates((method, p) => {
		if (method === 'install_update') return xr_ui.callInstallUpdate(p.component, p.version);
		return method === 'software_status' ? xr_ui.callSoftwareStatus() : xr_ui.callCheckUpdates(p.refresh);
	}, rows => {
		softwareGrid.textContent = '';
		for (const row of rows) {
			const btn = E('button', {
				'type': 'button', 'class': 'btn cbi-button xr-btn-compact' + (row.latest ? ' cbi-button-action' : ''),
				'click': () => updateSoftware(row.id)
			}, row.label);
			btn.disabled = row.disabled;
			softwareGrid.appendChild(E('div', { 'class': 'xr-geo-tile', 'style': 'flex-wrap:wrap;' }, [
				E('div', { 'style': 'font-size:12px;line-height:1.45;' }, [
					E('strong', {}, row.name),
					E('div', {}, row.version + (row.latest ? ' → ' + row.latest : ''))
				]), btn
			]));
		}
	}, (msg, err) => xr_ui.showToast(msg, err ? 'err' : 'ok'), () => true, zhUpdates);
	let rightCard = E('div', { 'class': 'xr-card' }, [
		softwareGrid,
		E('div', { 'class': 'xr-geo-grid' }, resTiles),
		E('div', { 'class': 'xr-lat-grid' }, [ baiduTileEl, googleTileEl, exitTileEl ])
	]);

	/* === Full-width Balancer Pool Bar (only shown when balancer enabled) === */
	let poolBar = null;
	if (isBalActive) {
		let poolTagsWrap = E('div', { 'class': 'xr-row', 'style': 'flex:1; gap:5px; max-height:68px; overflow-y:auto;' });
		let poolCountEl = E('span', { 'style': 'font-size:12px; font-weight:600; opacity:0.85; white-space:nowrap;' });

		let renderPoolTags = () => {
			poolCountEl.textContent = _('Balancer Pool (%d)').format(nodePool.length);
			if (!nodePool.length) {
				dom.content(poolTagsWrap, [
					E('span', { 'style': 'font-size:12px; opacity:0.65;' }, _("Click 'Add & Switch' on nodes below"))
				]);
				return;
			}
			dom.content(poolTagsWrap, nodePool.map((nid, idx) => {
				let canRemove = (nodePool.length > 1);
				return E('span', { 'class': 'xr-tag' }, [
					E('span', { 'style': 'overflow:hidden; text-overflow:ellipsis; white-space:nowrap;' },
						(idx === 0 ? '★ ' : '') + (proxyNodes[nid] || nid)),
					canRemove ? E('span', {
						'class': 'xr-tag-x',
						'title': _('Remove from pool'),
						'click': () => {
							nodePool.splice(idx, 1);
							if (nodePool.length) {
								uci.set('xroute', 'config', 'proxy_nodes', nodePool);
								uci.set('xroute', 'config', 'main_node', nodePool[0]);
								if (uci.get('xroute', 'preset_main'))
									uci.set('xroute', 'preset_main', 'node', nodePool[0]);
							}
							renderPoolTags();
							xr_ui.commitAndReloadIfRunning().then(() => {
								xr_ui.showToast(_('Balancer pool updated and reloading'), 'ok');
								setTimeout(() => window.location.reload(), 650);
							}).catch((err) => {
								xr_ui.showToast(String(err), 'err');
							});
						}
					}, '×') : ''
				]);
			}));
		};
		renderPoolTags();

		poolBar = E('div', {
			'class': 'xr-card',
			'style': 'padding:8px 14px; margin-bottom:12px; flex-direction:row; align-items:center; gap:10px; flex-wrap:wrap;'
		}, [
			poolCountEl,
			poolTagsWrap
		]);
	}

	/* Status polling + auto Exit IP check on initial running state */
	let initialExitFetched = false;
	poll.add(() => {
		return Promise.all([
			L.resolveDefault(xr_ui.callServiceList('xroute'), {}),
			L.resolveDefault(xr_ui.callRuntimeStatus(), {})
		]).then(([res, rt]) => {
			let running = false;
			try {
				running = !!res['xroute']['instances']['xray-c']['running'];
			} catch (e) {}
			if (!running && rt && rt.running)
				running = true;

			let procTip = (rt && rt.pid > 0 ? ('PID: ' + rt.pid) : '') + (rt && rt.user ? (' · User: ' + rt.user) : '');
			statusWrapEl.title = procTip;
			metaEl.title = procTip;
			statusWrapEl.style.color = running ? '#2da44e' : '#cf222e';
			statusTxtEl.textContent = (running ? '● ' : '○ ') + (running ? _('RUNNING') : _('NOT RUNNING'));

			let metaParts = [];
			if (features.version) metaParts.push('v' + features.version);
			if (rt && rt.pid > 0) metaParts.push((rt.rss_mb || 0) + ' MB');
			if (rt && rt.dns_guard_state) metaParts.push('DNS-Guard ' + rt.dns_guard_state);
			metaEl.textContent = metaParts.join(' · ');

			if (running && !initialExitFetched) {
				initialExitFetched = true;
				refreshEgressIp();
			}
		});
	});

	return E('div', {}, [
		E('style', [ homePageCss ]),
		geoWarnEl,
		E('div', { 'class': 'xr-dash-grid' }, [ leftCard, rightCard ]),
		poolBar || ''
	]);
}

return view.extend({
	load() {
		return Promise.all([
			uci.load('xroute'),
			xr.getBuiltinFeatures(),
			L.resolveDefault(xr_ui.callModeStatus(), {
				mode: 'proxy',
				effective_mode: 'proxy',
				forced_global: false,
				has_geoip: true,
				has_geosite: true
			})
		]);
	},

	render(data) {
		xr_ui.injectModalStyles();
		let m, s, o, ss;
		let features = data[1];
		let modeStatus = data[2] || {};
		const notice = sessionStorage.getItem('xr-sub-notice');
		if (notice) {
			sessionStorage.removeItem('xr-sub-notice');
			ui.addNotification(null, E('p', {}, notice), 'warning');
		}
		let proxyNodes = xr_ui.getProxyNodesMap(data[0]);

		let rawMainPool = uci.get(data[0], 'config', 'proxy_nodes');
		let activeNodeId = (Array.isArray(rawMainPool) ? rawMainPool[0] : rawMainPool)
			|| uci.get(data[0], 'config', 'main_node')
			|| uci.get(data[0], 'preset_main', 'node')
			|| '';
		if (!activeNodeId) {
			uci.sections(data[0], 'routing_node', (rn) => {
				if (!activeNodeId && rn.enabled === '1' && rn.node)
					activeNodeId = rn.node;
			});
		}

		/* Cache subscription information & per-tab node counts */
		let subinfo = [];
		let subHashSet = new Set();
		let rawSubUrls = uci.get(data[0], 'subscription', 'subscription_url');
		let subUrlList = Array.isArray(rawSubUrls) ? rawSubUrls : (rawSubUrls ? [rawSubUrls] : []);
		for (let suburl of subUrlList) {
			try {
				const url = new URL(suburl);
				const urlhash = xr.calcStringMD5(suburl.replace(/#.*$/, ''));
				let title = url.hostname;
				try {
					if (url.hash)
						title = decodeURIComponent(url.hash.slice(1));
				} catch (e) {}
				subHashSet.add(urlhash);
				subinfo.push({ 'hash': urlhash, 'title': title, 'url': suburl, 'count': 0 });
			} catch (e) {}
		}

		let manualCount = 0;
		let subCountMap = {};
		uci.sections(data[0], 'node', (n) => {
			if (n.grouphash && subHashSet.has(n.grouphash))
				subCountMap[n.grouphash] = (subCountMap[n.grouphash] || 0) + 1;
			else
				manualCount++;
		});
		subinfo.forEach((info) => { info.count = subCountMap[info.hash] || 0; });

		m = new form.Map('xroute');
		s = m.section(form.NamedSection, 'subscription', 'xroute', _('Nodes & Subscriptions'));

		let searchInputsByTab = {};
		const attachNodeToolbar = (gridSec, tabKey, subMeta) => {
			let origRenderContents = gridSec.renderContents;
			gridSec.renderContents = function() {
				return Promise.resolve(origRenderContents.apply(this, arguments)).then((node) => {
					if (!node || node.querySelector('.xr-node-toolbar'))
						return node;
					node.classList.add('xr-home-nodes');
					let getRows = () => Array.from(node.querySelectorAll('tr.cbi-section-table-row'));
					getRows().forEach((tr) => {
						if (activeNodeId && tr.id && tr.id.endsWith('-' + activeNodeId))
							tr.classList.add('xr-active-row');
					});
					let countEl = E('span', { 'style': 'font-size:12px; opacity:0.75; white-space:nowrap;' }, '');
					let searchEl = E('input', {
						'type': 'search',
						'class': 'cbi-input-text',
						'style': 'flex:1; min-width:160px; max-width:280px; height:28px; padding:2px 8px; font-size:12.5px;',
						'placeholder': _('Filter nodes by name / address...')
					});
					let updateFilter = () => {
						let q = searchEl.value.trim().toLowerCase();
						let rows = getRows();
						let shown = 0;
						rows.forEach((tr) => {
							let match = !q || (tr.textContent || '').toLowerCase().includes(q);
							tr.style.display = match ? '' : 'none';
							if (match) shown++;
						});
						countEl.textContent = rows.length ? `${shown} / ${rows.length}` : '';
					};
					searchEl.addEventListener('input', updateFilter);
					searchInputsByTab[tabKey] = { input: searchEl, refresh: updateFilter };

					let rightBtns = [];
					if (subMeta && subMeta.url) {
						rightBtns.push(E('button', {
							'type': 'button',
							'class': 'btn cbi-button cbi-button-neutral xr-btn-compact',
							'click': (ev) => {
								ev.preventDefault();
								showQrModal(subMeta.title || _('Subscription'), subMeta.url);
							}
						}, _('Subscription QR')));
					}

					let bar = E('div', {
						'class': 'xr-node-toolbar',
						'style': 'display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:8px; margin-bottom:8px; padding:7px 10px; border:1px solid rgba(128,128,128,0.22); border-radius:8px; background:rgba(128,128,128,0.03);'
					}, [
						E('div', { 'style': 'display:flex; align-items:center; gap:8px; flex:1; min-width:180px;' }, [
							searchEl,
							countEl
						]),
						E('div', { 'style': 'display:flex; align-items:center; gap:6px; flex-wrap:wrap;' }, rightBtns)
					]);
					node.insertBefore(bar, node.firstChild);
					updateFilter();
					return node;
				});
			};
			return gridSec;
		};

		/* 1. Subscription nodes tabs first (with counts) */
		for (const info of subinfo) {
			let tabKey = 'sub_' + info.hash;
			s.tab(tabKey, String.format('%s (%d)', info.title, info.count));
			o = s.taboption(tabKey, form.SectionValue, '_sub_' + info.hash, form.GridSection, 'node');
			ss = attachNodeToolbar(renderNodeSettings(o.subsection, data, features, activeNodeId, proxyNodes), tabKey, info);
			ss.filter = function(section_id) {
				return (uci.get(data[0], section_id, 'grouphash') === info.hash);
			};
		}

		/* 2. Default (manual) nodes tab (with count) */
		s.tab('node', manualCount ? String.format('%s (%d)', _('Default Nodes'), manualCount) : _('Default Nodes'));
		o = s.taboption('node', form.SectionValue, '_node', form.GridSection, 'node');
		ss = attachNodeToolbar(renderNodeSettings(o.subsection, data, features, activeNodeId, proxyNodes), 'node');
		ss.addremove = true;
		const removeNodes = (op, params) => xr_ui.callConfigWrite(op, params).then((res) => {
			if (!res || !res.ok) throw new Error((res && res.error) || _('Remove failed'));
			location.reload();
		}).catch((err) => xr_ui.showToast(String(err), 'err'));
		const origNodeRemove = ss.handleRemove;
		ss.handleRemove = function(section_id) {
			if (uci.get(data[0], section_id, '.create')) return origNodeRemove.apply(this, arguments);
			return removeNodes('delete_node', { id: section_id });
		};
		ss.filter = function(section_id) {
			let gh = uci.get(data[0], section_id, 'grouphash');
			return !gh || !subHashSet.has(gh);
		};

		ss.handleLinkImport = function() {
			let textarea = new ui.Textarea();
			ui.showModal(_('Import share links'), [
				E('p', _('Support Hysteria2, Shadowsocks, Trojan, v2rayN (VMess), and XTLS (VLESS / XHTTP) share links.')),
				textarea.render(),
				E('div', { class: 'right' }, [
					E('button', {
						class: 'btn',
						click: ui.hideModal
					}, [ _('Cancel') ]),
					'',
					E('button', {
						class: 'btn cbi-button-action',
						click: ui.createHandlerFn(this, () => {
							let input_links = textarea.getValue().trim().split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
							if (input_links.length) {
								input_links = input_links.reduce((pre, cur) =>
									(!pre.includes(cur) && pre.push(cur), pre), []);

								let packet_encoding = uci.get(data[0], 'subscription', 'packet_encoding');
								let imported_node = 0;
								input_links.forEach((l) => {
									let config = parseShareLink(l, features);
									if (config) {
										if (['vless', 'vmess'].includes(config.type))
											config.packet_encoding = packet_encoding;

										let linkHash = xr.calcStringMD5(l);
										let sid = uci.add(data[0], 'node', linkHash);
										Object.keys(config).forEach((k) => {
											uci.set(data[0], sid, k, config[k]);
										});
										imported_node++;
									}
								});

								if (imported_node === 0)
									xr_ui.showToast(_('No valid share link found.'), 'err');
								else
									xr_ui.showToast(_('Successfully imported %s nodes of total %s.').format(
										imported_node, input_links.length), 'ok');

								return uci.save()
									.then(L.bind(this.map.load, this.map))
									.then(L.bind(this.map.reset, this.map))
									.then(L.ui.hideModal)
									.catch(() => {});
							} else {
								return ui.hideModal();
							}
						})
					}, [ _('Import') ])
				])
			]);
		};
		ss.renderSectionAdd = function(/* ... */) {
			let el = form.GridSection.prototype.renderSectionAdd.apply(this, arguments),
				nameEl = el.querySelector('.cbi-section-create-name');

			ui.addValidator(nameEl, 'uciname', true, (v) => {
				let button = el.querySelector('.cbi-section-create > .cbi-button-add');
				let uciconfig = this.uciconfig || this.map.config;

				if (!v) {
					button.disabled = true;
					return true;
				} else if (uci.get(uciconfig, v)) {
					button.disabled = true;
					return _('Expecting: %s').format(_('unique UCI identifier'));
				} else {
					button.disabled = null;
					return true;
				}
			}, 'blur', 'keyup');

			el.appendChild(E('button', {
				'class': 'cbi-button cbi-button-add',
				'title': _('Import share links'),
				'click': ui.createHandlerFn(this, 'handleLinkImport')
			}, [ _('Import share links') ]));

			return el;
		};

		/* 3. Subscription Settings tab (rightmost) */
		s.tab('subscription', _('Subscription Settings'));

		o = s.taboption('subscription', form.Flag, 'auto_update', _('Auto update'),
			_('Auto update subscriptions and geodata.'));
		o.rmempty = false;

		o = s.taboption('subscription', form.ListValue, 'auto_update_time', _('Update time'));
		for (let i = 0; i < 24; i++)
			o.value(i, i + ':00');
		o.default = '2';
		o.depends('auto_update', '1');

		o = s.taboption('subscription', form.Flag, 'update_via_proxy', _('Update via proxy'),
			_('Update subscriptions via proxy.'));
		o.rmempty = false;

		o = s.taboption('subscription', form.DynamicList, 'subscription_url', _('Subscription URL-s'),
			_('Support Hysteria2, Shadowsocks, Trojan, v2rayN (VMess), and XTLS (VLESS / XHTTP) subscription links.'));
		o.validate = function(section_id, value) {
			if (section_id && value) {
				try {
					let url = new URL(value);
					if (!url.hostname)
						return _('Expecting: %s').format(_('valid URL'));
				} catch(e) {
					return _('Expecting: %s').format(_('valid URL'));
				}
			}
			return true;
		};

		o = s.taboption('subscription', form.ListValue, 'filter_nodes', _('Filter nodes'),
			_('Drop/keep specific nodes from subscriptions.'));
		o.value('disabled', _('Disable'));
		o.value('blacklist', _('Blacklist mode'));
		o.value('whitelist', _('Whitelist mode'));
		o.default = 'disabled';
		o.rmempty = false;

		o = s.taboption('subscription', form.DynamicList, 'filter_keywords', _('Filter keywords'),
			_('Drop/keep nodes that contain the specific keywords. <a target="_blank" href="https://developer.mozilla.org/en-US/docs/Web/JavaScript/Guide/Regular_Expressions">Regex</a> is supported.'));
		o.depends({'filter_nodes': 'disabled', '!reverse': true});
		o.rmempty = false;

		o = s.taboption('subscription', form.Value, 'user_agent', _('User-Agent'));
		o.placeholder = 'Wget/1.21 (XRoute, like v2rayN)';

		o = s.taboption('subscription', form.ListValue, 'packet_encoding', _('Default packet encoding'));
		o.value('', _('none'));
		o.value('xudp', _('Xudp (Xray-core)'));

		o = s.taboption('subscription', form.Button, '_save_subscriptions', _('Save subscriptions settings'),
			_('NOTE: Save current settings before updating subscriptions.'));
		o.inputstyle = 'apply';
		o.inputtitle = _('Save current settings');
		o.onclick = function() {
			return this.map.save(null, true).then(() => {
				ui.changes.apply(true);
			});
		};

		o = s.taboption('subscription', form.Button, '_update_subscriptions', _('Update nodes from subscriptions'));
		o.inputstyle = 'apply';
		o.inputtitle = function(section_id) {
			let sublist = uci.get(data[0], section_id, 'subscription_url') || [];
			if (sublist.length > 0) {
				return _('Update %s subscriptions').format(sublist.length);
			} else {
				this.readonly = true;
				return _('No subscription available');
			}
		};
		o.onclick = function() {
			xr_ui.showToast(_('Updating subscriptions...'), 'ok');
			return xr_ui.callUpdateSubscriptions().then((res) => {
				if (res && res.partial) {
					sessionStorage.setItem('xr-sub-notice', res.error || _('Partial subscription update'));
					return location.reload();
				}
				if (res && (res.ok || res.result)) {
					return location.reload();
				}
				ui.addNotification(null, E('p', _('An error occurred during updating subscriptions: %s').format((res && res.error) || ('exit code ' + (res && res.code != null ? res.code : 'unknown')))), 'warning');
			}).catch((err) => {
				ui.addNotification(null, E('p', _('An error occurred during updating subscriptions: %s').format(err)), 'danger');
				return this.map.reset();
			});
		};

		o = s.taboption('subscription', form.Button, '_sub_qr_codes', _('Subscription QR Codes'));
		o.inputstyle = 'neutral';
		o.inputtitle = function(section_id) {
			let sublist = uci.get(data[0], section_id, 'subscription_url') || [];
			if (sublist.length > 0) {
				this.readonly = false;
				return _('Show QR (%s)').format(sublist.length);
			} else {
				this.readonly = true;
				return _('No subscription available');
			}
		};
		o.onclick = function(_ev, section_id) {
			let sublist = uci.get(data[0], section_id, 'subscription_url') || [];
			if (!sublist.length)
				return;
			if (sublist.length === 1) {
				let u = sublist[0], lbl = _('Subscription');
				try {
					let pu = new URL(u);
					lbl = pu.hash ? decodeURIComponent(pu.hash.slice(1)) : pu.hostname;
				} catch (e) {}
				showQrModal(lbl, u);
				return;
			}
			let cards = sublist.map((u, idx) => {
				let lbl = _('Subscription') + ' #' + (idx + 1);
				try {
					let pu = new URL(u);
					lbl = pu.hash ? decodeURIComponent(pu.hash.slice(1)) : pu.hostname;
				} catch (e) {}
				let svgStr = xr_qr.renderSvg(u, 190);
				let qrWrap = E('div', { 'style': 'padding:6px; background:#fff; border-radius:6px; border:1px solid rgba(128,128,128,0.25); line-height:0; display:inline-block;' });
				if (svgStr)
					qrWrap.innerHTML = svgStr;
				else
					qrWrap.textContent = _('Too long for QR');
				let cpBtn = E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-action',
					'style': 'font-size:12px; margin-top:6px;',
					'click': () => xr_ui.copyTextWithFallback(u, cpBtn)
				}, _('Copy Link'));
				return E('div', {
					'style': 'display:flex; flex-direction:column; align-items:center; padding:10px; border:1px solid rgba(128,128,128,0.22); border-radius:8px; background:rgba(128,128,128,0.03);'
				}, [
					E('strong', { 'style': 'font-size:13px; margin-bottom:6px; word-break:break-all; text-align:center;' }, lbl),
					qrWrap,
					cpBtn
				]);
			});
			ui.showModal(_('Subscription QR Codes'), [
				E('div', { 'style': 'display:grid; grid-template-columns:repeat(auto-fit, minmax(220px, 1fr)); gap:12px; max-height:65vh; overflow:auto; padding:4px 0;' }, cards),
				E('div', { 'class': 'right', 'style': 'margin-top:12px;' }, [
					E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, _('Close'))
				])
			]);
		};

		o = s.taboption('subscription', form.Button, '_remove_subscriptions', _('Remove all nodes from subscriptions'));
		o.inputstyle = 'reset';
		o.inputtitle = function() {
			let subnodes = [];
			uci.sections(data[0], 'node', (res) => {
				if (res.grouphash)
					subnodes.push(res['.name']);
			});

			if (subnodes.length > 0) {
				return _('Remove %s nodes').format(subnodes.length);
			} else {
				this.readonly = true;
				return _('No subscription node');
			}
		};
		o.onclick = function() {
			return removeNodes('remove_sub_nodes', {});
		};
		/* Subscriptions settings end */

		let mapRootEl = null;
		let locateActiveNode = (nid) => {
			if (!mapRootEl || !nid)
				return;
			let nCfg = uci.get(data[0], nid);
			let targetTab = (nCfg && nCfg.grouphash && subHashSet.has(nCfg.grouphash))
				? ('sub_' + nCfg.grouphash)
				: 'node';
			let tabBtn = mapRootEl.querySelector(`.cbi-tabmenu li[data-tab="${targetTab}"] > a`);
			if (tabBtn)
				tabBtn.click();
			if (searchInputsByTab[targetTab]) {
				searchInputsByTab[targetTab].input.value = '';
				searchInputsByTab[targetTab].refresh();
			}
			setTimeout(() => {
				let row = mapRootEl.querySelector(`tr.cbi-section-table-row[id$="-${nid}"]`);
				if (row && typeof row.scrollIntoView === 'function')
					row.scrollIntoView({ behavior: 'smooth', block: 'center' });
			}, 60);
		};

		let dashEl = buildDashboard(data[0], features, proxyNodes, modeStatus, locateActiveNode);

		return m.render().then((mapEl) => {
			mapRootEl = mapEl;
			return E([], [
				E('h2', {}, _('XRoute')),
				dashEl,
				mapEl
			]);
		});
	}
});
