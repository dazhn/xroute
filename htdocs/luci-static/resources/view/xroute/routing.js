/*
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * Copyright (C) 2022-2026 ImmortalWrt.org / XRoute
 */

'use strict';
'require dom';
'require uci';
'require ui';
'require view';

'require xroute as xr';
'require xroute_ui as xr_ui';

function basicText(zh, translated) {
	return /^zh/i.test(document.documentElement.lang || L.env.lang || '') ? zh : translated;
}

function toList(v) {
	if (Array.isArray(v))
		return v.filter((x) => x != null && String(x).trim() !== '').map((x) => String(x).trim());
	if (v != null && String(v).trim() !== '')
		return String(v).trim().split(/\s+/).filter(Boolean);
	return [];
}

function splitTokens(str) {
	return String(str || '').split(/[\r\n,]+/).map((s) => s.trim()).filter(Boolean);
}

function splitLines(str) {
	return String(str || '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
}

function openGeoTagDialog(dialog, input, search) {
	const viewport = document.documentElement;
	const edge = 12;
	const gap = 6;
	const minHeight = 180;
	const width = Math.min(560, viewport.clientWidth - 2 * edge);
	let anchor = input.getBoundingClientRect();
	if (viewport.clientHeight - anchor.bottom - edge - gap < minHeight) {
		input.scrollIntoView({ block: 'center', inline: 'nearest', behavior: 'instant' });
		anchor = input.getBoundingClientRect();
	}

	const below = viewport.clientHeight - anchor.bottom - gap - edge;
	const above = anchor.top - gap - edge;
	const placeBelow = below >= minHeight || below >= above;
	Object.assign(dialog.style, {
		width: `${width}px`,
		left: `${Math.max(edge, Math.min(anchor.left, viewport.clientWidth - width - edge))}px`,
		top: placeBelow ? `${anchor.bottom + gap}px` : 'auto',
		bottom: placeBelow ? 'auto' : `${viewport.clientHeight - anchor.top + gap}px`,
		maxHeight: `${placeBelow ? below : above}px`
	});
	dialog.showModal();
	search.focus({ preventScroll: true });
}

function formatDnsSection(sec) {
	if (!sec || !sec.server || sec.server === 'local' || sec.server === 'wan')
		return '';
	let host = String(sec.server).replace(/^\[|\]$/g, '');
	let h = host.includes(':') ? '[' + host + ']' : host;
	if (sec.type === 'https') {
		let pp = (sec.server_port && sec.server_port !== '443') ? (':' + sec.server_port) : '';
		let p = sec.path ? (sec.path.startsWith('/') ? sec.path : '/' + sec.path) : '/dns-query';
		return 'https://' + h + pp + p;
	}
	if (sec.type === 'tcp')
		return 'tcp://' + h + ':' + (sec.server_port || '53');
	return (sec.server_port && sec.server_port !== '53') ? (h + ':' + sec.server_port) : host;
}

function parseDnsInput(raw, defType, defServer, defPort, defPath) {
	let str = String(raw || '').trim();
	if (!str || str === 'local' || str === 'wan')
		return { type: defType, server: defServer, server_port: defPort, path: defPath };

	try {
		let urlStr = str;
		if (!str.includes('://')) {
			const isBareV6 = (str.match(/:/g) || []).length > 1 && !str.startsWith('[');
			urlStr = 'udp://' + (isBareV6 ? `[${str}]` : str);
		}
		let u = new URL(urlStr);
		let proto = u.protocol.replace(/:$/, '');
		if (!['udp', 'tcp', 'https'].includes(proto))
			return null;
		let host = u.hostname.replace(/^\[|\]$/g, '');
		if (!host)
			return null;

		if (proto === 'https') {
			return {
				type: 'https',
				server: host,
				server_port: (u.port && u.port !== '443') ? u.port : null,
				path: (u.pathname && u.pathname !== '/') ? u.pathname : '/dns-query'
			};
		}
		if (proto === 'tcp')
			return { type: 'tcp', server: host, server_port: u.port || '53', path: null };

		return { type: 'udp', server: host, server_port: u.port || '53', path: null };
	} catch (e) {
		return null;
	}
}

function normRuleDns(val) {
	let v = String(val || 'auto').trim();
	if (!v || v === 'auto') return 'auto';
	if (v === 'direct') return 'preset_dns_direct';
	if (v === 'proxy') return 'preset_dns_proxy';
	if (v === 'fallback') return 'preset_dns_fallback';
	return v;
}

const GEODATA_IDS = {
	rule_xray_ads: true,
	rule_xray_proxy_dom: true,
	rule_xray_direct_dom: true,
	rule_nft_proxy_ip: true,
	rule_nft_direct_ip: true
};

function classifyRule(ruleOrId) {
	let id = (typeof ruleOrId === 'object' && ruleOrId) ? String(ruleOrId.id || '') : String(ruleOrId || '');
	if (!/^rule_(nft|xray)_/.test(id))
		return 'custom';
	if (GEODATA_IDS[id])
		return 'geodata';
	return 'system';
}

function readAllRuleSubs() {
	let list = [];
	uci.sections('xroute', 'rule_sub', (s) => {
		let pol = String(s.policy || 'proxy').trim();
		if (!pol)
			pol = 'proxy';
		list.push({
			id: s['.name'],
			label: s.label || s['.name'],
			enabled: s.enabled || '0',
			policy: pol,
			url: toList(s.url)
		});
	});
	return list;
}

function readAllRules() {
	let list = [];
	uci.sections('xroute', 'routing_rule', (s) => {
		let domains = [];
		let seenDom = new Set();
		let addDom = (x) => { if (x && !seenDom.has(x)) { seenDom.add(x); domains.push(x); } };
		let geosite = [];
		let seenGs = new Set();
		let addGs = (x) => { if (x && !seenGs.has(x)) { seenGs.add(x); geosite.push(x); } };

		toList(s.geosite).forEach(addGs);
		toList(s.domains).forEach((d) => {
			if (d.startsWith('geosite:'))
				addGs(d.slice(8));
			else
				addDom(d);
		});
		toList(s.domain).forEach((x) => addDom('full:' + x));
		toList(s.domain_suffix).forEach(addDom);
		toList(s.domain_keyword).forEach((x) => addDom('keyword:' + x));
		toList(s.domain_regex).forEach((x) => addDom('regexp:' + x));

		let geoip = toList(s.geoip);
		if (s.ip_is_private === '1' && !geoip.includes('private'))
			geoip.push('private');

		let ports = [];
		let seenPort = new Set();
		[...toList(s.port), ...toList(s.port_range)].forEach((p) => {
			let n = String(p).replace(/:/g, '-');
			if (n && !seenPort.has(n)) {
				seenPort.add(n);
				ports.push(n);
			}
		});

		list.push({
			id: s['.name'],
			label: s.label || s['.name'],
			enabled: s.enabled || '0',
			engine: s.engine || 'xray',
			action: s.action || 'route',
			outbound: (s.outbound === 'preset_main' || s.outbound === 'preset_out_proxy') ? 'proxy-out' : (s.outbound || 'proxy-out'),
			dnat_target: s.dnat_target || '',
			dns_server: normRuleDns(s.dns_server),
			dns_fallback: s.dns_fallback || '0',
			dns_geoip_match: s.dns_geoip_match || '1',
			dns_expected_geoip: toList(s.dns_expected_geoip),
			domains,
			geosite,
			geoip,
			ip_cidr: toList(s.ip_cidr),
			port: ports,
			network: s.network || '',
			protocol: toList(s.protocol),
			rule_list_url: toList(s.rule_list_url),
			rule_list_path: s.rule_list_path || '',
			rule_dat_tags: toList(s.rule_dat_tags)
		});
	});
	return list;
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
			}),
			L.resolveDefault(xr_ui.callRuleSubsStatus(), { items: [], stats: {}, compiled: null }),
			L.resolveDefault(xr_ui.callGeoDataTags(), { geoip_tags: [], geosite_tags: [], unsupported: [] })
		]);
	},

	render(data) {
		xr_ui.injectCommonStyles();
		let modeStatus = data[2] || {};
		let ruleSubResp = data[3] || {};
		let ruleSubStats = ruleSubResp.stats || {};
		let ruleSubCompiled = ruleSubResp.compiled || null;
		let geoTagsData = data[4] || { geoip_tags: [], geosite_tags: [], unsupported: [] };
		if (geoTagsData && geoTagsData.catalog)
			xr_ui.applyGeoCatalog(geoTagsData.catalog);
		let isGlobalMode = (modeStatus.effective_mode === 'global');
		let proxyNodes = xr_ui.getProxyNodesMap(data[0]);

		let rootChildren = [
			E('h2', {}, _('Routing Settings'))
		];

		/* Unsupported GeoData Tags Warning Banner */
		let geoWarnBanner = E('div', { 'class': 'alert-message warning', 'style': 'margin-bottom: 14px; display:none;' });
		let renderGeoWarnBanner = () => {
			let unsup = (geoTagsData && Array.isArray(geoTagsData.unsupported)) ? geoTagsData.unsupported : [];
			if (!unsup.length || isGlobalMode) {
				geoWarnBanner.style.display = 'none';
				dom.content(geoWarnBanner, []);
				return;
			}
			let items = unsup.slice(0, 8).map((u) => `${xr_ui.translateRuleLabel(u.rule_label || u.label)} (${u.kind}:${u.tag})`);
			if (unsup.length > 8)
				items.push('+' + (unsup.length - 8));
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
							return reloadRulesFromUci();
						}
						cleanBtn.disabled = false;
						cleanBtn.textContent = _('Remove Unsupported Tags');
						xr_ui.showToast((r && r.error) || _('Failed to clean unsupported tags'), 'err');
					}).catch((err) => {
						cleanBtn.disabled = false;
						cleanBtn.textContent = _('Remove Unsupported Tags');
						xr_ui.showToast(String(err), 'err');
					});
				}
			}, _('Remove Unsupported Tags'));
			geoWarnBanner.style.display = '';
			dom.content(geoWarnBanner, [
				E('div', { 'style': 'display:flex; align-items:center; justify-content:space-between; gap:10px; flex-wrap:wrap;' }, [
					E('span', { 'style': 'flex:1; min-width:200px;' }, [
						E('strong', {}, _('Unsupported GeoData tags detected') + ': '),
						E('span', {}, items.join(', ') + '. ' + _('Switch GeoData source below or edit the affected rules.'))
					]),
					cleanBtn
				])
			]);
		};
		renderGeoWarnBanner();
		rootChildren.push(geoWarnBanner);

		/* Global Mode Warning Banner */
		if (isGlobalMode) {
			let noticeMsg = modeStatus.forced_global
				? _('GeoIP or GeoSite files are missing, so immutable Global Mode is enforced and routing & DNS settings cannot be saved. Update GeoIP & GeoSite on the Home page to unlock Proxy Mode.')
				: _('Global Mode is active: all non-LAN traffic and DNS queries use an immutable built-in configuration. Switch to Proxy Mode or select a region on the Home page to inspect and edit routing rules.');
			rootChildren.push(E('div', { 'class': 'alert-message warning', 'style': 'margin-bottom: 14px;' }, noticeMsg));
		}

		/* === 1. Routing & IP Lookup Card (Top Row, hidden in Global Mode) === */
		if (!isGlobalMode) {
			let geoInput = E('input', {
				'type': 'text',
				'class': 'cbi-input-text',
				'style': 'flex:1; min-width:200px; max-width:360px;',
				'placeholder': _('e.g. https://www.google.com/ or 114.114.114.114')
			});
			let geoResult = E('div', { 'style': 'font-size:12.5px; opacity:0.92; display:none; width:100%; line-height:1.65;' }, []);
			let showResultLines = (lines) => {
				geoResult.style.display = lines.length ? 'block' : 'none';
				dom.content(geoResult, lines);
			};
			let doGeoAction = (action) => {
				let q = geoInput.value.trim();
				if (!q) return;
				showResultLines([E('div', {}, _('Querying...'))]);
				xr_ui.callGeoLookup(q, action).then((res) => {
					if (!res || !res.ok) {
						showResultLines([E('div', { 'style': 'color:#dc2626;' }, (res && res.error) ? res.error : _('Lookup failed'))]);
						return;
					}
					let lines = [];
					if (action === 'match') {
						let metaParts = [];
						if (res.query) metaParts.push(_('Target') + ': ' + res.query);
						if (res.lists && res.lists.length) metaParts.push(_('Geo') + ': ' + res.lists.join(', '));
						if (metaParts.length) lines.push(E('div', {}, metaParts.join(' · ')));

						if (res.nft_index_missing)
							lines.push(E('div', {}, _('NFT rule index unavailable. Start or reload XRoute to refresh IP matches.')));
						if (res.matches && res.matches.length)
							lines.push(E('div', {}, [
								E('strong', {}, _('Matched rules') + ': '),
								res.matches.map((r) => {
									let tgt = (r.action === 'dnat' || r.outbound === 'nft-dnat')
										? ('DNAT → ' + (r.dnat_target || '?'))
										: ((r.action === 'nft_reject' || r.outbound === 'nft-reject') ? 'reject' : r.outbound);
									return `${xr_ui.translateRuleLabel(r.label)} [${r.engine} → ${tgt}]`;
								}).join(' ; ')
							]));
						else if (!res.nft_index_missing)
							lines.push(E('div', {}, _('No explicit rule matched (falls through to final rule)')));
					} else if (res.is_ip) {
						lines.push(E('div', {}, _('Target') + ': ' + res.query + ' (' + _('Input is already an IP address') + ')'));
					} else if (action === 'direct_dns' && res.dns) {
						let dIps = (res.dns.direct_ips && res.dns.direct_ips.length) ? res.dns.direct_ips.join(', ') : _('no record / timeout');
						lines.push(E('div', {}, [
							E('strong', {}, _('Direct DNS Resolution') + ` (${res.dns.direct_server}): `),
							dIps
						]));
					} else if (action === 'proxy_dns' && res.dns) {
						let pIps = (res.dns.proxy_ips && res.dns.proxy_ips.length) ? res.dns.proxy_ips.join(', ') : _('no record / timeout');
						lines.push(E('div', {}, [
							E('strong', {}, _('Proxy DNS Resolution') + ` (${res.dns.proxy_server}): `),
							pIps
						]));
					}
					showResultLines(lines);
				}).catch((err) => {
					showResultLines([E('div', { 'style': 'color:#dc2626;' }, String(err))]);
				});
			};
			geoInput.addEventListener('keydown', (ev) => {
				if (ev.key === 'Enter') {
					ev.preventDefault();
					doGeoAction('match');
				}
			});

			rootChildren.push(E('div', { 'class': 'xr-card', 'style': 'margin-bottom:14px; padding:12px 16px;' }, [
				E('div', { 'class': 'xr-row' }, [
					E('strong', { 'style': 'font-size:13px; white-space:nowrap;' }, _('Routing & IP Lookup') + ':'),
					geoInput,
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-action xr-btn-compact',
						'click': () => doGeoAction('match')
					}, _('Match Rules')),
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-neutral xr-btn-compact',
						'click': () => doGeoAction('direct_dns')
					}, _('Direct DNS Lookup')),
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-neutral xr-btn-compact',
						'click': () => doGeoAction('proxy_dns')
					}, _('Proxy DNS Lookup'))
				]),
				geoResult
			]));
		}

		/* === 2. DNS & Network Settings Card (4 Semantic Groups) === */
		let dDirectSec = uci.get('xroute', 'preset_dns_direct') || uci.get('xroute', 'preset_dns_china');
		let dProxySec = uci.get('xroute', 'preset_dns_proxy') || uci.get('xroute', 'preset_dns_overseas');
		let dFallbackSec = uci.get('xroute', 'preset_dns_fallback');
		let initFallbackDns = '';
		if (dFallbackSec && dFallbackSec.server) {
			initFallbackDns = formatDnsSection(dFallbackSec);
		} else {
			let defKey = uci.get('xroute', 'dns', 'default_server') || 'preset_dns_proxy';
			let legSec = uci.get('xroute', defKey);
			initFallbackDns = (legSec && legSec.server) ? formatDnsSection(legSec) : 'https://8.8.8.8/dns-query';
		}

		let ecsMode = uci.get('xroute', 'dns', 'client_subnet_mode') || 'auto';
		let ecsVal = uci.get('xroute', 'dns', 'client_subnet') || (ecsMode === 'off' ? 'off' : '');

		let fkAll = toList(uci.get('xroute', 'dns', 'fakedns_domains'));
		let fkGeo = fkAll.filter((x) => x.startsWith('geosite:')).map((x) => x.slice(8));
		let fkDom = fkAll.filter((x) => !x.startsWith('geosite:'));

		let rawProxyIpv4Only = uci.get('xroute', 'dns', 'proxy_dns_ipv4_only');
		let dnsState = {
			dns_redirect: (uci.get('xroute', 'infra', 'dns_redirect') === '0') ? '0' : '1',
			proxy_dns_ipv4_only: (rawProxyIpv4Only === '1' || rawProxyIpv4Only === '0') ? rawProxyIpv4Only : 'auto',
			direct_dns: formatDnsSection(dDirectSec),
			proxy_dns: formatDnsSection(dProxySec) || 'https://1.1.1.1/dns-query',
			fallback_dns: initFallbackDns,
			client_subnet: ecsVal,
			static_hosts_enabled: uci.get('xroute', 'dns', 'static_hosts_enabled') || '0',
			staticHostsText: toList(uci.get('xroute', 'dns', 'static_hosts')).join('\n'),
			fakedns_enabled: uci.get('xroute', 'dns', 'fakedns_enabled') || '0',
			fakedns_pool_v4: uci.get('xroute', 'dns', 'fakedns_pool_v4') || '198.18.0.0/15',
			fakedns_pool_v6: uci.get('xroute', 'dns', 'fakedns_pool_v6') || 'fc00::/18',
			fakedns_pool_size: uci.get('xroute', 'dns', 'fakedns_pool_size') || '65535',
			fakednsGeoText: fkGeo.join(','),
			fakednsDomainsText: fkDom.join('\n'),
			proxy_protocol: (uci.get('xroute', 'config', 'proxy_protocol') === 'tcp') ? 'tcp' : 'tcp_udp',
			ipv6_support: uci.get('xroute', 'config', 'ipv6_support') || '0',
			proxy_router_output: (uci.get('xroute', 'config', 'proxy_router_output') === '0') ? '0' : '1',
			auto_flush_ct: uci.get('xroute', 'config', 'auto_flush_conntrack') || '0'
		};

		let mkToggleCell = (checked, label, tip, onChange) => {
			let sw = xr_ui.createSwitch(checked, onChange, isGlobalMode);
			return E('label', {
				'style': 'display:inline-flex; align-items:center; gap:7px; cursor:' + (isGlobalMode ? 'default' : 'pointer') + '; font-size:12.5px; user-select:none; white-space:nowrap; margin:0;',
				'title': tip || ''
			}, [ sw, E('span', {}, label) ]);
		};

		let mkDnsTile = (title, stateKey, placeholder, presets) => {
			let inp = E('input', Object.assign({
				'type': 'text',
				'class': 'cbi-input-text',
				'style': 'width:100%; font-size:12.5px;',
				'placeholder': placeholder,
				'value': dnsState[stateKey]
			}, isGlobalMode ? { 'disabled': '' } : {}));
			inp.addEventListener('input', () => { dnsState[stateKey] = inp.value; });

			let presetSel = E('select', Object.assign({
				'style': 'font-size:11.5px; color:inherit; opacity:0.78; background:transparent; border:none; outline:none; cursor:pointer; padding:0 2px; text-align:right; max-width:110px;'
			}, isGlobalMode ? { 'disabled': '' } : {}), [
				E('option', { 'value': '__' }, _('Preset')),
				...presets.map(([v, lbl]) => E('option', { 'value': v }, lbl))
			]);
			presetSel.addEventListener('change', () => {
				if (presetSel.value !== '__') {
					dnsState[stateKey] = presetSel.value;
					inp.value = presetSel.value;
				}
				presetSel.value = '__';
			});

			return E('div', { 'class': 'xr-dns-tile' }, [
				E('div', { 'class': 'xr-row', 'style': 'justify-content:space-between; gap:6px; flex-wrap:nowrap;' }, [
					E('span', { 'style': 'font-size:12px; font-weight:600; white-space:nowrap;' }, title),
					presetSel
				]),
				inp
			]);
		};

		let ecsInput = E('input', Object.assign({
			'type': 'text',
			'class': 'cbi-input-text',
			'style': 'width:260px; max-width:100%; font-size:12.5px;',
			'placeholder': _('Empty = Auto WAN IPv4; "off" = Disable'),
			'value': dnsState.client_subnet
		}, isGlobalMode ? { 'disabled': '' } : {}));
		ecsInput.addEventListener('input', () => { dnsState.client_subnet = ecsInput.value; });

		let proxyIpv6Sel = E('select', Object.assign({
			'class': 'cbi-input-select',
			'style': 'font-size:12px; height:26px; padding:0 8px; width:auto; max-width:210px;',
			'title': _('Enable IPv6 on proxy DNS only when both local network and active proxy node support IPv6; otherwise disable IPv6 on proxy DNS.')
		}, isGlobalMode ? { 'disabled': '' } : {}), [
			E('option', { 'value': 'auto', 'selected': (dnsState.proxy_dns_ipv4_only === 'auto') ? '' : null }, _('Proxy DNS IPv6: Auto')),
			E('option', { 'value': '1', 'selected': (dnsState.proxy_dns_ipv4_only === '1') ? '' : null }, _('Proxy DNS IPv6: Disabled')),
			E('option', { 'value': '0', 'selected': (dnsState.proxy_dns_ipv4_only === '0') ? '' : null }, _('Proxy DNS IPv6: Always Allow'))
		]);
		proxyIpv6Sel.addEventListener('change', () => { dnsState.proxy_dns_ipv4_only = proxyIpv6Sel.value; });

		let grpDns = E('div', { 'class': 'xr-grp-box' }, [
			E('div', { 'class': 'xr-row', 'style': 'justify-content:space-between; gap:12px;' }, [
				E('span', { 'class': 'xr-grp-title' }, _('DNS Resolution')),
				E('div', { 'class': 'xr-row', 'style': 'gap:16px;' }, [
					mkToggleCell(dnsState.dns_redirect === '1', _('DNS Redirect'), _('Redirect LAN TCP & UDP port 53 DNS queries to the router DNS server via firewall.'), (v) => { dnsState.dns_redirect = v ? '1' : '0'; }),
					proxyIpv6Sel
				])
			]),
			E('div', { 'class': 'xr-grid-3c' }, [
				mkDnsTile(_('Direct DNS (ECS)'), 'direct_dns', _('Empty = Auto WAN DNS'), [
					['', _('Auto WAN DNS')],
					['223.5.5.5', 'Aliyun 223.5.5.5'],
					['https://223.5.5.5/dns-query', 'Aliyun DoH'],
					['119.29.29.29', 'DNSPod 119.29.29.29'],
					['https://1.12.12.12/dns-query', 'DNSPod DoH']
				]),
				mkDnsTile(_('Proxy DNS (No ECS)'), 'proxy_dns', 'https://1.1.1.1/dns-query', [
					['https://1.1.1.1/dns-query', 'Cloudflare DoH'],
					['https://8.8.8.8/dns-query', 'Google DoH'],
					['https://9.9.9.9/dns-query', 'Quad9 DoH'],
					['https://94.140.14.14/dns-query', 'AdGuard DoH']
				]),
				mkDnsTile(_('Fallback DNS (ECS)'), 'fallback_dns', 'https://8.8.8.8/dns-query', [
					['https://8.8.8.8/dns-query', _('Google DoH (Whitelist)')],
					['https://9.9.9.11/dns-query', _('Quad9 ECS (Whitelist)')],
					['223.5.5.5', _('Aliyun (Blacklist)')],
					['', _('WAN DNS (Blacklist)')]
				])
			]),
			E('div', { 'class': 'xr-row', 'style': 'gap:10px; align-items:center;' }, [
				E('span', { 'style': 'font-size:12px; opacity:0.75; white-space:nowrap;' }, _('Client Subnet (ECS)')),
				ecsInput,
				E('span', { 'style': 'flex:1; text-align:center; font-size:11.5px; opacity:0.72;' },
					_('Send client IP subnet to Direct/Fallback DNS for optimal CDN routing'))
			])
		]);

		/* Group 2: Static Hosts */
		let staticHostsArea = E('textarea', Object.assign({
			'class': 'cbi-input-textarea',
			'rows': 3,
			'style': 'width:100%; font-family:ui-monospace, SFMono-Regular, Consolas, Monaco, monospace; font-size:12.5px;' + (dnsState.static_hosts_enabled === '1' ? '' : ' display:none;'),
			'placeholder': 'nas.home 192.168.8.10'
		}, isGlobalMode ? { 'disabled': '' } : {}), dnsState.staticHostsText);
		staticHostsArea.addEventListener('input', () => { dnsState.staticHostsText = staticHostsArea.value; });

		let grpStaticHosts = E('div', { 'class': 'xr-grp-box' }, [
			E('div', { 'class': 'xr-row', 'style': 'justify-content:space-between; gap:10px;' }, [
				E('div', { 'class': 'xr-row', 'style': 'gap:10px;' }, [
					E('span', { 'class': 'xr-grp-title' }, _('Static Hosts')),
					xr_ui.createSwitch(dnsState.static_hosts_enabled === '1', (v) => {
						dnsState.static_hosts_enabled = v ? '1' : '0';
						staticHostsArea.style.display = v ? '' : 'none';
					}, isGlobalMode)
				]),
				E('span', { 'style': 'flex:1; text-align:center; font-size:11.5px; opacity:0.72;' },
					_('One per line: domain ip (e.g. nas.home 192.168.8.10)'))
			]),
			staticHostsArea
		]);

		/* Group 3: FakeDNS */
		let fkV4Input = E('input', Object.assign({
			'type': 'text', 'class': 'cbi-input-text', 'style': 'width:100%;',
			'placeholder': '198.18.0.0/15', 'value': dnsState.fakedns_pool_v4
		}, isGlobalMode ? { 'disabled': '' } : {}));
		fkV4Input.addEventListener('input', () => { dnsState.fakedns_pool_v4 = fkV4Input.value; });

		let fkV6Input = E('input', Object.assign({
			'type': 'text', 'class': 'cbi-input-text', 'style': 'width:100%;',
			'placeholder': 'fc00::/18', 'value': dnsState.fakedns_pool_v6
		}, isGlobalMode ? { 'disabled': '' } : {}));
		fkV6Input.addEventListener('input', () => { dnsState.fakedns_pool_v6 = fkV6Input.value; });

		let fkSizeInput = E('input', Object.assign({
			'type': 'text', 'class': 'cbi-input-text', 'style': 'width:100%;',
			'placeholder': '65535', 'value': dnsState.fakedns_pool_size
		}, isGlobalMode ? { 'disabled': '' } : {}));
		fkSizeInput.addEventListener('input', () => { dnsState.fakedns_pool_size = fkSizeInput.value; });

		let fkDomArea = E('textarea', Object.assign({
			'class': 'cbi-input-textarea', 'rows': 3,
			'style': 'width:100%; flex:1; min-height:76px; font-family:ui-monospace, SFMono-Regular, Consolas, Monaco, monospace; font-size:12.5px;',
			'placeholder': 'example.com\nfull:a.example.com'
		}, isGlobalMode ? { 'disabled': '' } : {}), dnsState.fakednsDomainsText);
		fkDomArea.addEventListener('input', () => { dnsState.fakednsDomainsText = fkDomArea.value; });

		let fkGeoPicker = xr_ui.createGeoPicker({
			getValue: () => dnsState.fakednsGeoText,
			setValue: (v) => { dnsState.fakednsGeoText = v; },
			placeholder: _('e.g. geolocation-!cn, gfw'),
			parsedTags: geoTagsData.geosite_tags || [],
			kind: 'geosite'
		});

		let fkBody = E('div', { 'style': 'display:' + (dnsState.fakedns_enabled === '1' ? 'flex' : 'none') + '; flex-direction:column; gap:10px;' }, [
			E('div', { 'class': 'xr-grid-3c' }, [
				E('div', { 'class': 'xr-field' }, [ E('span', { 'class': 'xr-field-lbl' }, _('IPv4 Pool')), fkV4Input ]),
				E('div', { 'class': 'xr-field' }, [ E('span', { 'class': 'xr-field-lbl' }, _('IPv6 Pool')), fkV6Input ]),
				E('div', { 'class': 'xr-field' }, [ E('span', { 'class': 'xr-field-lbl' }, _('Pool Size')), fkSizeInput ])
			]),
			E('div', { 'class': 'xr-grid-geo' }, [
				E('div', { 'class': 'xr-field' }, [ E('span', { 'class': 'xr-field-lbl' }, _('FakeDNS GeoSite')), fkGeoPicker ]),
				E('div', { 'class': 'xr-field' }, [ E('span', { 'class': 'xr-field-lbl' }, _('FakeDNS Custom Domains (Optional)')), fkDomArea ])
			])
		]);

		let fkTitleEl = E('span', { 'class': 'xr-grp-title' }, _('FakeDNS'));
		let grpFakeDns = E('div', { 'class': 'xr-grp-box' }, [
			E('div', { 'class': 'xr-row', 'style': 'justify-content:space-between; gap:10px;' }, [
				E('div', { 'class': 'xr-row', 'style': 'gap:10px;' }, [
					fkTitleEl,
					xr_ui.createSwitch(dnsState.fakedns_enabled === '1', (v) => {
						dnsState.fakedns_enabled = v ? '1' : '0';
						fkBody.style.display = v ? 'flex' : 'none';
					}, isGlobalMode)
				]),
				E('span', { 'style': 'flex:1; text-align:center; font-size:11.5px; opacity:0.72;' },
					_('Instantly return virtual IPs for matched proxy domains to reduce DNS latency'))
			]),
			fkBody
		]);

		/* Group 4: Transparent Proxy & Network */
		let protoSel = E('select', Object.assign({
			'class': 'cbi-input-select',
			'style': 'width:180px; height:30px; font-size:12.5px;'
		}, isGlobalMode ? { 'disabled': '' } : {}), [
			E('option', Object.assign({ 'value': 'tcp_udp' }, dnsState.proxy_protocol === 'tcp_udp' ? { 'selected': '' } : {}), _('TCP + UDP (Default)')),
			E('option', Object.assign({ 'value': 'tcp' }, dnsState.proxy_protocol === 'tcp' ? { 'selected': '' } : {}), _('TCP Only (UDP Direct in Kernel)'))
		]);
		protoSel.addEventListener('change', () => { dnsState.proxy_protocol = protoSel.value; });

		let grpNet = E('div', { 'class': 'xr-grp-box' }, [
			E('span', { 'class': 'xr-grp-title' }, _('Transparent Proxy & Network')),
			E('div', { 'class': 'xr-row', 'style': 'gap:18px; align-items:center;' }, [
				E('div', { 'class': 'xr-row', 'style': 'gap:8px; flex-wrap:nowrap;' }, [
					E('span', { 'style': 'font-size:12.5px; opacity:0.75; white-space:nowrap;' }, _('Protocol')),
					protoSel
				]),
				mkToggleCell(dnsState.proxy_router_output === '1', _('Proxy Router Local Traffic (OUTPUT)'), _('Disable on bypass-router setups if you only want to proxy LAN clients.'), (v) => { dnsState.proxy_router_output = v ? '1' : '0'; }),
				mkToggleCell(dnsState.auto_flush_ct === '1', _('Auto Flush Conntrack on Reload'), _('Run conntrack -F on reload so existing connections immediately follow updated rules.'), (v) => { dnsState.auto_flush_ct = v ? '1' : '0'; })
			])
		]);

		let saveDnsBtn = E('button', Object.assign({
			'type': 'button',
			'class': 'btn cbi-button cbi-button-save xr-btn-compact',
			'click': () => {
				/* Validate inputs */
				let dirParsed = parseDnsInput(dnsState.direct_dns, 'udp', 'local', null, null);
				if (!dirParsed) {
					xr_ui.showToast(_('Invalid Direct DNS address'), 'err');
					return;
				}
				let prxParsed = parseDnsInput(dnsState.proxy_dns, 'https', '1.1.1.1', null, '/dns-query');
				if (!prxParsed) {
					xr_ui.showToast(_('Invalid Proxy DNS address'), 'err');
					return;
				}
				let fbRaw = String(dnsState.fallback_dns || '').trim();
				let fbParsed = (!fbRaw || fbRaw === 'local' || fbRaw === 'wan')
					? { type: 'udp', server: 'local', server_port: null, path: null }
					: parseDnsInput(fbRaw, 'https', '8.8.8.8', null, '/dns-query');
				if (!fbParsed) {
					xr_ui.showToast(_('Invalid Fallback DNS address'), 'err');
					return;
				}
				let ecs = String(dnsState.client_subnet || '').trim();
				if (ecs && ecs.toLowerCase() !== 'off' && ecs.toLowerCase() !== 'auto' && !xr_ui.stubValidator.apply('ipaddr', ecs, [])) {
					xr_ui.showToast(_('Expecting: empty (auto), "off", or valid IPv4/IPv6 address'), 'err');
					return;
				}
				if (dnsState.fakedns_enabled === '1') {
					let p4 = String(dnsState.fakedns_pool_v4 || '').trim();
					let p6 = String(dnsState.fakedns_pool_v6 || '').trim();
					let psz = String(dnsState.fakedns_pool_size || '').trim();
					if (p4 && !xr_ui.stubValidator.apply('cidr4', p4, [])) {
						xr_ui.showToast(_('Invalid FakeDNS IPv4 Pool CIDR'), 'err');
						return;
					}
					if (p6 && !xr_ui.stubValidator.apply('cidr6', p6, [])) {
						xr_ui.showToast(_('Invalid FakeDNS IPv6 Pool CIDR'), 'err');
						return;
					}
					if (psz && (!/^\d+$/.test(psz) || parseInt(psz, 10) < 1 || parseInt(psz, 10) > 65535)) {
						xr_ui.showToast(_('FakeDNS Pool Size must be 1-65535'), 'err');
						return;
					}
				}

				saveDnsBtn.disabled = true;
				let fkGeoList = splitTokens(dnsState.fakednsGeoText).map((s) => s.startsWith('geosite:') ? s : ('geosite:' + s));
				let fkDomList = splitTokens(dnsState.fakednsDomainsText);
				let fkMerged = Array.from(new Set([...fkGeoList, ...fkDomList]));

				xr_ui.callConfigWrite('save_dns_adv', {
					dns_redirect: dnsState.dns_redirect,
					ipv6_support: dnsState.ipv6_support,
					proxy_protocol: dnsState.proxy_protocol,
					proxy_router_output: dnsState.proxy_router_output,
					auto_flush_ct: dnsState.auto_flush_ct,
					direct_dns: dnsState.direct_dns,
					proxy_dns: dnsState.proxy_dns,
					fallback_dns: dnsState.fallback_dns,
					client_subnet: ecs,
					proxy_dns_ipv4_only: dnsState.proxy_dns_ipv4_only,
					static_hosts_enabled: dnsState.static_hosts_enabled,
					static_hosts: splitLines(dnsState.staticHostsText),
					fakedns_enabled: dnsState.fakedns_enabled,
					fakedns_pool_v4: String(dnsState.fakedns_pool_v4 || '').trim(),
					fakedns_pool_v6: String(dnsState.fakedns_pool_v6 || '').trim(),
					fakedns_pool_size: String(dnsState.fakedns_pool_size || '').trim(),
					fakedns_domains: fkMerged
				}).then((res) => {
					saveDnsBtn.disabled = false;
					if (res && res.ok === false) {
						xr_ui.showToast(res.error || _('Save failed'), 'err');
						return;
					}
					xr_ui.showToast(_('DNS & Network settings saved') + xr_ui.applyModeHint(res && res.apply_mode), 'ok');
				}).catch((err) => {
					saveDnsBtn.disabled = false;
					xr_ui.showToast(String(err), 'err');
				});
			}
		}, isGlobalMode ? { 'disabled': '' } : {}), _('Save & Apply'));

		rootChildren.push(E('div', { 'class': 'xr-card', 'style': 'margin-bottom:14px; gap:12px; padding:14px 16px;' }, [
			E('div', { 'class': 'xr-card-head', 'style': 'padding-bottom:10px;' }, [
				E('span', {}, _('DNS & Network Settings')),
				saveDnsBtn
			]),
			grpDns,
			grpStaticHosts,
			grpFakeDns,
			grpNet
		]));

		/* === 3. Unified Categorized Routing Rules Card === */
		let ruleSearchVal = '';
		let rulesBodyWrap = E('div', { 'style': 'display:flex; flex-direction:column; gap:12px;' });
		let ruleSubDraft = readAllRuleSubs();
		let ruleSubDeletedIds = new Set();
		let ruleSubDirty = false;
		let subRevision = ruleSubResp.revision;
		let geoRevision = ruleSubResp.geo_revision;
		let ruleSubBusy = false;
		let fallbackGeoSrc = uci.get('xroute', 'config', 'geodata_source') || 'xtls';
		let savedGeoSrc = {
			geoip: uci.get('xroute', 'config', 'geoip_source') || fallbackGeoSrc,
			geosite: uci.get('xroute', 'config', 'geosite_source') || fallbackGeoSrc
		};
		let geoDraftSrc = { geoip: savedGeoSrc.geoip, geosite: savedGeoSrc.geosite };
		let geoRuleDraft = {};
		let readGeoRuleDefaults = () => {
			let map = {};
			readAllRules().forEach((r) => {
				if (classifyRule(r) === 'geodata')
					map[r.id] = r.enabled;
			});
			return map;
		};
		geoRuleDraft = readGeoRuleDefaults();
		let geoDirty = false;
		let geoSaving = false;
		let geoSrcUpdating = { geoip: false, geosite: false };

		let collectActiveTagsByKind = (kind) => {
			let set = new Set();
			readAllRules().forEach((r) => {
				let en = (classifyRule(r) === 'geodata' && geoRuleDraft[r.id] !== undefined) ? geoRuleDraft[r.id] : r.enabled;
				if (en !== '1') return;
				if (kind === 'geoip') {
					(r.geoip || []).forEach((t) => set.add(t));
					if (r.dns_fallback === '1')
						(r.dns_expected_geoip || []).forEach((t) => set.add(String(t).replace(/^geoip:/i, '')));
				} else {
					(r.geosite || []).forEach((t) => set.add(t));
					(r.domains || []).forEach((d) => {
						if (String(d).toLowerCase().startsWith('geosite:'))
							set.add(String(d).slice(8));
					});
				}
			});
			if (kind === 'geosite' && uci.get('xroute', 'dns', 'fakedns_enabled') === '1') {
				toList(uci.get('xroute', 'dns', 'fakedns_domains')).forEach((d) => {
					if (String(d).toLowerCase().startsWith('geosite:'))
						set.add(String(d).slice(8));
				});
			}
			return Array.from(set);
		};

		let startGeoDownload = (kind, targetSrc) => {
			geoSrcUpdating[kind] = true;
			renderRulesSections();
			let pollGeo = (tries) => {
				if (tries > 120) {
					geoSrcUpdating[kind] = false;
					xr_ui.showToast(kind.toUpperCase() + ' ' + _('update timed out'), 'err');
					renderRulesSections();
					return;
				}
				setTimeout(() => {
					L.resolveDefault(xr_ui.callResVersion(kind), {}).then((info) => {
						if (info && info.update_state && info.update_state !== 'running') {
							geoSrcUpdating[kind] = false;
							if (info.update_state === 'done' || info.update_state === 'uptodate')
								xr_ui.showToast(kind.toUpperCase() + ' (' + xr_ui.getGeoSourceShortLabel(targetSrc) + ') ' + (info.update_state === 'uptodate' ? _('already up to date') : _('updated')), 'ok');
							else
								xr_ui.showToast(kind.toUpperCase() + ' ' + _('update failed, check logs'), 'err');
							if (!geoSrcUpdating.geoip && !geoSrcUpdating.geosite)
								reloadRulesFromUci();
							else
								renderRulesSections();
						} else {
							pollGeo(tries + 1);
						}
					}).catch(() => pollGeo(tries + 1));
				}, 1500);
			};
			return L.resolveDefault(xr_ui.callResUpdate(kind, navigator.language || '', '1', targetSrc), {}).then((res) => {
				if (res && res.async) {
					xr_ui.showToast(_('Downloading %s from %s...').format(kind.toUpperCase(), xr_ui.getGeoSourceShortLabel(targetSrc)), 'ok');
					pollGeo(0);
				} else {
					geoSrcUpdating[kind] = false;
					if (res && (res.status === 0 || res.status === 3))
						xr_ui.showToast(kind.toUpperCase() + ' ' + _('updated'), 'ok');
					else
						xr_ui.showToast(kind.toUpperCase() + ' ' + _('update failed, check logs'), 'err');
					if (!geoSrcUpdating.geoip && !geoSrcUpdating.geosite)
						reloadRulesFromUci();
					else
						renderRulesSections();
				}
			}).catch((err) => {
				geoSrcUpdating[kind] = false;
				xr_ui.showToast(String(err), 'err');
				renderRulesSections();
			});
		};

		let onGeoSourceSelectChange = (kind, nextSrc, selEl) => {
			let curRegion = uci.get('xroute', 'config', 'routing_preset') || '';
			let presetLabels = xr_ui.getPresetLabels();
			let regionName = presetLabels[curRegion] || curRegion || _('Current Region');
			let evalRes = xr_ui.evaluateGeoSourceSwitch(kind, nextSrc, curRegion, collectActiveTagsByKind(kind));
			if (evalRes.blocked) {
				selEl.value = geoDraftSrc[kind];
				ui.showModal(_('Cannot Switch GeoData Source'), [
					E('p', { 'style': 'color:#cf222e; font-weight:600;' },
						_('Current region (%s) strictly requires %s, which is not included in %s.').format(
							regionName,
							evalRes.requiredTags.map((t) => kind + ':' + t).join(', '),
							evalRes.meta ? evalRes.meta.name : nextSrc
						)),
					E('p', {}, _('Please switch to a compatible region on the Home page first before selecting this GeoData source.')),
					E('div', { 'class': 'right', 'style': 'margin-top:12px;' }, [
						E('button', { 'type': 'button', 'class': 'btn cbi-button-action', 'click': ui.hideModal }, _('OK'))
					])
				]);
				return;
			}
			geoDraftSrc[kind] = nextSrc;
			geoDirty = true;
			renderRulesSections();
		};

		let commitGeoSection = () => {
			if (geoSaving || geoSrcUpdating.geoip || geoSrcUpdating.geosite) return;
			let ipChanged = (geoDraftSrc.geoip !== savedGeoSrc.geoip);
			let gsChanged = (geoDraftSrc.geosite !== savedGeoSrc.geosite);
			let curRegion = uci.get('xroute', 'config', 'routing_preset') || '';
			let warnLines = [];
			let sizeWarn = false;
			let switchSummary = [];

			if (ipChanged) {
				let ev = xr_ui.evaluateGeoSourceSwitch('geoip', geoDraftSrc.geoip, curRegion, collectActiveTagsByKind('geoip'));
				switchSummary.push(`GeoIP → ${ev.meta ? ev.meta.name : geoDraftSrc.geoip} (~${ev.meta ? ev.meta.sizeMb : '?'} MB)`);
				if (ev.missingTags.length)
					warnLines.push(ev.missingTags.map((t) => 'geoip:' + t).join(', '));
			}
			if (gsChanged) {
				let ev = xr_ui.evaluateGeoSourceSwitch('geosite', geoDraftSrc.geosite, curRegion, collectActiveTagsByKind('geosite'));
				switchSummary.push(`GeoSite → ${ev.meta ? ev.meta.name : geoDraftSrc.geosite} (~${ev.meta ? ev.meta.sizeMb : '?'} MB)`);
				if (ev.largeWarn) sizeWarn = true;
				if (ev.missingTags.length)
					warnLines.push(ev.missingTags.map((t) => 'geosite:' + t).join(', '));
			}

			let doApplyGeo = () => {
				geoSaving = true;
				renderRulesSections();
				xr_ui.callConfigWrite('save_geodata', {
					revision: geoRevision,
					geoip_source: geoDraftSrc.geoip,
					geosite_source: geoDraftSrc.geosite,
					rules: geoRuleDraft,
					skip_reload: (ipChanged || gsChanged) ? '1' : '0'
				}).then((res) => {
					geoSaving = false;
					if (res && res.ok === false) {
						xr_ui.showToast(res.error || _('Save failed'), 'err');
						renderRulesSections();
						return;
					}
					geoRevision = res && res.revision;
					savedGeoSrc = { geoip: geoDraftSrc.geoip, geosite: geoDraftSrc.geosite };
					geoDirty = false;
					if (ipChanged || gsChanged) {
						if (ipChanged) startGeoDownload('geoip', savedGeoSrc.geoip);
						if (gsChanged) startGeoDownload('geosite', savedGeoSrc.geosite);
						renderRulesSections();
						return;
					}
					xr_ui.showToast(_('GeoData settings saved') + xr_ui.applyModeHint(res && res.apply_mode), 'ok');
					return reloadRulesFromUci();
				}).catch((err) => {
					geoSaving = false;
					xr_ui.showToast(String(err), 'err');
					renderRulesSections();
				});
			};

			if (warnLines.length || sizeWarn) {
				let nodes = [
					E('p', {}, _('Apply GeoData changes (%s) now?').format(switchSummary.join(' ; ')))
				];
				if (sizeWarn) {
					nodes.push(E('div', { 'class': 'alert-message warning', 'style': 'margin:8px 0; font-size:12.5px;' },
						_('Warning: this full GeoSite file is ~90.6 MB uncompressed. Ensure your router has enough flash storage and RAM.')));
				}
				if (warnLines.length) {
					nodes.push(E('div', { 'class': 'alert-message warning', 'style': 'margin:8px 0; font-size:12.5px;' }, [
						E('strong', {}, _('Non-mandatory active tags missing in target source') + ': '),
						E('span', {}, warnLines.join(', ') + '. ' + _('Switching is allowed, and you can edit affected rules afterward.'))
					]));
				}
				ui.showModal(_('Confirm GeoData Source Switch'), [
					...nodes,
					E('div', { 'class': 'right', 'style': 'margin-top:14px; display:flex; gap:8px; justify-content:flex-end;' }, [
						E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, _('Cancel')),
						E('button', { 'type': 'button', 'class': 'btn cbi-button cbi-button-save', 'click': () => { ui.hideModal(); doApplyGeo(); } }, _('Confirm & Download'))
					])
				]);
				return;
			}
			doApplyGeo();
		};

		let refreshSeq = 0;
		let reloadRulesFromUci = () => {
			const seq = ++refreshSeq;
			uci.unload('xroute');
			return Promise.all([
				uci.load('xroute'),
				L.resolveDefault(xr_ui.callRuleSubsStatus(), { items: [], stats: {}, compiled: null }),
				L.resolveDefault(xr_ui.callGeoDataTags(), { geoip_tags: [], geosite_tags: [], unsupported: [] })
			]).then((res) => {
				if (seq !== refreshSeq) return;
				ruleSubResp = res[1] || {};
				ruleSubStats = ruleSubResp.stats || {};
				ruleSubCompiled = ruleSubResp.compiled || null;
				geoTagsData = res[2] || { geoip_tags: [], geosite_tags: [], unsupported: [] };
				if (geoTagsData && geoTagsData.catalog)
					xr_ui.applyGeoCatalog(geoTagsData.catalog);
				if (!ruleSubDirty) {
					subRevision = ruleSubResp.revision;
					ruleSubDraft = readAllRuleSubs();
					ruleSubDeletedIds = new Set();
					ruleSubDirty = false;
				}
				let fbG = uci.get('xroute', 'config', 'geodata_source') || 'xtls';
				savedGeoSrc = {
					geoip: uci.get('xroute', 'config', 'geoip_source') || fbG,
					geosite: uci.get('xroute', 'config', 'geosite_source') || fbG
				};
				if (!geoDirty) {
					geoRevision = ruleSubResp.geo_revision;
					geoDraftSrc = { geoip: savedGeoSrc.geoip, geosite: savedGeoSrc.geosite };
					geoRuleDraft = readGeoRuleDefaults();
					geoDirty = false;
				}
				proxyNodes = xr_ui.getProxyNodesMap('xroute');
				renderGeoWarnBanner();
				renderRulesSections();
			});
		};

		let commitAndCompileRuleSubs = (fetchAll) => {
			if (ruleSubBusy) return Promise.resolve();
			ruleSubBusy = true;
			renderRulesSections();
			xr_ui.showToast(fetchAll ? _('Updating & compiling subscription rules...') : _('Saving & compiling subscription rules...'), 'ok');
			return xr_ui.callConfigWrite('save_rule_subs', {
				revision: subRevision,
				items: ruleSubDraft,
				delete_ids: Array.from(ruleSubDeletedIds),
				fetch_all: fetchAll ? '1' : '0'
			}).then((r) => {
				if (r && r.ok) {
					let c = r.compiled || {};
					let domCnt = ((c.geosite && c.geosite.total) || 0);
					let ipCnt = ((c.nft && c.nft.total) || 0);
					xr_ui.showToast(_('Compiled %d domains (GeoData) & %d IPs (NFT)').format(domCnt, ipCnt) + xr_ui.applyModeHint(r.apply_mode), 'ok');
				} else {
					xr_ui.showToast((r && r.error) || _('Subscription update failed. Check the log.'), 'err');
				}
				if (r && (r.saved || r.ok)) ruleSubDirty = false;
				return reloadRulesFromUci();
			}).catch((err) => {
				xr_ui.showToast(String(err), 'err');
			}).finally(() => {
				ruleSubBusy = false;
				renderRulesSections();
			});
		};

		let parseRuleDomainToken = (raw) => {
			let s = String(raw || '').trim();
			if (!s) return null;
			let low = s.toLowerCase();
			if (low.startsWith('full:')) return { kind: 'full', value: s.slice(5).trim() };
			if (low.startsWith('domain:')) return { kind: 'domain', value: s.slice(7).trim() };
			if (low.startsWith('keyword:')) return { kind: 'keyword', value: s.slice(8).trim() };
			if (low.startsWith('regexp:')) return { kind: 'regexp', value: s.slice(7).trim() };
			if (low.startsWith('geosite:')) return { kind: 'geosite', value: s.slice(8).trim() };
			return { kind: 'domain', value: s };
		};

		let ruleKindMeta = (kind) => {
			switch (kind) {
			case 'full':     return { badge: 'FULL', cls: '' };
			case 'domain':   return { badge: 'DOMAIN', cls: '' };
			case 'keyword':  return { badge: 'KEYWORD', cls: '' };
			case 'regexp':   return { badge: 'REGEXP', cls: '' };
			case 'geosite':  return { badge: 'GEOSITE', cls: 'geo' };
			case 'geoip':    return { badge: 'GEOIP', cls: 'geo' };
			case 'ip_cidr':  return { badge: 'IP-CIDR', cls: 'ip' };
			case 'port':     return { badge: 'PORT', cls: 'l4' };
			case 'protocol': return { badge: 'PROTOCOL', cls: 'l4' };
			case 'network':  return { badge: 'NETWORK', cls: 'l4' };
			default:         return { badge: String(kind || '').toUpperCase(), cls: '' };
			}
		};

		let openSubPreviewModal = (sub) => {
			let st = { loading: true, fetching: false, tab: 'domains', query: '', limit: 200, data: null };
			let bodyWrap = E('div', {});

			let selectedPolicy = subPolicies.find(([id]) => id === (sub.policy || 'proxy'));
			let polTxt = selectedPolicy ? selectedPolicy[1] : (proxyNodes[sub.policy] || sub.policy);

			let renderCardsList = (listEl, cntEl, curArr) => {
				let ql = (st.query || '').trim().toLowerCase();
				let fl = ql ? curArr.filter((l) => l.toLowerCase().includes(ql)) : curArr;
				let slice = fl.slice(0, st.limit);
				let nodes = slice.length ? slice.map((raw) => {
					let item = (st.tab === 'ips')
						? { kind: 'ip_cidr', value: String(raw || '').trim() }
						: (parseRuleDomainToken(raw) || { kind: 'domain', value: String(raw || '').trim() });
					let km = ruleKindMeta(item.kind);
					return E('div', { 'class': 'xr-re-card' }, [
						E('div', { 'class': 'xr-re-card-main' }, [
							E('div', { 'class': 'xr-re-val' }, item.value),
							E('div', { 'class': 'xr-re-meta' }, [
								E('span', { 'class': 'xr-re-type' + (km.cls ? (' ' + km.cls) : '') }, km.badge),
								E('span', { 'class': 'xr-re-pol' }, polTxt)
							])
						])
					]);
				}) : [E('div', { 'style': 'padding:28px; text-align:center; opacity:0.6; font-size:12.5px;' }, _('No matching entries'))];

				if (fl.length > st.limit) {
					nodes.push(E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-neutral xr-btn-compact',
						'style': 'align-self:center; margin-top:4px;',
						'click': () => { st.limit += 200; renderCardsList(listEl, cntEl, curArr); }
					}, _('Load More') + ` (+200 / ${fl.length - st.limit})`));
				}
				dom.content(listEl, nodes);
				if (cntEl)
					cntEl.textContent = _('Showing %d / %d').format(Math.min(slice.length, fl.length), fl.length) + (st.data && st.data.updated_at ? (' · ' + st.data.updated_at) : '');
			};

			let renderBody = () => {
				let pd = st.data;
				let domArr = (pd && Array.isArray(pd.domains_list)) ? pd.domains_list : [];
				let ipArr = (pd && Array.isArray(pd.ips_list)) ? pd.ips_list : [];
				let curArr = (st.tab === 'ips') ? ipArr : domArr;

				let engBar = E('div', { 'class': 'xr-re-engbar', 'style': 'margin-top:0;' }, [
					E('button', {
						'type': 'button',
						'class': 'xr-re-engtab' + (st.tab === 'domains' ? ' active' : ''),
						'click': () => { st.tab = 'domains'; st.limit = 200; renderBody(); }
					}, 'Xray · ' + _('Domains') + ` (${pd ? (pd.domains || 0) : 0})`),
					E('button', {
						'type': 'button',
						'class': 'xr-re-engtab' + (st.tab === 'ips' ? ' active' : ''),
						'click': () => { st.tab = 'ips'; st.limit = 200; renderBody(); }
					}, 'NFT · ' + _('IP / CIDR') + ` (${pd ? (pd.ips || 0) : 0})`)
				]);

				let fetchBtn = E('button', Object.assign({
					'type': 'button',
					'class': 'btn cbi-button cbi-button-action xr-btn-compact',
					'click': () => {
						if (st.fetching) return;
						st.fetching = true;
						renderBody();
						xr_ui.showToast(_('Fetching & converting rule subscription...'), 'ok');
						xr_ui.callUpdateRuleSubs(sub.id, '0').then((ur) => {
							if (ur && ur.ok)
								xr_ui.showToast(_('Converted %d domains, %d IPs').format(ur.domains || 0, ur.ips || 0), 'ok');
							else
								xr_ui.showToast(_('Subscription fetch failed; check logs.'), 'err');
							reloadRulesFromUci();
							return loadPreview();
						}).catch(() => {
							xr_ui.showToast(_('Subscription fetch failed; check logs.'), 'err');
						}).finally(() => {
							st.fetching = false;
							renderBody();
						});
					}
				}, st.fetching ? { 'disabled': '' } : {}), st.fetching ? '...' : (pd && pd.cached ? _('Refresh') : _('Fetch & Preview')));

				let contentEl;
				if (st.loading) {
					contentEl = E('div', { 'style': 'padding:32px; text-align:center; font-size:12.5px; opacity:0.65;' }, _('Loading...'));
				} else if (pd && pd.cached) {
					let listEl = E('div', { 'class': 'xr-re-list', 'style': 'height:360px;' });
					let cntEl = E('span', { 'style': 'font-size:11.5px; opacity:0.72;' });
					let filterInp = E('input', {
						'type': 'search',
						'class': 'cbi-input-text',
						'style': 'flex:1; min-width:160px; height:30px; font-size:12.5px;',
						'placeholder': _('Filter rules...'),
						'value': st.query
					});
					filterInp.addEventListener('input', () => {
						st.query = filterInp.value;
						st.limit = 200;
						renderCardsList(listEl, cntEl, curArr);
					});
					renderCardsList(listEl, cntEl, curArr);
					contentEl = E('div', { 'class': 'xr-re-pane' }, [
						E('div', { 'class': 'xr-row', 'style': 'gap:8px;' }, [
							filterInp,
							E('span', { 'class': 'xr-badge xr-badge-muted' }, polTxt),
							fetchBtn
						]),
						listEl,
						E('div', { 'style': 'display:flex; justify-content:space-between; font-size:11.5px; opacity:0.72;' }, [
							cntEl,
							(st.tab === 'ips' ? pd.truncated_ips : pd.truncated_domains) ? E('span', {}, _('Preview capped at 2500 lines')) : ''
						])
					]);
				} else {
					contentEl = E('div', { 'class': 'xr-re-pane', 'style': 'padding:28px; align-items:center; text-align:center;' }, [
						E('div', { 'style': 'font-size:12.5px; opacity:0.72;' },
							_('No local cache yet. Click "Fetch & Preview" to download and inspect converted rules without changing enabled state.')),
						fetchBtn
					]);
				}

				dom.content(bodyWrap, [ engBar, contentEl ]);
			};

			let loadPreview = () => {
				st.loading = true;
				renderBody();
				return L.resolveDefault(xr_ui.callRuleSubPreview(sub.id), { ok: false, cached: false, domains_list: [], ips_list: [] }).then((res) => {
					st.loading = false;
					st.data = (res && res.ok) ? res : { ok: false, cached: false, domains_list: [], ips_list: [] };
					if (st.data.cached && !(st.data.domains_list && st.data.domains_list.length) && (st.data.ips_list && st.data.ips_list.length))
						st.tab = 'ips';
					renderBody();
				});
			};

			loadPreview();
			let mEl = ui.showModal(_('Preview Subscription') + ': ' + xr_ui.translateRuleLabel(sub.label), [
				bodyWrap,
				E('div', { 'class': 'right', 'style': 'margin-top:12px; display:flex; justify-content:flex-end;' }, [
					E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, _('Close'))
				])
			]);
			if (mEl) {
				mEl.style.maxWidth = '760px';
				mEl.style.width = '94vw';
			}
		};

		let subPolicies = [['direct', _('Direct')], ['proxy', _('Proxy')], ['reject', _('Block')]];
		let routePolicies = (engine) => engine === 'nft' ? [
			['direct-out', _('Direct'), 'ok'],
			['proxy-out', _('Main Proxy'), 'info'],
			['block-out', _('Drop'), 'err'],
			['nft-reject', _('Reject'), 'warn'],
			['nft-dnat', _('Address Forwarding (DNAT)'), 'purple']
		] : [
			['direct-out', _('Direct'), 'ok'],
			['proxy-out', _('Main Proxy'), 'info'],
			['block-out', _('Block'), 'err'],
			['auto', _('Auto'), 'muted']
		];
		let openSubEditModal = (sub) => {
			let isNew = !sub;
			let form = sub ? {
				id: sub.id,
				label: sub.label || '',
				enabled: sub.enabled || '0',
				policy: String(sub.policy || 'proxy'),
				url: (sub.url && sub.url[0]) ? sub.url[0] : ''
			} : {
				id: '',
				label: '',
				enabled: '1',
				policy: 'proxy',
				url: ''
			};

			let lblInp = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'style': 'width:100%;', 'placeholder': _('e.g. Steam Download CDN'), 'value': form.label });
			lblInp.addEventListener('input', () => { form.label = lblInp.value; });

			let polSel = xr_ui.createOutboundSelect(subPolicies, proxyNodes, form.policy);
			polSel.addEventListener('change', () => { form.policy = polSel.value; });

			let urlInp = E('input', {
				'type': 'text',
				'class': 'cbi-input-text',
				'style': 'width:100%; font-family:ui-monospace, SFMono-Regular, Consolas, Monaco, monospace; font-size:12px;',
				'placeholder': 'https://raw.githubusercontent.com/.../rules.list',
				'value': form.url
			});
			urlInp.addEventListener('input', () => { form.url = urlInp.value; });

			let saveSubBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-save',
				'click': () => {
					let u = String(form.url || '').trim();
					if (!u) {
						xr_ui.showToast(_('Please enter a rule subscription URL.'), 'err');
						return;
					}
					if (!form.policy) {
						xr_ui.showToast(_('Select proxy node'), 'err');
						return;
					}
					let lbl = String(form.label || '').trim() || _('Custom Subscription');
					if (isNew) {
						ruleSubDraft.push({ id: '', label: lbl, enabled: form.enabled, policy: form.policy, url: [u] });
					} else {
						sub.label = lbl;
						sub.enabled = form.enabled;
						sub.policy = form.policy;
						sub.url = [u];
					}
					ruleSubDirty = true;
					ui.hideModal();
					renderRulesSections();
					xr_ui.showToast(_('Staged change; click "Save & Apply" to compile and load.'), 'ok');
				}
			}, _('Confirm'));

			let mEl = ui.showModal(isNew ? _('Add Subscription Rule') : _('Edit Subscription Rule'), [
				E('div', { 'class': 'xr-modal-sec' }, [
					E('div', { 'class': 'xr-modal-sec-title' }, [
						E('span', {}, _('Basic Settings')),
						E('div', { 'class': 'xr-row', 'style': 'gap:6px; font-weight:500; color:inherit;' }, [
							E('span', { 'style': 'font-size:12px;' }, _('Enable')),
							xr_ui.createSwitch(form.enabled === '1', (v) => { form.enabled = v ? '1' : '0'; })
						])
					]),
					E('div', { 'class': 'xr-grid-2c' }, [
						E('div', { 'class': 'xr-field' }, [ E('span', { 'class': 'xr-field-lbl' }, _('Rule Name')), lblInp ]),
						E('div', { 'class': 'xr-field' }, [ E('span', { 'class': 'xr-field-lbl' }, _('Policy')), polSel ])
					])
				]),
				E('div', { 'class': 'xr-modal-sec' }, [
					E('div', { 'class': 'xr-modal-sec-title' }, [
						E('span', {}, _('Rule Subscription URL (Auto-Convert)')),
						E('span', { 'style': 'font-size:11px; opacity:0.65; font-weight:400; color:inherit;' }, _('Domains → GeoData .dat · IPs → Kernel NFT'))
					]),
					E('div', { 'class': 'xr-field' }, [
						urlInp,
						E('span', { 'style': 'font-size:11.5px; opacity:0.7;' },
							_('One URL per subscription rule. Click "Save & Apply" after editing to compile into GeoData (.dat) and kernel nftables sets.'))
					])
				]),
				E('div', { 'class': 'right', 'style': 'margin-top:12px; display:flex; gap:8px; justify-content:flex-end;' }, [
					E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, _('Cancel')),
					saveSubBtn
				])
			]);
			if (mEl) {
				mEl.style.maxWidth = '660px';
				mEl.style.width = '94vw';
			}
		};

		let isIpOrCidrToken = (s) => {
			let [ip, prefix, extra] = s.split('/');
			if (extra !== undefined || (prefix !== undefined && !/^\d{1,3}$/.test(prefix)))
				return false;
			if (/^(\d{1,3}\.){3}\d{1,3}$/.test(ip))
				return (prefix === undefined || Number(prefix) <= 32) && ip.split('.').every((part) => Number(part) <= 255);
			if (!ip.includes(':') || !/^[0-9a-f:.]+$/i.test(ip) || (prefix !== undefined && Number(prefix) > 128))
				return false;
			try { return !!new URL('http://[' + ip + ']').hostname; }
			catch (error) { return false; }
		};

		let openRuleModal = (rule, mode) => {
			let isNew = !rule;
			let initMode = mode || (rule ? classifyRule(rule) : 'custom');
			let initLines = [];
			if (rule) {
				if (rule.engine === 'xray') {
					(rule.geosite || []).forEach((v) => { if (v) initLines.push('geosite:' + v); });
					(rule.domains || []).forEach((d) => { if (d) initLines.push(d); });
				}
				(rule.geoip || []).forEach((v) => { if (v) initLines.push('geoip:' + v); });
				(rule.ip_cidr || []).forEach((v) => { if (v) initLines.push(v); });
			}

			let hasInitDns = !!(rule && ((rule.dns_server && rule.dns_server !== 'auto') || rule.dns_fallback === '1' || (rule.dns_expected_geoip && rule.dns_expected_geoip.length)));
			let target = (rule && rule.dnat_target) || '';
			let targetParts = /^(\[[0-9a-f:]+\]|(?:\d{1,3}\.){3}\d{1,3}|self)(?::(\d+))?$/i.exec(target);
			let targetAddress = targetParts ? targetParts[1].replace(/^\[|\]$/g, '') : target;
			let targetsSender = targetAddress.toLowerCase() === 'self';

			let rm = rule ? {
				mode: initMode,
				id: rule.id,
				label: rule.label,
				enabled: rule.enabled,
				engine: rule.engine,
				outbound: (rule.action === 'nft_reject' || rule.outbound === 'nft-reject')
					? 'nft-reject'
					: ((rule.action === 'dnat' || rule.outbound === 'nft-dnat')
						? 'nft-dnat'
						: ((rule.action === 'reject' || rule.outbound === 'block-out') ? 'block-out' : rule.outbound)),
				dnatSelf: targetsSender,
				dnatAddress: targetsSender ? '' : targetAddress,
				dnatPort: targetParts && targetParts[2] || '',
				portText: (rule.port || []).join(', '),
				network: (rule.network === 'tcp' || rule.network === 'udp') ? rule.network : '',
				protocols: (rule.protocol || []).map((x) => String(x).trim().toLowerCase()).filter(Boolean),
				contentText: initLines.join('\n'),
				useDnsOpt: hasInitDns,
				dns_server: rule.dns_server || 'auto',
				dns_fallback: rule.dns_fallback || '0',
				dns_geoip_match: rule.dns_geoip_match || '1',
				expGeoText: (rule.dns_expected_geoip || []).join(','),
				localPath: rule.rule_list_path || '',
				hasRuleUrls: !!(rule.rule_list_url || []).length,
				datTagsText: (rule.rule_dat_tags || []).join(',')
			} : {
				mode: initMode,
				id: '',
				label: '',
				enabled: '1',
				engine: 'xray',
				outbound: 'proxy-out',
				dnatSelf: false,
				dnatAddress: '',
				dnatPort: '',
				portText: '',
				network: '',
				protocols: [],
				contentText: '',
				useDnsOpt: false,
				dns_server: 'auto',
				dns_fallback: '0',
				dns_geoip_match: '1',
				expGeoText: '',
				localPath: '',
				datTagsText: ''
			};

			let isCustomMode = (rm.mode === 'custom');
			let isGeoMode = (rm.mode === 'geodata');
			/* Existing rules cannot switch between XRAY and NFT */
			let canSwitchEngine = isNew;
			let helperVal = '';

			let pickDefaultHelperType = () => {
				if (rm.engine === 'nft') {
					if (rm.outbound === 'nft-dnat') return 'ip_cidr';
					if (isGeoMode || (rule && (rule.geoip || []).length && !(rule.ip_cidr || []).length)) return 'geoip';
					return 'ip_cidr';
				}
				if (isGeoMode || (rule && (rule.geosite || []).length && !(rule.domains || []).length)) return 'geosite';
				return 'domain';
			};
			let helperType = pickDefaultHelperType();

			let getHelperTypes = () => {
				if (rm.engine === 'nft') {
					return [
						['ip_cidr', _('IP / CIDR')],
						['geoip', _('GeoIP Database (geoip:)')]
					];
				}
				return [
					['domain', _('Domain Suffix (domain:)')],
					['full', _('Exact Domain (full:)')],
					['keyword', _('Domain Keyword (keyword:)')],
					['regexp', _('Domain Regex (regexp:)')],
					['geosite', _('GeoSite Database (geosite:)')],
					['geoip', _('GeoIP Database (geoip:)')],
					['ip_cidr', _('IP / CIDR')]
				];
			};

			let toggleCommaToken = (curStr, tok) => {
				let arr = splitTokens(curStr);
				let low = String(tok || '').toLowerCase();
				let idx = arr.findIndex((x) => x.toLowerCase() === low);
				if (idx >= 0) arr.splice(idx, 1);
				else arr.push(tok);
				return arr.join(', ');
			};

			let appendHelperToContent = (silent) => {
				let raw = String(helperVal || '').trim();
				if (!raw) {
					if (!silent) xr_ui.showToast(_('Please enter content to add.'), 'err');
					return false;
				}
				let tokens = (helperType === 'regexp') ? [raw] : splitTokens(raw);
				let existingLines = splitLines(rm.contentText);
				let existing = new Set(existingLines);
				let added = false;

				tokens.forEach((rawT) => {
					let v = rawT.trim();
					if (!v) return;
					let prefix = helperType === 'ip_cidr' ? '' : helperType + ':';
					if (prefix && v.toLowerCase().startsWith(prefix))
						v = v.slice(prefix.length).trim();
					let formatted = prefix + v;
					if (v && !existing.has(formatted)) {
						existingLines.push(formatted);
						existing.add(formatted);
						added = true;
					}
				});

				if (!added && !silent) {
					xr_ui.showToast(_('Rule already exists'), 'err');
					return false;
				}
				rm.contentText = existingLines.join('\n');
				helperVal = '';
				return true;
			};

			let modalTitle = isCustomMode
				? (rm.id ? _('Edit Routing Rule') : _('Add Routing Rule'))
				: (isGeoMode ? _('Edit GeoData Rule') : _('Edit System Rule'));

			let dynamicWrap = E('div', {});

			let renderModalBody = () => {
				let helperTypes = getHelperTypes();
				if (!helperTypes.some((x) => x[0] === helperType))
					helperType = helperTypes[0][0];

				if (rm.engine === 'nft' && rm.outbound === 'auto')
					rm.outbound = 'proxy-out';
				if (rm.engine !== 'nft' && (rm.outbound === 'nft-reject' || rm.outbound === 'nft-dnat'))
					rm.outbound = (rm.outbound === 'nft-reject') ? 'block-out' : 'proxy-out';

				/* Row 1: Rule Name + Enable switch */
				let labelInput = E('input', {
					'type': 'text',
					'class': 'cbi-input-text',
					'style': 'flex:1; min-width:0;',
					'aria-label': _('Rule Name'),
					'placeholder': _('e.g. My Direct Sites'),
					'value': rm.label
				});
				labelInput.addEventListener('input', () => { rm.label = labelInput.value; });

				let row1 = E('div', { 'class': 'xr-vn-row' }, [
					E('span', { 'class': 'xr-vn-lbl' }, _('Rule Name')),
					E('div', { 'class': 'xr-row', 'style': 'gap:10px; flex-wrap:nowrap;' }, [
						labelInput,
						E('div', { 'class': 'xr-row', 'style': 'gap:6px; flex-shrink:0;' }, [
							E('span', { 'style': 'font-size:12px; opacity:0.8;' }, _('Enable')),
							xr_ui.createSwitch(rm.enabled === '1', (v) => { rm.enabled = v ? '1' : '0'; })
						])
					])
				]);

				/* Row 2: Rule Engine (XRAY / NFT) + Tips */
				let engBar = E('div', { 'class': 'xr-re-engbar' }, [
					['xray', 'XRAY'],
					['nft', 'NFT']
				].map(([eng, lbl]) => {
					let active = (rm.engine === eng);
					let dis = (!canSwitchEngine && !active);
					return E('button', Object.assign({
						'type': 'button',
						'aria-pressed': String(active),
						'class': 'xr-re-engtab' + (active ? ' active' : ''),
						'click': () => {
							if (!canSwitchEngine || rm.engine === eng) return;
							rm.engine = eng;
							if (eng === 'nft' && rm.outbound === 'auto') rm.outbound = 'proxy-out';
							if (eng !== 'nft' && (rm.outbound === 'nft-reject' || rm.outbound === 'nft-dnat'))
								rm.outbound = (rm.outbound === 'nft-reject') ? 'block-out' : 'proxy-out';
							helperVal = '';
							helperType = (eng === 'nft') ? 'ip_cidr' : 'domain';
							renderModalBody();
						}
					}, dis ? { 'disabled': '' } : {}), lbl);
				}));

				let row2 = E('div', { 'class': 'xr-vn-row top' }, [
					E('span', { 'class': 'xr-vn-lbl' }, _('Rule Engine')),
					E('div', { 'class': 'xr-vn-ctl' }, [
						engBar,
						E('span', { 'class': 'xr-vn-tip' },
							_('Use NFT for IP and port routing, and XRAY for domain and website routing.')
							+ (!canSwitchEngine ? (' ' + _('The engine is locked for existing rules.')) : ''))
					])
				]);

				/* Row 3: Policy / Outbound (+ dedicated DNAT optimization when NFT DNAT is chosen) */
				let outSel = xr_ui.createOutboundSelect(routePolicies(rm.engine), proxyNodes, rm.outbound);
				outSel.addEventListener('change', () => {
					let value = outSel.value;
					let changedDnat = (rm.outbound === 'nft-dnat') !== (value === 'nft-dnat');
					rm.outbound = value;
					if (rm.outbound === 'nft-dnat' && !helperVal) helperType = 'ip_cidr';
					if (changedDnat) renderModalBody();
				});

				let isDnat = rm.engine === 'nft' && rm.outbound === 'nft-dnat';
				let dnatPanel = null;
				if (isDnat) {
					let address = E('input', {
						'type': 'text', 'class': 'cbi-input-text', 'style': 'width:100%;',
						'placeholder': '192.168.8.10 / 2001:db8::10', 'value': rm.dnatAddress
					});
					address.addEventListener('input', () => { rm.dnatAddress = address.value; });
					let targetPort = E('input', {
						'type': 'text', 'class': 'cbi-input-text', 'style': 'width:100%;', 'inputmode': 'numeric',
						'placeholder': _('Keep original if blank'), 'value': rm.dnatPort
					});
					targetPort.addEventListener('input', () => { rm.dnatPort = targetPort.value; });
					dnatPanel = E('div', { 'class': 'xr-vn-dnat' }, [
						E('div', { 'class': 'xr-row', 'style': 'gap:6px;' }, [
							[false, _('Forward to an IP')], [true, _('Forward to sender')]
						].map(([self, label]) => E('button', {
								'type': 'button',
								'class': 'xr-re-geopill' + (rm.dnatSelf === self ? ' on' : ''),
								'aria-pressed': String(rm.dnatSelf === self),
								'click': () => { rm.dnatSelf = self; renderModalBody(); }
							}, label))),
						E('div', { 'class': 'xr-vn-dnat-target' }, [
							rm.dnatSelf ? null : E('label', { 'class': 'xr-vn-ctl' }, [
								E('span', {}, _('Destination IP')), address
							]),
							E('label', { 'class': 'xr-vn-ctl' }, [ E('span', {}, _('Destination Port')), targetPort ])
						].filter(Boolean)),
						E('span', { 'class': 'xr-vn-tip' },
							_('Set the original destination port and IP conditions below. Hairpin SNAT is automatic.'))
					]);
				}

				let row3 = E('div', { 'class': 'xr-vn-row top' }, [
					E('span', { 'class': 'xr-vn-lbl' }, _('Policy')),
					E('div', { 'class': 'xr-vn-ctl' }, [ outSel, dnatPanel ].filter(Boolean))
				]);

				/* Row 4: Port (dedicated row) */
				let portInp = E('input', {
					'type': 'text',
					'class': 'cbi-input-text',
					'style': 'width:100%; font-family:ui-monospace, SFMono-Regular, Consolas, Monaco, monospace; font-size:12.5px;',
					'aria-label': isDnat ? _('Original Destination Port') : _('Target Port'),
					'placeholder': '443, 853, 8000-8080',
					'value': rm.portText
				});
				portInp.addEventListener('input', () => { rm.portText = portInp.value; });

				let curPorts = splitTokens(rm.portText);
				let portPills = E('div', { 'class': 'xr-row', 'style': 'gap:4px;' }, [
					'443', '853', '3478', '51820', '22'
				].map((pv) => {
					let on = curPorts.includes(pv);
					return E('button', {
						'type': 'button',
						'class': 'xr-re-geopill' + (on ? ' on' : ''),
						'aria-pressed': String(on),
						'click': () => {
							rm.portText = toggleCommaToken(rm.portText, pv);
							renderModalBody();
						}
					}, (on ? '✓ ' : '+ ') + pv);
				}));

				let row4 = E('div', { 'class': 'xr-vn-row top' }, [
					E('span', { 'class': 'xr-vn-lbl' }, isDnat ? _('Original Destination Port') : _('Target Port')),
					E('div', { 'class': 'xr-vn-ctl' }, [ portInp, portPills ])
				]);

				/* Row 5: Protocol & Sniffing (XRAY: Network + HTTP/TLS/QUIC/BitTorrent; NFT: TCP/UDP only) */
				let netSeg = E('div', { 'class': 'xr-seg' }, [
					['', 'TCP+UDP'], ['tcp', 'TCP'], ['udp', 'UDP']
				].map(([nv, nl]) => E('button', {
					'type': 'button',
					'class': 'xr-seg-btn' + (rm.network === nv ? ' active' : ''),
					'aria-pressed': String(rm.network === nv),
					'click': () => { rm.network = nv; renderModalBody(); }
				}, nl)));

				let protoControls = [ netSeg ];
				if (rm.engine === 'xray') {
					protoControls.push(E('div', { 'class': 'xr-row', 'style': 'gap:5px;', 'role': 'group', 'aria-label': _('Sniffed Protocols') }, [
						['http', 'HTTP'], ['tls', 'TLS'], ['quic', 'QUIC'], ['bittorrent', 'BitTorrent']
					].map(([pval, plbl]) => {
						let on = rm.protocols.includes(pval);
						return E('button', {
							'type': 'button',
							'class': 'xr-re-geopill' + (on ? ' on' : ''),
							'aria-pressed': String(on),
							'style': 'height:28px; padding:0 9px;',
							'click': () => {
								let idx = rm.protocols.indexOf(pval);
								if (idx >= 0) rm.protocols.splice(idx, 1);
								else rm.protocols.push(pval);
								renderModalBody();
							}
						}, (on ? '✓ ' : '') + plbl);
					})));
				}

				let row5 = E('div', { 'class': 'xr-vn-row' }, [
					E('span', { 'class': 'xr-vn-lbl' }, _('Protocol')),
					E('div', { 'class': 'xr-vn-ctl' }, protoControls)
				]);

				/* Row 6: Helper Input Row + Manual Match Content Textarea */
				let typeSel = E('select', { 'class': 'cbi-input-select', 'style': 'width:100%;', 'aria-label': _('Match Type') },
					helperTypes.map(([v, l]) => E('option', Object.assign({ 'value': v }, helperType === v ? { 'selected': '' } : {}), l)));
				typeSel.addEventListener('change', () => {
					helperType = typeSel.value;
					helperVal = '';
					renderModalBody();
				});

				let helperPhMap = {
					domain: 'example.com',
					full: 'www.example.com',
					keyword: 'google',
					regexp: '^.*\\.example\\.com$',
					geosite: _('Search or type GeoSite tag (e.g. cn, google)...'),
					geoip: _('Search or type GeoIP tag (e.g. cn, private)...'),
					ip_cidr: '192.168.0.0/16, 2001:db8::/32'
				};
				let isGeo = helperType === 'geoip' || helperType === 'geosite';
				let geoTags = isGeo ? (geoTagsData[helperType + '_tags'] || []) : null;
				let helperInp = E('input', {
					'type': 'text',
					'class': 'cbi-input-text',
					'style': 'width:100%; font-family:ui-monospace, SFMono-Regular, Consolas, Monaco, monospace; font-size:12.5px;',
					'aria-label': _('Match helper'),
					'autocomplete': 'off',
					'placeholder': helperPhMap[helperType] || '',
					'value': helperVal
				});

				let addHelper = () => {
					if (appendHelperToContent(false)) {
						contentTa.value = rm.contentText;
						helperInp.value = '';
						helperInp.dispatchEvent(new Event('input'));
					}
					helperInp.focus();
				};
				helperInp.addEventListener('input', () => { helperVal = helperInp.value; });
				helperInp.addEventListener('keydown', (event) => {
					if (!event.isComposing && event.key === 'Enter') {
						event.preventDefault();
						addHelper();
					}
				});
				let geoPanel = isGeo ? E('div', { 'class': 'xr-geo-dialog-body', 'id': 'xr-rule-geo-tags' }) : null;
				let geoDialog = isGeo ? E('dialog', {
					'id': 'xr-rule-geo-dialog', 'class': 'xr-geo-dialog', 'aria-labelledby': 'xr-rule-geo-title',
					'keydown': (event) => { if (event.key === 'Escape') event.stopPropagation(); },
					'close': () => tagButton.focus({ preventScroll: true })
				}, [
					E('h4', { 'id': 'xr-rule-geo-title' }, _('Select Tags')),
					geoPanel,
					E('div', { 'class': 'xr-geo-dialog-actions' }, [
						E('button', { 'type': 'button', 'class': 'btn', 'click': () => geoDialog.close() }, _('Close'))
					])
				]) : null;
				let tagButton = isGeo ? E('button', {
					'type': 'button', 'class': 'btn xr-geo-match-toggle',
					'aria-haspopup': 'dialog', 'aria-controls': geoDialog.id,
					'click': () => {
						if (!geoPanel.firstChild)
							geoPanel.appendChild(xr_ui.createGeoPicker({
								kind: helperType, parsedTags: geoTags, ruleInput: helperInp,
								getValue: () => helperVal,
								setValue: (value) => { helperVal = helperInp.value = value; }
							}));
						openGeoTagDialog(geoDialog, helperInp, geoPanel.querySelector('input[type=search]'));
					}
				}, _('Select Tags')) : null;
				let helperField = isGeo ? E('div', { 'class': 'xr-geo-match' }, [helperInp, tagButton]) : helperInp;

				let addBtn = E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-action xr-btn-compact',
					'style': 'height:30px; padding:0 14px; white-space:nowrap;',
					'click': addHelper
				}, _('ADD'));

				let matchLabel = isDnat ? _('Original Destination IP') : _('Match Rules');
				let contentTa = E('textarea', {
					'class': 'cbi-input-textarea',
					'rows': 6,
					'aria-label': matchLabel,
					'style': 'width:100%; resize:vertical; font-family:ui-monospace, SFMono-Regular, Consolas, Monaco, monospace; font-size:12.5px; line-height:1.5;',
					'placeholder': rm.engine === 'nft'
						? '192.168.0.0/16\n2001:db8::/32\ngeoip:cn'
						: 'domain:example.com\nfull:www.example.com\ngeosite:cn'
				}, rm.contentText);
				contentTa.addEventListener('input', () => { rm.contentText = contentTa.value; });

				let row6 = E('div', { 'class': 'xr-vn-row top' }, [
					E('span', { 'class': 'xr-vn-lbl' }, matchLabel),
					E('div', { 'class': 'xr-vn-ctl' }, [
						E('div', { 'class': 'xr-vn-helper' }, [ typeSel, helperField, addBtn ]),
						geoDialog,
						contentTa,
						E('span', { 'class': 'xr-vn-tip' }, _('Enter one match per line, or use the helper above.'))
					].filter(Boolean))
				]);

				/* Optional DNS Anti-Pollution Row (XRAY only, direct checkbox) */
				let rowDns = null;
				if (rm.engine === 'xray') {
					let dnsChk = E('input', Object.assign({ 'type': 'checkbox' }, rm.useDnsOpt ? { 'checked': '' } : {}));
					dnsChk.addEventListener('change', () => {
						rm.useDnsOpt = dnsChk.checked;
						renderModalBody();
					});

					let dnsDetail = null;
					if (rm.useDnsOpt) {
						let dnsSel = E('select', { 'class': 'cbi-input-select', 'style': 'width:100%;' }, [
							['auto', _('Auto (Follow Outbound)')],
							['preset_dns_direct', _('Direct DNS (with ECS)')],
							['preset_dns_proxy', _('Proxy DNS (No ECS)')],
							['preset_dns_fallback', _('Fallback DNS (with ECS)')],
							['default-dns', _('ISP WAN DNS (with ECS)')],
							['reject', _('Reject DNS (NXDOMAIN)')],
							['none', _('Skip DNS')]
						].map(([v, l]) => E('option', Object.assign({ 'value': v }, rm.dns_server === v ? { 'selected': '' } : {}), l)));
						dnsSel.addEventListener('change', () => { rm.dns_server = dnsSel.value; });

						const geoLabel = E('span', { 'style': 'font-size:12px;' }, rm.dns_geoip_match === '0' ? _('Must not match') : _('Must match'));
						let expInput = E('input', {
							'type': 'text', 'class': 'cbi-input-text', 'style': 'width:100%;',
							'placeholder': _('e.g. cn,ru (default cn)'), 'value': rm.expGeoText
						});
						expInput.addEventListener('input', () => { rm.expGeoText = expInput.value; });

						dnsDetail = E('div', { 'class': 'xr-grid-2c', 'style': 'padding-top:4px;' }, [
							E('div', { 'class': 'xr-field' }, [ E('span', { 'class': 'xr-field-lbl' }, _('DNS Server')), dnsSel ]),
							E('div', { 'class': 'xr-field' }, [
								E('div', { 'class': 'xr-row', 'style': 'justify-content:space-between;flex-wrap:wrap;gap:6px;' }, [
									E('div', { 'class': 'xr-row', 'style': 'gap:5px;flex-wrap:wrap;' }, [
										E('span', { 'class': 'xr-field-lbl' }, _('Expected GeoIP')),
										xr_ui.createSwitch(rm.dns_geoip_match !== '0', (v) => {
											rm.dns_geoip_match = v ? '1' : '0';
											geoLabel.textContent = v ? _('Must match') : _('Must not match');
										}),
										geoLabel
									]),
									E('div', { 'class': 'xr-row', 'style': 'gap:5px;' }, [
										E('span', { 'style': 'font-size:11.5px; opacity:0.8;' }, _('Anti-pollution fallback')),
										xr_ui.createSwitch(rm.dns_fallback === '1', (v) => { rm.dns_fallback = v ? '1' : '0'; })
									])
								]),
								expInput
							])
						]);
					}

					rowDns = E('div', { 'class': 'xr-re-modbox', 'style': 'margin-top:4px;' }, [
						E('div', { 'class': 'xr-re-modhead' }, [
							E('label', { 'class': 'xr-re-chk' }, [ dnsChk, E('span', {}, _('DNS Routing & Anti-Pollution (For Domains)')) ]),
							E('span', { 'style': 'font-size:11.5px; opacity:0.65;' }, _('Check to configure custom DNS server and anti-pollution fallback'))
						]),
						dnsDetail
					].filter(Boolean));
				}

				dom.content(dynamicWrap, [
					E('div', { 'class': 'xr-vn-form' }, [ row1, row2, row3, row4, row5, row6, rowDns ].filter(Boolean))
				]);
			};

			renderModalBody();

			let saveBtn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-save',
				'click': () => {
					if (!rm.outbound) {
						xr_ui.showToast(_('Select proxy node'), 'err');
						return;
					}
					if (String(helperVal || '').trim())
						appendHelperToContent(true);

					let autoLbl = String(rm.label || '').trim();
					if (!autoLbl) {
						if (rm.outbound === 'direct-out') autoLbl = _('Custom Direct');
						else if (rm.outbound === 'block-out') autoLbl = rm.engine === 'nft' ? _('Custom Drop') : _('Custom Block');
						else if (rm.outbound === 'nft-reject') autoLbl = _('Custom Reject');
						else if (rm.outbound === 'nft-dnat') autoLbl = _('Custom DNAT');
						else if (rm.outbound === 'proxy-out' || rm.outbound === 'auto') autoLbl = _('Custom Proxy');
						else autoLbl = _('Dedicated Node Rule');
					}
					if (rm.engine === 'nft' && rm.outbound === 'auto') {
						xr_ui.showToast(_('NFT engine rules cannot use "Auto (Follow Fallback DNS)". Please select Direct, Main Proxy, Reject, or a specific node.'), 'err');
						return;
					}
					let dnatTarget = '';
					if (rm.engine === 'nft' && rm.outbound === 'nft-dnat') {
						let address = rm.dnatAddress.trim().replace(/^\[([0-9a-f:]+)\]$/i, '$1');
						let port = rm.dnatPort.trim();
						if (!rm.dnatSelf && (!isIpOrCidrToken(address) || address.includes('/') || (address.includes(':') && address.includes('.')))) {
							xr_ui.showToast(_('Enter a valid destination IP address.'), 'err');
							return;
						}
						if (port && (!/^\d{1,5}$/.test(port) || Number(port) < 1 || Number(port) > 65535)) {
							xr_ui.showToast(_('Destination port must be between 1 and 65535.'), 'err');
							return;
						}
						dnatTarget = rm.dnatSelf ? 'self' : (port && address.includes(':') ? '[' + address + ']' : address);
						if (port) dnatTarget += ':' + port;
					}

					let domains = new Set(), geosite = new Set(), geoip = new Set(), ipCidr = new Set(), invalid = [];
					let rawTokens = splitLines(rm.contentText).flatMap((line) => {
						if (line.startsWith('#')) return [];
						return /^regexp:/i.test(line) ? [line] : splitTokens(line);
					});

					rawTokens.forEach((tok) => {
						let tagged = /^(geosite|geoip|domain|full|keyword|regexp):/i.exec(tok);
						let kind = tagged ? tagged[1].toLowerCase() : '';
						let value = tagged ? tok.slice(tagged[0].length).trim() : tok;
						if (!value) invalid.push(tok);
						else if (kind === 'geoip') geoip.add(value);
						else if (rm.engine === 'xray' && kind === 'geosite') geosite.add(value);
						else if (!kind && isIpOrCidrToken(tok)) ipCidr.add(tok);
						else if (rm.engine === 'xray' && (!kind || kind === 'domain' || kind === 'full' || kind === 'keyword' || kind === 'regexp'))
							domains.add(kind ? kind + ':' + value : tok);
						else invalid.push(tok);
					});

					if (invalid.length) {
						let message = rm.engine === 'xray' ? _('Invalid match') : _('NFT supports IP, CIDR or GeoIP tags only');
						xr_ui.showToast(message + ' · ' + invalid.slice(0, 3).join(', '), 'err');
						return;
					}

					let ports = splitTokens(rm.portText).map((p) => p.replace(/:/g, '-'));
					let invalidPort = ports.find((p) => {
						let match = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(p);
						return !match || Number(match[1]) > 65535 || (match[2] && (Number(match[2]) > 65535 || Number(match[2]) < Number(match[1])));
					});
					if (invalidPort) {
						xr_ui.showToast(_('Invalid port or port range') + ' · ' + invalidPort, 'err');
						return;
					}
					let network = rm.network || '';
					let protocols = (rm.engine === 'xray') ? rm.protocols.slice() : [];

					let hasAny = domains.size || geosite.size || geoip.size || ipCidr.size || ports.length || network || protocols.length
						|| (rm.engine === 'xray' && rm.localPath) || rm.hasRuleUrls;
					if (!hasAny) {
						xr_ui.showToast(_('Enter at least one match, port or protocol.'), 'err');
						return;
					}

					saveBtn.disabled = true;
					xr_ui.callConfigWrite('save_rule', {
						id: isNew ? '' : rm.id,
						label: autoLbl,
						enabled: rm.enabled,
						engine: rm.engine,
						outbound: rm.outbound || 'proxy-out',
						dnat_target: dnatTarget,
						dns_server: (rm.engine === 'xray' && rm.useDnsOpt) ? (rm.dns_server || 'auto') : 'auto',
						dns_fallback: (rm.engine === 'xray' && rm.useDnsOpt) ? (rm.dns_fallback || '0') : '0',
						dns_geoip_match: rm.dns_geoip_match,
						dns_expected_geoip: (rm.engine === 'xray' && rm.useDnsOpt) ? splitTokens(rm.expGeoText) : [],
						domains: Array.from(domains),
						geosite: Array.from(geosite),
						geoip: Array.from(geoip),
						ip_cidr: Array.from(ipCidr),
						port: ports,
						network,
						protocol: protocols,
						rule_list_path: rm.engine === 'xray' ? String(rm.localPath || '').trim() : '',
						rule_dat_tags: rm.engine === 'xray' ? splitTokens(rm.datTagsText) : []
					}).then((res) => {
						if (res && res.ok === false) {
							saveBtn.disabled = false;
							xr_ui.showToast(res.error || _('Save failed'), 'err');
							return;
						}
						ui.hideModal();
						xr_ui.showToast(_('Routing rule saved') + xr_ui.applyModeHint(res && res.apply_mode), 'ok');
						return reloadRulesFromUci();
					}).catch((err) => {
						saveBtn.disabled = false;
						xr_ui.showToast(String(err), 'err');
					});
				}
			}, _('Save & Apply'));

			let modalEl = ui.showModal(modalTitle, [
				dynamicWrap,
				E('div', { 'class': 'right', 'style': 'margin-top:12px; display:flex; gap:8px; justify-content:flex-end;' }, [
					E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, _('Cancel')),
					saveBtn
				])
			]);
			if (modalEl) {
				modalEl.style.maxWidth = '760px';
				modalEl.style.width = '94vw';
			}
		};

		let moveCustomRule = (id, dir) => {
			xr_ui.callConfigWrite('move_rule', { id, direction: dir }).then((res) => {
				if (res && res.ok === false) {
					xr_ui.showToast(res.error || _('Move failed'), 'err');
					return;
				}
				if (res && res.apply_mode !== 'noop')
					xr_ui.showToast(_('Rule order updated') + xr_ui.applyModeHint(res && res.apply_mode), 'ok');
				return reloadRulesFromUci();
			}).catch((err) => xr_ui.showToast(String(err), 'err'));
		};

		let renderRuleRow = (r, mode, rowIdx, rowTotal) => {
			let isPreset = /^rule_(nft|xray)_/.test(r.id);
			let allConds = [
				...r.geosite.map((x) => 'geosite:' + x),
				...r.domains,
				...r.geoip.map((x) => 'geoip:' + x),
				...r.ip_cidr,
				...r.port.map((x) => 'port:' + x),
				...r.protocol.map((x) => 'proto:' + x),
				...(r.rule_list_path ? ['file:' + r.rule_list_path.split('/').pop()] : [])
			];
			let sum = allConds.slice(0, 4).join(', ') + (allConds.length > 4 ? (' (+' + (allConds.length - 4) + ')') : '');
			let isNftRej = (r.action === 'nft_reject' || r.outbound === 'nft-reject');
			let isNftDnat = (r.action === 'dnat' || r.outbound === 'nft-dnat');
			let isDrop = (r.action === 'reject' || r.outbound === 'block-out');
			let action = isNftDnat ? 'nft-dnat' : isNftRej ? 'nft-reject' : isDrop ? 'block-out' : r.outbound;
			let policy = routePolicies(r.engine).find(([id]) => id === action);
			let details = isNftDnat
				? (String(r.dnat_target || '').replace(/^self\b/i, _('Sender (self)')) || '–')
				: (policy ? '' : xr_ui.nodeLabel(proxyNodes[action] || action));
			let policyCell = E('div', { 'class': 'xr-policy-cell' }, [
				E('span', { 'class': 'xr-badge xr-badge-' + (policy ? policy[2] : 'purple') }, policy ? policy[1] : _('Dedicated Proxy')),
				details ? E('span', { 'class': 'xr-policy-detail' }, details) : ''
			]);

			let trEl;
			let isGeoRow = (mode === 'geodata');
			let effEnabled = isGeoRow ? (geoRuleDraft[r.id] !== undefined ? geoRuleDraft[r.id] : r.enabled) : r.enabled;
			let sw = xr_ui.createSwitch(effEnabled === '1', (v, btn) => {
				if (isGeoRow) {
					geoRuleDraft[r.id] = v ? '1' : '0';
					geoDirty = true;
					if (trEl) trEl.className = v ? '' : 'disabled-row';
					renderRulesSections();
					return;
				}
				btn.disabled = true;
				xr_ui.callConfigWrite('toggle_rule', { id: r.id, enabled: v ? '1' : '0' }).then((res) => {
					if (res && res.ok === false) {
						btn.disabled = false;
						btn._setChecked(!v);
						xr_ui.showToast(res.error || _('Save failed'), 'err');
						return;
					}
					r.enabled = v ? '1' : '0';
					btn.disabled = false;
					if (trEl)
						trEl.className = v ? '' : 'disabled-row';
					xr_ui.showToast((v ? _('Rule enabled') : _('Rule disabled')) + xr_ui.applyModeHint(res && res.apply_mode), 'ok');
					if (mode === 'system')
						renderRulesSections();
				}).catch((err) => {
					btn.disabled = false;
					btn._setChecked(!v);
					xr_ui.showToast(String(err), 'err');
				});
			}, isGlobalMode || (isGeoRow && (geoSaving || geoSrcUpdating.geoip || geoSrcUpdating.geosite)));
			sw.setAttribute('aria-label', _('Enable') + ' · ' + xr_ui.translateRuleLabel(r.label));

			let actions = [];
			if (!isPreset && mode === 'custom' && rowTotal > 1) {
				actions.push(E('button', Object.assign({
					'type': 'button',
					'class': 'btn cbi-button cbi-button-neutral xr-btn-compact',
					'title': _('Move up'),
					'style': 'padding:0 5px;',
					'click': () => moveCustomRule(r.id, 'up')
				}, (isGlobalMode || rowIdx === 0) ? { 'disabled': '' } : {}), '↑'));
				actions.push(E('button', Object.assign({
					'type': 'button',
					'class': 'btn cbi-button cbi-button-neutral xr-btn-compact',
					'title': _('Move down'),
					'style': 'margin-left:3px; padding:0 5px;',
					'click': () => moveCustomRule(r.id, 'down')
				}, (isGlobalMode || rowIdx >= rowTotal - 1) ? { 'disabled': '' } : {}), '↓'));
			}
			actions.push(E('button', Object.assign({
				'type': 'button',
				'class': 'btn cbi-button cbi-button-neutral xr-btn-compact',
				'style': actions.length ? 'margin-left:4px;' : '',
				'click': () => openRuleModal(r, mode)
			}, isGlobalMode ? { 'disabled': '' } : {}), _('Edit')));
			if (!isPreset) {
				actions.push(E('button', Object.assign({
					'type': 'button',
					'class': 'btn cbi-button cbi-button-remove xr-btn-compact',
					'style': 'margin-left:4px;',
					'click': () => {
						xr_ui.callConfigWrite('delete_rule', { id: r.id }).then((res) => {
							if (res && res.ok === false) {
								xr_ui.showToast(res.error || _('Delete failed'), 'err');
								return;
							}
							xr_ui.showToast(_('Rule deleted') + xr_ui.applyModeHint(res && res.apply_mode), 'ok');
							return reloadRulesFromUci();
						}).catch((err) => xr_ui.showToast(String(err), 'err'));
					}
				}, isGlobalMode ? { 'disabled': '' } : {}), _('Delete')));
			}

			trEl = E('tr', { 'class': effEnabled !== '1' ? 'disabled-row' : '' }, [
				E('td', { 'style': 'font-weight:500; white-space:nowrap;' }, [
					E('span', { 'class': 'xr-proto' + (r.engine === 'nft' ? ' xr-proto-nft' : '') }, r.engine === 'nft' ? 'NFT' : 'XRAY'),
					' ',
					E('span', {}, xr_ui.translateRuleLabel(r.label))
				]),
				E('td', { 'class': 'xr-col-enable' }, [ sw ]),
				E('td', { 'style': 'max-width:340px;' }, [
					E('div', {
						'style': 'overflow:hidden; text-overflow:ellipsis; white-space:nowrap; font-family:ui-monospace, SFMono-Regular, Consolas, Monaco, monospace; font-size:12px; opacity:0.82;',
						'title': allConds.join(', ') || '-'
					}, sum || '-')
				]),
				E('td', {}, [ policyCell ]),
				E('td', { 'class': 'xr-col-actions' }, actions)
			]);
			return trEl;
		};

		let renderRuleTable = (rows, mode, emptyTxt) => {
			return E('div', { 'class': 'xr-tbl-wrap' }, [
				E('table', { 'class': 'xr-tbl' }, [
					E('thead', {}, E('tr', {}, [
						E('th', {}, _('Rule')),
						E('th', { 'class': 'xr-col-enable' }, _('Enable')),
						E('th', {}, _('Match Rules')),
						E('th', { 'style': 'width:180px;' }, _('Policy')),
						E('th', { 'class': 'xr-col-actions', 'style': 'width:160px;' }, _('Actions'))
					])),
					E('tbody', {}, rows.length
						? rows.map((r, i) => renderRuleRow(r, mode || classifyRule(r), i, rows.length))
						: [E('tr', {}, E('td', { 'colspan': 5, 'style': 'text-align:center; padding:22px 12px; opacity:0.65;' }, emptyTxt))])
				])
			]);
		};

		let renderRuleSubTable = (subs) => {
			return E('div', { 'class': 'xr-tbl-wrap' }, [
				E('table', { 'class': 'xr-tbl' }, [
					E('thead', {}, E('tr', {}, [
						E('th', {}, _('Subscription Rule')),
						E('th', { 'class': 'xr-col-enable' }, _('Enable')),
						E('th', { 'style': 'width:168px;' }, _('Policy')),
						E('th', { 'class': 'xr-col-actions', 'style': 'width:190px;' }, _('Actions'))
					])),
					E('tbody', {}, subs.length ? subs.map((s) => {
						let st = ruleSubStats[s.id];
						let meta = '';
						if (st && st.cached) {
							let p = [];
							if (st.domains) p.push(_('%d dom').format(st.domains));
							if (st.ips) p.push(_('%d ip').format(st.ips));
							meta = p.length ? (' · ' + p.join(' / ')) : '';
						} else if (s.enabled === '1') {
							meta = ' · ' + _('pending fetch');
						}
						let trEl;
						let sw = xr_ui.createSwitch(s.enabled === '1', (v) => {
							s.enabled = v ? '1' : '0';
							ruleSubDirty = true;
							if (trEl) trEl.className = v ? '' : 'disabled-row';
							renderRulesSections();
						}, isGlobalMode || ruleSubBusy);

						let polSel = xr_ui.createOutboundSelect(subPolicies, proxyNodes, s.policy, Object.assign({
							'aria-label': _('Policy') + ' · ' + xr_ui.translateRuleLabel(s.label),
							'style': 'height:28px; font-size:12px; padding:0 6px; width:156px;'
						}, (isGlobalMode || ruleSubBusy) ? { 'disabled': '' } : {}));
						polSel.addEventListener('change', () => {
							s.policy = polSel.value;
							ruleSubDirty = true;
							renderRulesSections();
						});

						let actBtns = [
							E('button', Object.assign({
								'type': 'button',
								'class': 'btn cbi-button cbi-button-neutral xr-btn-compact',
								'click': () => openSubPreviewModal(s)
							}, (!s.id || isGlobalMode) ? { 'disabled': '' } : {}), _('Preview')),
							E('button', Object.assign({
								'type': 'button',
								'class': 'btn cbi-button cbi-button-neutral xr-btn-compact',
								'style': 'margin-left:4px;',
								'click': () => openSubEditModal(s)
							}, (isGlobalMode || ruleSubBusy) ? { 'disabled': '' } : {}), _('Edit')),
							E('button', Object.assign({
								'type': 'button',
								'class': 'btn cbi-button cbi-button-remove xr-btn-compact',
								'style': 'margin-left:4px;',
								'click': () => {
									if (s.id) ruleSubDeletedIds.add(s.id);
									ruleSubDraft = ruleSubDraft.filter((x) => x !== s);
									ruleSubDirty = true;
									renderRulesSections();
								}
							}, (isGlobalMode || ruleSubBusy) ? { 'disabled': '' } : {}), _('Delete'))
						];

						trEl = E('tr', { 'class': s.enabled !== '1' ? 'disabled-row' : '' }, [
							E('td', { 'title': (s.url || []).join('\n') }, [
								E('span', { 'style': 'font-weight:500;' }, xr_ui.translateRuleLabel(s.label)),
								meta ? E('span', { 'style': 'font-size:11.5px; opacity:0.68;' }, meta) : ''
							]),
							E('td', { 'class': 'xr-col-enable' }, [ sw ]),
							E('td', {}, [ polSel ]),
							E('td', { 'class': 'xr-col-actions' }, actBtns)
						]);
						return trEl;
					}) : [E('tr', {}, E('td', { 'colspan': 4, 'style': 'text-align:center; padding:20px 12px; opacity:0.65;' }, _('No matching subscription rules')))])
				])
			]);
		};

		let renderRulesSections = () => {
			let allRules = readAllRules();
			let rq = ruleSearchVal.trim().toLowerCase();
			let matchSearch = (r) => {
				if (!rq) return true;
				let hay = [
					xr_ui.translateRuleLabel(r.label), r.label,
					...r.geosite, ...r.domains, ...r.geoip, ...r.ip_cidr, ...r.port
				].join(' ').toLowerCase();
				return hay.includes(rq);
			};

			let customRules = [], basicRules = [];
			allRules.forEach(function (r) {
			  if (!matchSearch(r)) return;
			  if (classifyRule(r) === 'custom') customRules.push(r);
			  else basicRules.push(r);
			});
			var basicOrder = 'rule_nft_lan rule_nft_block_dot rule_nft_proxy_dns_ip rule_nft_vpn_direct rule_nft_direct_ip rule_nft_quic rule_nft_proxy_ip rule_xray_block_doh rule_xray_block_canary rule_xray_ads rule_xray_proxy_dom rule_xray_direct_dom rule_xray_bt rule_xray_final'.split(' ');
			basicRules.sort(function (a, b) { return basicOrder.indexOf(a.id) - basicOrder.indexOf(b.id); });
			let filteredSubs = ruleSubDraft.filter((s) => {
				if (!rq) return true;
				return [xr_ui.translateRuleLabel(s.label), s.label, s.policy, ...(s.url || [])].join(' ').toLowerCase().includes(rq);
			});
			let subAllCnt = ruleSubDraft.length;
			let subOnCnt = ruleSubDraft.filter((s) => s.enabled === '1').length;
			let compiledDom = (ruleSubCompiled && ruleSubCompiled.geosite) ? (ruleSubCompiled.geosite.total || 0) : 0;
			let compiledIp = (ruleSubCompiled && ruleSubCompiled.nft) ? (ruleSubCompiled.nft.total || 0) : 0;
			let subSummary = _('GeoData .dat + NFT · %d / %d active').format(subOnCnt, subAllCnt)
				+ ((compiledDom || compiledIp) ? (' · ' + _('%d dom / %d ip compiled').format(compiledDom, compiledIp)) : '');


			let addSubBtn = E('button', Object.assign({
				'type': 'button',
				'class': 'btn cbi-button cbi-button-neutral xr-btn-compact',
				'click': () => openSubEditModal(null)
			}, (isGlobalMode || ruleSubBusy) ? { 'disabled': '' } : {}), '+ ' + _('Add'));

			let updateAllSubBtn = E('button', Object.assign({
				'type': 'button',
				'class': 'btn cbi-button cbi-button-neutral xr-btn-compact',
				'click': () => commitAndCompileRuleSubs(true)
			}, (isGlobalMode || ruleSubBusy) ? { 'disabled': '' } : {}), ruleSubBusy ? '...' : _('Update All'));

			let saveSubBtn = E('button', Object.assign({
				'type': 'button',
				'class': 'btn cbi-button ' + (ruleSubDirty ? 'cbi-button-save' : 'cbi-button-action') + ' xr-btn-compact',
				'click': () => commitAndCompileRuleSubs(false)
			}, (isGlobalMode || ruleSubBusy || !ruleSubDirty) ? { 'disabled': '' } : {}), ruleSubBusy ? _('Compiling...') : _('Save & Apply'));

			let geoBusy = geoSaving || geoSrcUpdating.geoip || geoSrcUpdating.geosite;
			let saveGeoBtn = E('button', Object.assign({
				'type': 'button',
				'class': 'btn cbi-button ' + (geoDirty ? 'cbi-button-save' : 'cbi-button-action') + ' xr-btn-compact',
				'click': () => commitGeoSection()
			}, (isGlobalMode || geoBusy || !geoDirty) ? { 'disabled': '' } : {}), geoBusy ? _('Updating...') : _('Save & Apply'));

			dom.content(rulesBodyWrap, [
				/* 1. Custom Rules */
				E('div', { 'style': 'display:flex; flex-direction:column; gap:6px;' }, [
					E('div', { 'class': 'xr-subsec-head' }, [
						E('div', { 'class': 'xr-row', 'style': 'gap:8px;' }, [
							E('span', { 'style': 'font-size:12.5px; font-weight:600;' }, _('1. Custom Rules')),
							E('span', { 'style': 'font-size:11.5px; opacity:0.65;' }, _('Top Priority · Persistent'))
						])
					]),
					renderRuleTable(customRules, 'custom', _('No custom rules yet. Click Add or quick-assign from DNS Logs.'))
				]),
				/* 2. Subscription Rules (Compiled to GeoData .dat + Kernel NFT) */
				E('div', { 'style': 'display:flex; flex-direction:column; gap:6px;' }, [
					E('div', { 'class': 'xr-subsec-head', 'style': 'flex-wrap:wrap; gap:8px;' }, [
						E('div', { 'class': 'xr-row', 'style': 'gap:8px;' }, [
							E('span', { 'style': 'font-size:12.5px; font-weight:600;' }, _('2. Subscription Rules')),
							E('span', { 'style': 'font-size:11.5px; opacity:0.68;' }, subSummary)
						]),
						E('div', { 'class': 'xr-row', 'style': 'gap:6px;' }, [
							addSubBtn,
							updateAllSubBtn,
							saveSubBtn
						])
					]),
					renderRuleSubTable(filteredSubs)
				]),
				/* 3. Basic routing */
				E('div', { 'style': 'display:flex; flex-direction:column; gap:6px;' }, [
					E('div', { 'class': 'xr-subsec-head', 'style': 'flex-wrap:wrap; gap:8px;' }, [
						E('div', { 'class': 'xr-row', 'style': 'gap:8px;' }, [
							E('span', { 'style': 'font-size:12.5px; font-weight:600;' }, basicText('③ 基础分流设置', _('3. Basic Routing Settings'))),
							E('span', { 'style': 'font-size:11.5px; opacity:0.65;' }, basicText('GeoData · 网络保护 · 兜底', _('GeoData · Protection · Fallback')))
						]),
						E('div', { 'class': 'xr-row', 'style': 'gap:8px; flex-wrap:wrap;' }, [
							E('label', { 'class': 'xr-row', 'style': 'gap:5px; margin:0; font-size:12px; flex-wrap:nowrap;' }, [
								E('span', { 'style': 'opacity:0.75; white-space:nowrap;' }, 'GeoIP:'),
								(function () {
									let sel = E('select', Object.assign({
										'class': 'cbi-input-select',
										'style': 'height:26px; font-size:12px; padding:0 6px; width:auto; max-width:215px;'
									}, (isGlobalMode || geoBusy) ? { 'disabled': '' } : {}),
										xr_ui.getGeoSourceList('geoip').map((s) =>
											E('option', Object.assign({ 'value': s.id }, geoDraftSrc.geoip === s.id ? { 'selected': '' } : {}), s.label)
										));
									sel.addEventListener('change', () => onGeoSourceSelectChange('geoip', sel.value, sel));
									return sel;
								})(),
								geoSrcUpdating.geoip ? E('span', { 'style': 'font-size:11.5px; opacity:0.72;' }, _('Updating...')) : ''
							]),
							E('label', { 'class': 'xr-row', 'style': 'gap:5px; margin:0; font-size:12px; flex-wrap:nowrap;' }, [
								E('span', { 'style': 'opacity:0.75; white-space:nowrap;' }, 'GeoSite:'),
								(function () {
									let sel = E('select', Object.assign({
										'class': 'cbi-input-select',
										'style': 'height:26px; font-size:12px; padding:0 6px; width:auto; max-width:215px;'
									}, (isGlobalMode || geoBusy) ? { 'disabled': '' } : {}),
										xr_ui.getGeoSourceList('geosite').map((s) =>
											E('option', Object.assign({ 'value': s.id }, geoDraftSrc.geosite === s.id ? { 'selected': '' } : {}), s.label)
										));
									sel.addEventListener('change', () => onGeoSourceSelectChange('geosite', sel.value, sel));
									return sel;
								})(),
								geoSrcUpdating.geosite ? E('span', { 'style': 'font-size:11.5px; opacity:0.72;' }, _('Updating...')) : ''
							]),
							saveGeoBtn
						])
					]),
					renderRuleTable(basicRules, null, basicText('无匹配的基础规则', _('No matching basic rules')))
				])
			]);
		};

		let ruleSearchInput = E('input', {
			'type': 'search',
			'class': 'cbi-input-text',
			'style': 'width:220px; font-size:12.5px; height:28px; padding:2px 8px;',
			'placeholder': _('Search rules, domains, GeoSite...')
		});
		ruleSearchInput.addEventListener('input', () => {
			ruleSearchVal = ruleSearchInput.value;
			renderRulesSections();
		});

		let addCustomBtn = E('button', Object.assign({
			'type': 'button',
			'class': 'btn cbi-button cbi-button-action xr-btn-compact',
			'click': () => openRuleModal(null, 'custom')
		}, isGlobalMode ? { 'disabled': '' } : {}), '+ ' + _('Add Custom Rule'));

		renderRulesSections();

		rootChildren.push(E('div', { 'class': 'xr-card', 'style': 'gap:12px; padding:14px 16px;' }, [
			E('div', { 'class': 'xr-card-head', 'style': 'padding-bottom:10px; flex-wrap:wrap; gap:10px;' }, [
				E('div', { 'class': 'xr-row', 'style': 'gap:10px;' }, [
					E('span', {}, _('Routing Rules')),
					E('span', { 'style': 'font-size:11.5px; font-weight:400; opacity:0.72;' }, basicText('先匹配 NFT，进入 Xray 后再按其规则匹配', _('NFT runs first, then Xray for intercepted traffic')))
				]),
				E('div', { 'class': 'xr-row', 'style': 'gap:8px; flex-wrap:wrap;' }, [
					ruleSearchInput,
					addCustomBtn
				])
			]),
			rulesBodyWrap
		]));

		return E('div', {}, rootChildren);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
