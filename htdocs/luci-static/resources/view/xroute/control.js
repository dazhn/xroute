/*
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * Copyright (C) 2022-2026 ImmortalWrt.org / XRoute
 */

'use strict';
'require form';
'require network';
'require uci';
'require view';
'require validation';

'require xroute as xr';
'require xroute_ui as xr_ui';
'require tools.widgets as widgets';

return view.extend({
	load() {
		return Promise.all([
			uci.load('xroute'),
			network.getHostHints()
		]);
	},

	render(data) {
		xr_ui.injectCommonStyles();
		xr_ui.injectModalStyles();
		let m, s, o;
		let rawHints = data[1];
		let hosts = (rawHints && rawHints.hosts) ? rawHints.hosts : (rawHints || {});

		const aliases = {};
		for (let mac of Object.keys(hosts)) {
			let hint = hosts[mac] || {};
			aliases[mac.toLowerCase()] = [mac.toLowerCase(), ...(hint.ipaddrs || []), ...(hint.ip6addrs || [])];
		}
		function overlaps(a, b) {
			if (a === b) return true;
			let [left, l] = a.split('/'), [right, r] = b.split('/');
			let x = validation.parseIPv4(left), y = validation.parseIPv4(right), width = 8;
			if (!x || !y) {
				x = validation.parseIPv6(left);
				y = validation.parseIPv6(right);
				width = 16;
			}
			if (!x || !y) return false;
			let bits = Math.min(l == null ? width * x.length : +l, r == null ? width * y.length : +r);
			for (let i = 0; bits > 0; i++, bits -= width)
				if ((x[i] ^ y[i]) >>> Math.max(0, width - bits)) return false;
			return true;
		}

		let proxy_nodes = xr_ui.getProxyNodesMap(data[0]);

		m = new form.Map('xroute', _('Access Control'));

		/* 1. Interfaces & Default Policy */
		s = m.section(form.NamedSection, 'control', 'xroute', _('Interfaces & Default Policy'));

		o = s.option(widgets.DeviceSelect, 'listen_interfaces', _('Listen interfaces'),
			_('LAN interfaces to intercept (e.g. select br-lan only to exclude guest Wi-Fi). Leave empty for all.'));
		o.multiple = true;
		o.noaliases = true;

		o = s.option(widgets.DeviceSelect, 'bind_interface', _('Bind interface'),
			_('Force outbound traffic through a specific WAN interface (for multi-WAN). Leave empty for auto.'));
		o.multiple = false;
		o.noaliases = true;

		o = s.option(form.ListValue, 'lan_proxy_mode', _('Default LAN policy'),
			_('Controls whether devices below act as exceptions to proxy-all or as a whitelist of proxied devices.'));
		o.value('disabled', _('Proxy all devices (apply exceptions below)'));
		o.value('listed_only', _('Proxy only devices listed below'));
		o.value('except_listed', _('Proxy all except listed (legacy)'));
		o.default = 'disabled';
		o.rmempty = false;

		/* 2. LAN Device Control */
		s = m.section(form.GridSection, 'lan_host', _('LAN Device Control'));
		s.addremove = true;
		s.rowcolors = true;
		s.sortable = true;
		s.nodescriptions = true;
		s.anonymous = true;
		s.modaltitle = L.bind(xr.loadModalTitle, this, _('Device rule'), _('Add a device rule'), data[0]);

		o = s.option(form.Value, 'label', _('Device Name'));
		o.placeholder = 'e.g. Apple TV';
		o.editable = true;

		o = s.option(form.Flag, 'enabled', _('Enable'));
		o.default = o.enabled;
		o.rmempty = false;
		o.editable = true;

		o = s.option(form.Value, 'target', _('MAC / IP'));
		o.cfgvalue = function(section_id) {
			return uci.get(data[0], section_id, 'target') || uci.get(data[0], section_id, 'macaddr') || '';
		};
		o.write = function(section_id, formvalue) {
			uci.set(data[0], section_id, 'target', (formvalue || '').trim());
			uci.unset(data[0], section_id, 'macaddr');
		};
		o.validate = function(section_id, value) {
			if (!section_id)
				return true;
			let v = (value || '').trim();
			if (!v)
				return _('Expecting: %s').format(_('non-empty value'));
			const ok =
				xr_ui.stubValidator.apply('macaddr', v) === true ||
				xr_ui.stubValidator.apply('ip4addr', v) === true ||
				xr_ui.stubValidator.apply('cidr4', v) === true ||
				xr_ui.stubValidator.apply('ip6addr', v) === true ||
				xr_ui.stubValidator.apply('cidr6', v) === true;
			if (!ok)
				return _('Expecting: valid MAC or IP/CIDR');
			if (this.section.formvalue(section_id, 'enabled') === '0') return true;
			let self = v.toLowerCase();
			for (let other of uci.sections(data[0], 'lan_host')) {
				let id = other['.name'];
				if (id === section_id || (this.section.formvalue(id, 'enabled') ?? other.enabled) !== '1') continue;
				let t = (this.section.formvalue(id, 'target') || other.target || other.macaddr || '').trim().toLowerCase();
				if (t && (aliases[self] || [self]).some(a => (aliases[t] || [t]).some(b => overlaps(a, b))))
					return _('Device policy overlaps active target: %s').format(t);
			}
			return true;
		};
		o.rmempty = false;
		o.editable = true;
		Object.keys(hosts).sort().forEach((mac) => {
			let info = hosts[mac] || {};
			let label = info.name ||
				(Array.isArray(info.ipaddrs) && info.ipaddrs[0]) ||
				(Array.isArray(info.ip6addrs) && info.ip6addrs[0]) || '';
			o.value(mac, label ? `${mac} (${label})` : mac);
			if (Array.isArray(info.ipaddrs))
				info.ipaddrs.forEach((ip4) => o.value(ip4, info.name ? `${ip4} (${info.name})` : ip4));
		});

		o = s.option(form.ListValue, 'mode', _('Policy'));
		o.value('bypass', _('Direct'));
		o.value('proxy', _('Follow Routing Rules'));
		o.value('global', _('Global Proxy'));
		o.value('reject', _('Block'));
		o.value('outbound', _('Dedicated Proxy'));
		o.default = 'proxy';
		o.rmempty = false;
		o.editable = true;

		o = s.option(form.ListValue, 'outbound', _('Dedicated Proxy'));
		o.value('', _('Select proxy node'));
		o.value('proxy-out', _('Main Proxy'));
		for (let id in proxy_nodes)
			o.value(id, proxy_nodes[id]);
		let missingNodes = new Set();
		uci.sections(data[0], 'lan_host', (device) => {
			let id = device.outbound;
			if (device.mode === 'outbound' && id && !proxy_nodes[id] &&
				!['proxy-out', 'preset_main', 'preset_out_proxy'].includes(id))
				missingNodes.add(id);
		});
		for (let id of missingNodes)
			o.value(id, id);
		o.cfgvalue = function(section_id) {
			let v = uci.get(data[0], section_id, 'outbound');
			if (v === 'preset_main' || v === 'preset_out_proxy')
				return 'proxy-out';
			return v;
		};
		o.depends('mode', 'outbound');
		o.rmempty = false;
		o.editable = true;

		o = s.option(form.Flag, 'outbound_global', _('Global Proxy'),
			_('Unchecked (default): domestic IP/domain rules still go Direct while proxy traffic uses this node. Checked: route all non-LAN traffic through this node.'));
		o.default = o.disabled;
		o.depends('mode', 'outbound');
		o.rmempty = false;
		o.editable = true;

		o = s.option(form.DummyValue, '_bind_dhcp', _('Static Lease'));
		o.modalonly = false;
		o.rawhtml = true;
		o.cfgvalue = function(section_id) {
			let tgt = (uci.get(data[0], section_id, 'target') || uci.get(data[0], section_id, 'macaddr') || '').trim();
			let label = (uci.get(data[0], section_id, 'label') || '').trim();
			let foundMac = null, foundIp = null;
			for (let mac of Object.keys(hosts)) {
				let info = hosts[mac] || {};
				let ips = Array.isArray(info.ipaddrs) ? info.ipaddrs : [];
				if (mac.toLowerCase() === tgt.toLowerCase() || ips.includes(tgt) || (info.name && info.name.toLowerCase() === tgt.toLowerCase())) {
					foundMac = mac;
					foundIp = ips[0] || null;
					break;
				}
			}
			if (!foundMac || !foundIp)
				return E('span', { 'style': 'opacity:0.5; font-size:12px;' }, '-');
			let btn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button cbi-button-neutral',
				'style': 'font-size:12px; padding:1px 8px;',
				'title': String.format('%s → %s', foundMac, foundIp),
				'click': (ev) => {
					ev.preventDefault();
					btn.disabled = true;
					xr_ui.callBindDhcpLease(foundMac, foundIp, label || foundMac.replace(/:/g, '')).then((res) => {
						btn.disabled = false;
						btn.textContent = (res && res.result) ? _('Bound') : _('Failed');
						xr_ui.showToast((res && res.result)
							? (_('Static lease bound') + ': ' + foundIp)
							: _('Failed'), (res && res.result) ? 'ok' : 'err');
					}).catch(() => {
						btn.disabled = false;
					});
				}
			}, _('Bind DHCP'));
			return btn;
		};

		return m.render();
	}
});
