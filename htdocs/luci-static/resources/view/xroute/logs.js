/*
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * Copyright (C) 2022-2026 ImmortalWrt.org / XRoute
 */

'use strict';
'require dom';
'require fs';
'require poll';
'require uci';
'require ui';
'require view';
'require xroute_ui as xr_ui';

const xr_run_dir = '/var/run/xroute';

function injectLogStyles() {
	xr_ui.injectCommonStyles();
	if (document.getElementById('xr-logs-style'))
		return;
	let style = document.createElement('style');
	style.id = 'xr-logs-style';
	style.textContent = `
		.xr-log-box { margin-top: 10px; border: 1px solid rgba(128,128,128,0.24); border-radius: 4px; padding: 12px 14px; background: rgba(128,128,128,0.025); }
		.xr-log-top { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; padding-bottom: 10px; margin-bottom: 10px; border-bottom: 1px solid rgba(128,128,128,0.18); }
		.xr-log-seg { display: inline-flex; border: 1px solid rgba(128,128,128,0.28); border-radius: 4px; overflow: hidden; }
		.xr-log-seg-btn { padding: 4px 12px; border: none; border-right: 1px solid rgba(128,128,128,0.22); background: transparent; cursor: pointer; font-size: 12.5px; font-weight: 500; color: inherit; opacity: 0.75; }
		.xr-log-seg-btn:last-child { border-right: none; }
		.xr-log-seg-btn:hover { background: rgba(128,128,128,0.08); opacity: 1; }
		.xr-log-seg-btn.active { background: rgba(128,128,128,0.2); opacity: 1; font-weight: 600; }
		.xr-log-bar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 10px; }
		.xr-pill-bar { display: inline-flex; flex-wrap: wrap; gap: 6px; }
		.xr-pill { padding: 3px 10px; border-radius: 3px; border: 1px solid rgba(128,128,128,0.28); background: transparent; cursor: pointer; font-size: 12px; color: inherit; }
		.xr-pill:hover { background: rgba(128,128,128,0.08); }
		.xr-pill.on { background: rgba(128,128,128,0.22); border-color: rgba(128,128,128,0.55); font-weight: 600; }
		.xr-log-pre { margin: 0; padding: 10px 12px; max-height: 520px; overflow: auto; font-size: 12px; line-height: 1.55; background: rgba(128,128,128,0.05); border: 1px solid rgba(128,128,128,0.2); border-radius: 4px; white-space: pre-wrap; word-break: break-all; font-family: ui-monospace, SFMono-Regular, Consolas, Monaco, monospace; }
		.xr-log-line { padding: 1px 2px; }
		.xr-log-line.err { color: #cf222e; }
		.xr-log-line.warn { color: #9a6700; }
		.xr-log-hl { background: rgba(191,135,0,0.28); color: inherit; padding: 0 2px; border-radius: 2px; font-weight: 600; }
		.xr-cap-wrap { max-height: 520px; overflow: auto; border: 1px solid rgba(128,128,128,0.2); border-radius: 4px; }
		.xr-cap-tbl { width: 100%; border-collapse: collapse; font-size: 13px; }
		.xr-cap-tbl thead tr { background: rgba(128,128,128,0.05); text-align: left; }
		.xr-cap-tbl th, .xr-cap-tbl td { padding: 7px 10px; }
		.xr-cap-tbl tbody tr { border-top: 1px solid rgba(128,128,128,0.14); }
		.xr-cap-tbl tbody tr:hover { background: rgba(128,128,128,0.04); }
	`;
	document.head.appendChild(style);
}

return view.extend({
	load() {
		return uci.load('xroute');
	},

	render() {
		injectLogStyles();

		let activeLog = 'xray-c';
		let activeCat = 'fallback';
		let logAutoScroll = true;
		let lastCounts = { fallback: 0, proxy: 0, direct: 0 };
		let lastItems = [];
		let lastRawText = '';
		let lastFilteredLines = [];

		let preEl = E('div', { 'class': 'xr-log-pre' }, [ E('div', { 'style': 'opacity:0.65;' }, _('Collecting data...')) ]);
		let capTableWrap = E('div', { 'class': 'xr-cap-wrap', 'style': 'display:none;' });
		let countInfo = E('span', { 'class': 'xr-badge xr-badge-muted' }, '');

		let scrollToBottom = () => {
			if (logAutoScroll && preEl)
				preEl.scrollTop = preEl.scrollHeight;
		};

		let autoScrollSw = xr_ui.createSwitch(true, (v) => {
			logAutoScroll = v;
			if (v) scrollToBottom();
		});
		let autoScrollWrap = E('label', {
			'style': 'display:inline-flex; align-items:center; gap:5px; font-size:12.5px; cursor:pointer; margin:0 4px 0 0;'
		}, [ autoScrollSw, E('span', {}, _('Auto-scroll')) ]);

		let filterInput = E('input', {
			'type': 'search',
			'class': 'cbi-input-text',
			'style': 'width:240px; min-width:140px;',
			'placeholder': _('Search logs...'),
			'input': () => {
				if (activeLog === 'unmatched')
					renderDnsTable();
				else
					renderLogText();
			}
		});

		let catPillsWrap = E('div', { 'class': 'xr-pill-bar', 'style': 'display:none;' });
		let catPillBtns = {};
		let catDefs = [
			['fallback', _('Fallback DNS')],
			['proxy', _('Proxy DNS')],
			['direct', _('Direct DNS')]
		];
		catDefs.forEach(([cid, lbl]) => {
			let b = E('button', {
				'type': 'button',
				'class': 'xr-pill' + (activeCat === cid ? ' on' : ''),
				'click': () => {
					activeCat = cid;
					Object.keys(catPillBtns).forEach((k) => {
						catPillBtns[k].className = 'xr-pill' + (k === activeCat ? ' on' : '');
					});
					renderDnsTable();
				}
			}, `${lbl} · 0`);
			catPillBtns[cid] = b;
			catPillsWrap.appendChild(b);
		});

		function refreshCatCounts() {
			catDefs.forEach(([cid, lbl]) => {
				if (catPillBtns[cid])
					catPillBtns[cid].textContent = `${lbl} · ${(lastCounts && lastCounts[cid]) || 0}`;
			});
		}

		let copyBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-neutral xr-btn-compact',
			'click': () => xr_ui.copyTextWithFallback(lastFilteredLines.join('\n'), copyBtn)
		}, _('Copy'));

		function updateControls() {
			let isDns = (activeLog === 'unmatched');
			preEl.style.display = isDns ? 'none' : '';
			capTableWrap.style.display = isDns ? '' : 'none';
			catPillsWrap.style.display = isDns ? 'inline-flex' : 'none';
			countInfo.style.display = isDns ? 'none' : '';
			autoScrollWrap.style.display = isDns ? 'none' : 'inline-flex';
			copyBtn.style.display = isDns ? 'none' : '';
			filterInput.placeholder = isDns ? _('Filter domain or IP...') : _('Search logs...');
		}

		function renderLogLine(line, q) {
			let low = line.toLowerCase();
			let cls = 'xr-log-line' + (low.includes('[error]') || low.includes('error]') || low.includes('failed') || low.includes('fatal')
				? ' err'
				: (low.includes('[warning]') || low.includes('warn') ? ' warn' : ''));
			if (!q)
				return E('div', { 'class': cls }, line);
			let parts = [], idx = 0, pos;
			while ((pos = low.indexOf(q, idx)) >= 0) {
				if (pos > idx) parts.push(line.slice(idx, pos));
				parts.push(E('mark', { 'class': 'xr-log-hl' }, line.slice(pos, pos + q.length)));
				idx = pos + q.length;
			}
			if (idx < line.length) parts.push(line.slice(idx));
			return E('div', { 'class': cls }, parts);
		}

		function renderLogText() {
			let q = (filterInput.value || '').trim().toLowerCase();
			let lines = lastRawText ? lastRawText.split(/\r?\n/).filter((l) => l.length > 0) : [];
			let filtered = lines.filter((l) => {
				let low = l.toLowerCase();
				if (q && !low.includes(q))
					return false;
				return true;
			});
			lastFilteredLines = filtered;
			countInfo.textContent = _('%s entries').format(filtered.length);
			if (filtered.length) {
				dom.content(preEl, filtered.map((l) => renderLogLine(l, q)));
				scrollToBottom();
			} else {
				dom.content(preEl, [
					E('div', { 'style': 'opacity:0.65;' }, _('Log is empty.'))
				]);
			}
		}

		function renderDnsTable() {
			let q = (filterInput.value || '').trim().toLowerCase();
			let rows = lastItems.filter((it) => {
				if ((it.category || 'fallback') !== activeCat)
					return false;
				if (!q)
					return true;
				if ((it.domain || '').toLowerCase().includes(q))
					return true;
				return (it.ips || []).some((ip) => ip.toLowerCase().includes(q));
			});

			if (!rows.length) {
				capTableWrap.innerHTML = '';
				capTableWrap.appendChild(E('div', { 'style': 'padding:26px 16px; text-align:center; opacity:0.65;' },
					_('No matching queries in the retained DNS log.')));
				return;
			}

			let tbody = E('tbody', {});
			let monoFont = 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace';
			rows.forEach((it) => {
				let ips = Array.isArray(it.ips) ? it.ips : [];
				let shownIps = ips.slice(0, 3);
				let moreIps = ips.length - shownIps.length;
				let ipNodes = shownIps.length
					? shownIps.map((ip) => E('span', { 'style': `display:inline-block; padding:1px 7px; border-radius:5px; background:rgba(128,128,128,0.1); font-family:${monoFont}; font-size:11.5px;` }, ip))
					: [E('span', { 'style': 'opacity:0.45;' }, '-')];
				if (moreIps > 0)
					ipNodes.push(E('span', { 'style': 'font-size:11.5px; opacity:0.65; padding-left:2px;' }, '+' + moreIps));
				let actBtns = {};
				let makeBtn = (act, label) => {
					let isActive = (it.assigned === act);
					let b = E('button', {
						'type': 'button',
						'class': 'btn cbi-button xr-btn-compact xr-traffic-btn xr-traffic-' + act + (isActive ? ' active' : ''),
						'aria-pressed': String(isActive),
						'aria-label': label + ' · ' + it.domain,
						'click': () => {
							Object.values(actBtns).forEach((x) => { x.disabled = true; });
							return L.resolveDefault(xr_ui.callHotRuleAdd(it.domain, act), { result: false }).then((res) => {
								Object.values(actBtns).forEach((x) => { x.disabled = false; });
								if (res && res.result) {
									it.assigned = act;
									renderDnsTable();
									const mode = res.apply_mode || (res.hot ? 'hot' : 'full');
									const msg = (mode === 'hot')
										? _('Hot-applied rule: %s → %s (no restart)').format(it.domain, label)
										: ((mode === 'fast')
											? _('Fast-reloaded Xray: %s → %s (DNS untouched)').format(it.domain, label)
											: _('Saved rule: %s → %s (reloading)').format(it.domain, label));
									xr_ui.showToast(msg, 'ok');
								}
							}).catch(() => {
								Object.values(actBtns).forEach((x) => { x.disabled = false; });
							});
						}
					}, label);
					actBtns[act] = b;
					return b;
				};

				tbody.appendChild(E('tr', {}, [
					E('td', { 'style': 'font-weight:500; word-break:break-word;' }, [
						E('span', {}, it.domain),
						it.count > 1 ? E('span', { 'style': 'display:inline-block; margin-left:6px; padding:0 6px; border-radius:999px; background:rgba(128,128,128,0.13); font-size:11px; opacity:0.8;' }, '×' + it.count) : ''
					]),
					E('td', { 'title': ips.join(', ') }, E('div', { 'style': 'display:flex; flex-wrap:wrap; gap:4px; align-items:center;' }, ipNodes)),
					E('td', { 'style': `white-space:nowrap; font-family:${monoFont}; font-size:12px; opacity:0.65;` }, it.last_time || '-'),
					E('td', { 'style': 'text-align:right;' }, E('div', { 'class': 'xr-traffic-actions' }, [
						makeBtn('direct', _('Direct')),
						makeBtn('proxy', _('Proxy')),
						makeBtn('block', _('Block'))
					]))
				]));
			});

			let tbl = E('table', { 'class': 'xr-cap-tbl' }, [
				E('thead', {}, E('tr', {}, [
					E('th', {}, _('Domain (retained DNS log)')),
					E('th', {}, _('Resolved IPs')),
					E('th', { 'style': 'width:76px;' }, _('Time')),
					E('th', { 'style': 'width:196px; text-align:right;' }, _('Quick Route'))
				])),
				tbody
			]);
			capTableWrap.innerHTML = '';
			capTableWrap.appendChild(tbl);
		}

		function refreshDns() {
			return L.resolveDefault(xr_ui.callDnsUnmatchedList(), { counts: {}, items: [] }).then((res) => {
				lastCounts = (res && res.counts) ? res.counts : { fallback: 0, proxy: 0, direct: 0 };
				lastItems = (res && Array.isArray(res.items)) ? res.items : [];
				refreshCatCounts();
				renderDnsTable();
			});
		}

		let tabBtns = {};
		let tabsBar = E('div', { 'class': 'xr-log-seg' }, [
			['xray-c', _('Xray Log')],
			['xroute', _('XRoute Log')],
			['unmatched', _('DNS Log')]
		].map(([id, label]) => {
			let btn = E('button', {
				'type': 'button',
				'class': 'xr-log-seg-btn' + (activeLog === id ? ' active' : ''),
				'click': () => {
					if (activeLog === id)
						return;
					activeLog = id;
					filterInput.value = '';
					Object.keys(tabBtns).forEach((k) => {
						tabBtns[k].className = 'xr-log-seg-btn' + (k === activeLog ? ' active' : '');
					});
					updateControls();
					refreshLog();
				}
			}, label);
			tabBtns[id] = btn;
			return btn;
		}));

		let refreshBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-neutral xr-btn-compact',
			'click': () => refreshLog()
		}, _('Refresh'));

		let cleanBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button cbi-button-reset xr-btn-compact',
			'click': () => xr_ui.callLogClean(activeLog === 'unmatched' ? 'xray-dns' : activeLog).then(refreshLog)
		}, _('Clean log'));

		function refreshLog() {
			if (activeLog === 'unmatched')
				return refreshDns();
			return fs.read_direct(String.format('%s/%s.log', xr_run_dir, activeLog), 'text')
				.then((res) => {
					lastRawText = (res || '').trim();
					renderLogText();
				}).catch((err) => {
					lastRawText = '';
					lastFilteredLines = [];
					dom.content(preEl, [
						E('div', { 'style': 'opacity:0.65;' },
							err.toString().includes('NotFoundError')
								? _('Log file does not exist.')
								: _('Unknown error: %s').format(err))
					]);
				});
		}

		updateControls();
		refreshLog();
		poll.add(refreshLog);

		return E([], [
			E('h2', {}, _('XRoute')),
			E('div', { 'class': 'xr-log-box' }, [
				E('div', { 'class': 'xr-log-top' }, [
					tabsBar,
					E('div', { 'style': 'display:flex; align-items:center; flex-wrap:wrap; gap:8px;' }, [
						autoScrollWrap,
						refreshBtn,
						copyBtn,
						cleanBtn
					])
				]),
				E('div', { 'class': 'xr-log-bar' }, [
					catPillsWrap,
					countInfo,
					filterInput
				]),
				capTableWrap,
				preEl
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
