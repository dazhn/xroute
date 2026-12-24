/*
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * Copyright (C) 2022-2026 ImmortalWrt.org / XRoute
 */

'use strict';
'require baseclass';
'require dom';
'require form';
'require rpc';
'require uci';
'require ui';
'require validation';

const callServiceList = rpc.declare({
	object: 'service',
	method: 'list',
	params: ['name'],
	expect: { '': {} }
});

const callUciCommit = rpc.declare({
	object: 'uci',
	method: 'commit',
	params: ['config']
});

const callApplyPreset = rpc.declare({
	object: 'luci.xroute',
	method: 'preset_apply',
	params: ['preset', 'node', 'reload'],
	expect: { '': {} }
});

const callSetMainNode = rpc.declare({
	object: 'luci.xroute',
	method: 'set_main_node',
	params: ['node', 'reload'],
	expect: { '': {} }
});

const callNodeHotOp = rpc.declare({
	object: 'luci.xroute',
	method: 'node_hot_op',
	params: ['action', 'node'],
	expect: { '': {} }
});

const callServiceAction = rpc.declare({
	object: 'luci.xroute',
	method: 'service_action',
	params: ['action'],
	expect: { '': {} }
});

const callModeStatus = rpc.declare({
	object: 'luci.xroute',
	method: 'mode_status',
	expect: { '': {} }
});

const callSetMode = rpc.declare({
	object: 'luci.xroute',
	method: 'set_mode',
	params: ['mode'],
	expect: { '': {} }
});

const callLatencyCheck = rpc.declare({
	object: 'luci.xroute',
	method: 'latency_check',
	params: ['site'],
	expect: { '': {} }
});

const callEgressIp = rpc.declare({
	object: 'luci.xroute',
	method: 'egress_ip',
	expect: { '': {} }
});

const callSoftwareStatus = rpc.declare({
	object: 'luci.xroute', method: 'software_status', expect: { '': {} }
});
const callInstallUpdate = rpc.declare({
	object: 'luci.xroute', method: 'install_update', params: ['component', 'version'], expect: { '': {} }
});
const callCheckUpdates = rpc.declare({
	object: 'luci.xroute',
	method: 'check_updates',
	params: ['refresh'],
	expect: { '': {} }
});

const callResVersion = rpc.declare({
	object: 'luci.xroute',
	method: 'resources_get_version',
	params: ['type'],
	expect: { '': {} }
});

const callResUpdate = rpc.declare({
	object: 'luci.xroute',
	method: 'resources_update',
	params: ['type', 'lang', 'async', 'source'],
	expect: { '': {} }
});

const callLogClean = rpc.declare({
	object: 'luci.xroute',
	method: 'log_clean',
	params: ['type'],
	expect: { '': {} }
});

const callConntrackFlush = rpc.declare({
	object: 'luci.xroute',
	method: 'conntrack_flush',
	expect: { '': {} }
});

const callRuntimeStatus = rpc.declare({
	object: 'luci.xroute',
	method: 'runtime_status',
	expect: { '': {} }
});

const callGeoLookup = rpc.declare({
	object: 'luci.xroute',
	method: 'geo_lookup',
	params: ['query', 'action'],
	expect: { '': {} }
});

const callBindDhcpLease = rpc.declare({
	object: 'luci.xroute',
	method: 'bind_dhcp_lease',
	params: ['mac', 'ip', 'name'],
	expect: { '': {} }
});

const callDnsUnmatchedList = rpc.declare({
	object: 'luci.xroute',
	method: 'dns_unmatched_list',
	expect: { '': {} }
});

const callHotRuleAdd = rpc.declare({
	object: 'luci.xroute',
	method: 'hot_rule_add',
	params: ['domain', 'action'],
	expect: { '': {} }
});

const callGeoDataTags = rpc.declare({
	object: 'luci.xroute',
	method: 'geodata_tags',
	expect: { '': {} }
});

const callCleanUnsupportedGeoTags = rpc.declare({
	object: 'luci.xroute',
	method: 'clean_unsupported_geotags',
	expect: { '': {} }
});

const callConfigWriteRaw = rpc.declare({
	object: 'luci.xroute',
	method: 'config_write',
	params: ['op', 'payload'],
	expect: { '': {} }
});

function callConfigWrite(op, data) {
	return callConfigWriteRaw(String(op || ''), JSON.stringify(data || {}));
}

const callRuleSubsStatus = rpc.declare({
	object: 'luci.xroute',
	method: 'rule_subs_status',
	expect: { '': {} }
});

const callRuleSubPreview = rpc.declare({
	object: 'luci.xroute',
	method: 'rule_sub_preview',
	params: ['id'],
	expect: { '': {} }
});

const callUpdateRuleSubs = rpc.declare({
	object: 'luci.xroute',
	method: 'update_rule_subs',
	params: ['id', 'compile_only'],
	expect: { '': {} }
});

const callUpdateSubscriptions = rpc.declare({
	object: 'luci.xroute',
	method: 'update_subscriptions',
	expect: { '': {} }
});

const stubValidator = {
	factory: validation,
	apply(type, value, args) {
		if (value != null)
			this.value = value;

		return validation.types[type].apply(this, args);
	},
	assert(condition) {
		return !!condition;
	}
};

function formatSummaryList(prefix, val, maxItems) {
	if (!val)
		return null;
	let arr = Array.isArray(val) ? val.filter(Boolean) : [String(val)];
	if (!arr.length)
		return null;
	let limit = maxItems || 3;
	let shown = arr.slice(0, limit).join(', ');
	if (arr.length > limit)
		shown += ' …(+' + (arr.length - limit) + ')';
	return prefix + shown;
}

function injectCommonStyles() {
	if (typeof document === 'undefined' || document.getElementById('xr-common-styles'))
		return;

	let style = document.createElement('style');
	style.id = 'xr-common-styles';
	style.textContent = `
.xr-dash-grid {
	display: grid;
	grid-template-columns: repeat(2, minmax(0, 1fr));
	gap: 12px;
	margin-bottom: 12px;
}
@media (max-width: 960px) {
	.xr-dash-grid { grid-template-columns: 1fr; }
}
.xr-card {
	border: 1px solid rgba(128, 128, 128, 0.24);
	border-radius: 4px;
	padding: 12px 14px;
	background: rgba(128, 128, 128, 0.025);
	display: flex;
	flex-direction: column;
	gap: 10px;
	box-sizing: border-box;
	min-width: 0;
}
.xr-card-head {
	display: flex;
	align-items: center;
	justify-content: space-between;
	gap: 8px;
	font-weight: 600;
	font-size: 13.5px;
	padding-bottom: 8px;
	border-bottom: 1px solid rgba(128, 128, 128, 0.18);
	min-height: 32px;
	box-sizing: border-box;
}
.xr-row {
	display: flex;
	align-items: center;
	gap: 8px;
	flex-wrap: wrap;
	font-size: 13px;
}
.xr-rowbox {
	display: flex;
	align-items: center;
	justify-content: space-between;
	gap: 8px;
	padding: 4px 0;
	min-width: 0;
	box-sizing: border-box;
}
.xr-rowbox + .xr-rowbox {
	border-top: 1px solid rgba(128, 128, 128, 0.14);
	padding-top: 8px;
}
.xr-seg {
	display: inline-flex;
	align-self: flex-start;
	width: fit-content;
	flex-shrink: 0;
	align-items: center;
	border: 1px solid rgba(128, 128, 128, 0.28);
	border-radius: 4px;
	overflow: hidden;
}
.xr-seg-btn {
	height: 26px;
	line-height: 24px;
	padding: 0 10px;
	margin: 0;
	border: none;
	border-right: 1px solid rgba(128, 128, 128, 0.22);
	background: transparent;
	color: inherit;
	opacity: 0.72;
	cursor: pointer;
	font-size: 12px;
	font-weight: 500;
	white-space: nowrap;
	flex: 0 0 auto;
}
.xr-modal-sec .xr-seg .xr-seg-btn {
	height: 30px;
	line-height: 28px;
}
.xr-seg-btn:last-child { border-right: none; }
.xr-seg-btn:hover:not(:disabled) { opacity: 1; background: rgba(128, 128, 128, 0.08); }
.xr-seg-btn.active {
	background: rgba(128, 128, 128, 0.2);
	opacity: 1;
	font-weight: 600;
}
.xr-seg-btn:disabled { opacity: 0.4; cursor: not-allowed; }

.xr-badge {
	display: inline-flex;
	align-items: center;
	gap: 4px;
	padding: 2px 8px;
	border-radius: 6px;
	font-size: 12px;
	font-weight: 600;
	line-height: 1.45;
	white-space: nowrap;
	font-variant-numeric: tabular-nums;
}
.xr-badge-ok { background: rgba(46, 160, 67, 0.14); color: #2da44e; }
.xr-badge-err { background: rgba(207, 34, 46, 0.14); color: #cf222e; }
.xr-badge-warn { background: rgba(191, 135, 0, 0.15); color: #9a6700; }
.xr-badge-info,
.xr-badge-purple,
.xr-badge-muted { background: rgba(128, 128, 128, 0.13); color: inherit; }

.xr-proto {
	display: inline-block;
	padding: 1px 5px;
	border-radius: 3px;
	font-size: 11px;
	font-weight: 600;
	font-family: ui-monospace, SFMono-Regular, Consolas, Monaco, monospace;
	text-transform: uppercase;
	background: rgba(128, 128, 128, 0.1);
	border: 1px solid rgba(128, 128, 128, 0.24);
	white-space: nowrap;
}
.xr-proto-nft {
	background: rgba(191, 135, 0, .14);
	border-color: rgba(191, 135, 0, .35);
	color: #9a6700;
}
.xr-proto-chain {
	background: rgba(128, 128, 128, 0.16);
}

.xr-geo-grid {
	display: grid;
	grid-template-columns: repeat(2, minmax(0, 1fr));
	gap: 8px;
}
.xr-geo-tile {
	display: flex;
	align-items: center;
	justify-content: space-between;
	gap: 6px;
	padding: 4px 8px;
	border-radius: 4px;
	border: 1px solid rgba(128, 128, 128, 0.2);
	min-height: 34px;
	box-sizing: border-box;
}
.xr-lat-grid {
	display: grid;
	grid-template-columns: 0.72fr 0.72fr 1.56fr;
	gap: 8px;
	margin-top: auto;
}
@media (max-width: 560px) {
	.xr-lat-grid { grid-template-columns: 1fr; }
}
.xr-lat-tile {
	display: flex;
	flex-direction: column;
	gap: 2px;
	padding: 5px 8px;
	border-radius: 4px;
	border: 1px solid rgba(128, 128, 128, 0.2);
	min-width: 0;
	cursor: pointer;
}
.xr-lat-tile:hover {
	background: rgba(128, 128, 128, 0.06);
	border-color: rgba(128, 128, 128, 0.4);
}
.xr-lat-lbl { font-size: 11.5px; opacity: 0.72; }
.xr-lat-val {
	font-size: 12.5px;
	font-weight: 600;
	overflow: hidden;
	text-overflow: ellipsis;
	white-space: nowrap;
	font-variant-numeric: tabular-nums;
}

.xr-tag {
	display: inline-flex;
	align-items: center;
	gap: 5px;
	padding: 2px 7px;
	border-radius: 3px;
	background: rgba(128, 128, 128, 0.1);
	border: 1px solid rgba(128, 128, 128, 0.24);
	font-size: 12px;
	max-width: 100%;
}
.xr-tag-x {
	cursor: pointer;
	font-weight: 700;
	opacity: 0.68;
	padding: 0 2px;
}
.xr-tag-x:hover { opacity: 1; color: #cf222e; }

.xr-chk {
	width: 15px;
	height: 15px;
	margin: 0;
	cursor: pointer;
	vertical-align: middle;
	flex-shrink: 0;
}
.xr-chk:disabled { cursor: not-allowed; opacity: 0.5; }

.xr-grp-box {
	display: flex;
	flex-direction: column;
	gap: 9px;
	padding: 10px 0 2px 0;
	border-top: 1px solid rgba(128, 128, 128, 0.16);
}
.xr-grp-box:first-of-type {
	border-top: none;
	padding-top: 0;
}
.xr-grp-title {
	font-size: 12.5px;
	font-weight: 600;
	opacity: 0.85;
}
.xr-grid-3c {
	display: grid;
	grid-template-columns: repeat(3, minmax(0, 1fr));
	gap: 10px;
}
.xr-grid-2c {
	display: grid;
	grid-template-columns: repeat(2, minmax(0, 1fr));
	gap: 10px;
}
.xr-grid-geo {
	display: grid;
	grid-template-columns: 1.4fr 1fr;
	gap: 12px;
	align-items: stretch;
}
.xr-re-modbox {
	margin-top: 10px;
	padding: 9px 12px;
	border: 1px solid rgba(128, 128, 128, 0.22);
	border-radius: 6px;
	background: rgba(128, 128, 128, 0.025);
	display: flex;
	flex-direction: column;
	gap: 8px;
}
.xr-re-modhead {
	display: flex;
	align-items: center;
	justify-content: space-between;
	gap: 8px;
	flex-wrap: wrap;
}
.xr-re-chk {
	display: inline-flex;
	align-items: center;
	gap: 6px;
	font-size: 12.5px;
	font-weight: 600;
	cursor: pointer;
	user-select: none;
}
.xr-re-modbody.is-disabled {
	opacity: 0.45;
	pointer-events: none;
}
.xr-re-modgrid {
	display: grid;
	grid-template-columns: minmax(160px, 1.2fr) auto minmax(220px, 1.4fr);
	gap: 10px;
	align-items: start;
}
.xr-re-modgrid.nft {
	grid-template-columns: minmax(180px, 1.3fr) auto;
}
@media (max-width: 820px) {
	.xr-grid-3c, .xr-grid-2c, .xr-grid-geo { grid-template-columns: 1fr; }
}
.xr-vn-form {
	display: flex;
	flex-direction: column;
	gap: 10px;
}
.xr-vn-row {
	display: grid;
	grid-template-columns: 104px minmax(0, 1fr);
	gap: 10px;
	align-items: center;
}
.xr-vn-row.top {
	align-items: start;
}
.xr-vn-lbl {
	font-size: 12.5px;
	font-weight: 600;
	opacity: 0.85;
}
.xr-vn-row.top .xr-vn-lbl {
	padding-top: 6px;
}
.xr-vn-ctl {
	display: flex;
	flex-direction: column;
	gap: 5px;
	min-width: 0;
}
.xr-vn-tip {
	font-size: 11.5px;
	opacity: 0.68;
	line-height: 1.4;
}
.xr-vn-dnat {
	padding: 9px 11px;
	border-radius: 6px;
	border: 1px solid rgba(124, 58, 237, 0.32);
	background: rgba(124, 58, 237, 0.05);
	display: flex;
	flex-direction: column;
	gap: 6px;
}
.xr-vn-dnat-target {
	display: grid;
	grid-template-columns: repeat(auto-fit, minmax(min(155px, 100%), 1fr));
	gap: 8px;
}
.xr-vn-helper {
	display: grid;
	grid-template-columns: minmax(135px, 1fr) minmax(0, 2fr) auto;
	gap: 6px;
	align-items: center;
}
.xr-geo-match { display: flex; min-width: 0; }
.xr-geo-match input { min-width: 0; }
.xr-geo-match-toggle { white-space: nowrap; padding: 0 8px; margin-left: 4px; }
.xr-geo-dialog {
	position: fixed;
	inset: auto;
	margin: 0;
	box-sizing: border-box;
	padding: 16px;
	border: 1px solid var(--border-color-medium, #aaa);
	border-radius: 8px;
	background: var(--background-color-high, Canvas);
	color: var(--text-color-high, CanvasText);
}
.xr-geo-dialog[open] { display: flex; flex-direction: column; }
.xr-geo-dialog::backdrop { background: rgba(0, 0, 0, .35); }
.xr-geo-dialog h4 { flex-shrink: 0; margin: 0 0 10px; }
.xr-geo-dialog-body { display: flex; flex-direction: column; min-height: 0; }
.xr-geo-dialog-body > div { min-height: 0; }
.xr-geo-dialog-body input[type=search] { max-width: 100%; }
.xr-geo-dialog-actions { display: flex; flex-shrink: 0; justify-content: flex-end; margin-top: 12px; }
@media (max-width: 600px) {
	.xr-vn-row { grid-template-columns: minmax(0, 1fr); gap: 4px; }
	.xr-vn-row.top .xr-vn-lbl { padding-top: 0; }
}
@media (max-width: 420px) {
	.xr-vn-helper { grid-template-columns: minmax(0, 1fr) auto; }
	.xr-vn-helper select { grid-column: 1 / -1; }
}
.xr-re-engbar {
	display: flex;
	width: 100%;
	border: 1px solid rgba(128, 128, 128, 0.28);
	border-radius: 6px;
	overflow: hidden;
	background: rgba(128, 128, 128, 0.05);
	margin: 0;
}
.xr-re-engtab {
	flex: 1;
	height: 32px;
	border: none;
	border-right: 1px solid rgba(128, 128, 128, 0.22);
	background: transparent;
	cursor: pointer;
	font-size: 12.5px;
	font-weight: 600;
	color: inherit;
	opacity: 0.68;
	transition: background 0.15s, opacity 0.15s;
}
.xr-re-engtab:last-child { border-right: none; }
.xr-re-engtab:hover:not(:disabled) { opacity: 1; background: rgba(128, 128, 128, 0.08); }
.xr-re-engtab.active {
	opacity: 1;
	background: #2563eb;
	color: #fff;
}
.xr-re-engtab:disabled { opacity: 0.35; cursor: not-allowed; }
.xr-re-pane {
	border: 1px solid rgba(128, 128, 128, 0.22);
	border-radius: 6px;
	padding: 10px 12px;
	background: rgba(128, 128, 128, 0.025);
	display: flex;
	flex-direction: column;
	gap: 8px;
	min-width: 0;
}
.xr-re-list {
	height: 340px;
	overflow-y: auto;
	display: flex;
	flex-direction: column;
	gap: 6px;
	padding-right: 2px;
}
.xr-re-card {
	display: flex;
	align-items: center;
	justify-content: space-between;
	gap: 10px;
	padding: 8px 10px;
	border-radius: 6px;
	border: 1px solid rgba(128, 128, 128, 0.18);
	background: rgba(128, 128, 128, 0.05);
}
.xr-re-card:hover { border-color: rgba(37, 99, 235, 0.38); }
.xr-re-card-main {
	min-width: 0;
	flex: 1;
	display: flex;
	flex-direction: column;
	gap: 4px;
}
.xr-re-val {
	font-family: ui-monospace, SFMono-Regular, Consolas, Monaco, monospace;
	font-size: 12.5px;
	font-weight: 600;
	word-break: break-all;
	line-height: 1.35;
}
.xr-re-meta {
	display: flex;
	align-items: center;
	justify-content: space-between;
	gap: 8px;
	flex-wrap: wrap;
}
.xr-re-type {
	display: inline-block;
	padding: 1px 6px;
	border-radius: 4px;
	font-size: 10.5px;
	font-weight: 600;
	font-family: ui-monospace, SFMono-Regular, Consolas, Monaco, monospace;
	border: 1px solid rgba(37, 99, 235, 0.35);
	background: rgba(37, 99, 235, 0.08);
	color: #2563eb;
}
.xr-re-type.geo { border-color: rgba(124, 58, 237, 0.35); background: rgba(124, 58, 237, 0.08); color: #7c3aed; }
.xr-re-type.ip { border-color: rgba(217, 119, 6, 0.35); background: rgba(217, 119, 6, 0.09); color: #b45309; }
.xr-re-type.l4 { border-color: rgba(16, 185, 129, 0.35); background: rgba(16, 185, 129, 0.09); color: #059669; }
.xr-re-pol {
	font-size: 11px;
	font-weight: 600;
	opacity: 0.72;
	letter-spacing: 0.02em;
	white-space: nowrap;
}
.xr-re-geopill {
	padding: 2px 8px;
	border-radius: 4px;
	border: 1px solid rgba(128, 128, 128, 0.28);
	background: transparent;
	color: inherit;
	font-size: 11.5px;
	cursor: pointer;
	line-height: 1.45;
}
.xr-re-geopill:hover { border-color: #2563eb; color: #2563eb; }
.xr-re-geopill.on { background: #2563eb; border-color: #2563eb; color: #fff; font-weight: 600; }
.xr-dns-tile {
	display: flex;
	flex-direction: column;
	gap: 5px;
	min-width: 0;
}
.xr-field {
	display: flex;
	flex-direction: column;
	gap: 4px;
	min-width: 0;
}
.xr-field-lbl {
	font-size: 12px;
	font-weight: 600;
	opacity: 0.85;
}
.xr-pick-pills {
	display: flex;
	flex-wrap: wrap;
	gap: 4px;
	width: 100%;
}
.xr-pick-pill {
	padding: 1px 7px;
	border-radius: 3px;
	border: 1px solid rgba(128, 128, 128, 0.28);
	background: transparent;
	color: inherit;
	font-size: 11.5px;
	cursor: pointer;
	user-select: none;
}
.xr-pick-pill:hover {
	background: rgba(128, 128, 128, 0.1);
}
.xr-pick-pill.on {
	background: rgba(128, 128, 128, 0.22);
	border-color: rgba(128, 128, 128, 0.55);
	font-weight: 600;
}

.xr-tbl-wrap {
	width: 100%;
	overflow-x: auto;
	border: 1px solid rgba(128, 128, 128, 0.2);
	border-radius: 4px;
}
.xr-tbl {
	width: 100%;
	border-collapse: collapse;
	font-size: 13px;
}
.xr-tbl th, .xr-tbl td {
	padding: 7px 10px;
	text-align: left;
	border-bottom: 1px solid rgba(128, 128, 128, 0.14);
	vertical-align: middle;
}
.xr-tbl tbody tr:last-child td { border-bottom: none; }
.xr-tbl tbody tr:hover { background: rgba(128, 128, 128, 0.04); }
.xr-tbl th {
	font-weight: 600;
	font-size: 12px;
	opacity: 0.78;
	background: rgba(128, 128, 128, 0.05);
	white-space: nowrap;
}
.xr-tbl tr.disabled-row { opacity: 0.5; }
.xr-tbl tr.disabled-row:hover { opacity: 0.85; }
.xr-subsec-head {
	display: flex;
	align-items: center;
	justify-content: space-between;
	gap: 8px;
	padding: 4px 2px;
}
.xr-modal-sec {
	padding: 0 0 10px 0;
	border-bottom: 1px solid rgba(128, 128, 128, 0.16);
	margin-bottom: 10px;
}
.xr-modal-sec:last-child {
	border-bottom: none;
	margin-bottom: 0;
	padding-bottom: 0;
}
.xr-modal-sec-title {
	font-size: 12.5px;
	font-weight: 600;
	margin-bottom: 8px;
	display: flex;
	align-items: center;
	justify-content: space-between;
	gap: 8px;
}
.xr-toast {
	position: fixed;
	bottom: 20px;
	right: 20px;
	z-index: 10000;
	padding: 8px 14px;
	border-radius: 4px;
	background: #2b2f36;
	color: #f3f4f6;
	font-size: 12.5px;
	border: 1px solid rgba(255, 255, 255, 0.14);
	box-shadow: 0 4px 14px rgba(0, 0, 0, 0.22);
	max-width: 400px;
}
.xr-toast.err { border-left: 3px solid #cf222e; }
.xr-toast.ok { border-left: 3px solid #2da44e; }
.xr-btn-compact {
	padding: 2px 9px !important;
	min-height: 26px !important;
	line-height: 1.35 !important;
	font-size: 12px !important;
}
.xr-tbl th.xr-col-enable, .xr-tbl td.xr-col-enable {
	width: 64px;
	text-align: center;
}
.xr-tbl th.xr-col-actions, .xr-tbl td.xr-col-actions { text-align: right; white-space: nowrap; }
.xr-policy-cell { display: flex; flex-wrap: wrap; align-items: center; gap: 5px; min-width: 0; }
.xr-policy-detail { max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.xr-badge-info { background: rgba(37, 99, 235, .13); color: #2563eb; }
.xr-badge-purple { background: rgba(124, 58, 237, .13); color: #7c3aed; }
.xr-outbound-select { width: 100%; min-width: 0; max-width: 100%; margin: 0; }
.xr-node-label { display: inline-flex; align-items: center; min-width: 0; gap: 6px; max-width: 100%; }
.xr-node-label > .xr-proto { flex: none; }
.xr-node-label > .xr-node-name { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.xr-dashboard-node { text-align: left; color: inherit; font: inherit; padding: 0; border: 0; background: transparent; }
.xr-dashboard-label { font-weight: 600; font-size: 12px; white-space: nowrap; flex-shrink: 0; }
.xr-dashboard-align { min-width: 58px; text-align: right; }
.xr-traffic-actions { display: inline-flex; gap: 4px; align-items: center; }
.xr-traffic-actions .xr-traffic-btn {
	color: var(--xr-traffic-color, inherit);
	background: transparent;
	border: 1px solid rgba(128, 128, 128, .24);
}
.xr-traffic-actions .xr-traffic-btn.active { border-color: currentColor; font-weight: 700; }
.xr-traffic-direct { --xr-traffic-color: #16804a; }
.xr-traffic-proxy { --xr-traffic-color: #2563eb; }
.xr-traffic-block { --xr-traffic-color: #c12938; }
@media (prefers-color-scheme: dark) {
	.xr-badge-info, .xr-traffic-proxy { color: #93b9ff; --xr-traffic-color: #93b9ff; }
	.xr-badge-purple { color: #ccb4ff; }
	.xr-traffic-direct { --xr-traffic-color: #86dbac; }
	.xr-traffic-block { --xr-traffic-color: #fca5a5; }
	.xr-proto-nft { color: #f1c973; }
}
.xr-outbound-select:focus-visible,
:is(.xr-tbl-wrap, .xr-log-box, .xr-card) :is(button, input, select):focus-visible {
	outline: 2px solid #5272f7;
	outline-offset: 2px;
}
`;
	document.head.appendChild(style);
}

function injectModalStyles() {
	injectCommonStyles();
	if (typeof document === 'undefined' || document.getElementById('xr-modal-styles'))
		return;

	let style = document.createElement('style');
	style.id = 'xr-modal-styles';
	style.textContent = `
.cbi-modal .cbi-value {
	padding: 4px 0 !important;
	margin-bottom: 3px !important;
}
.cbi-modal .cbi-value-title {
	width: 140px;
	padding-right: 10px;
	pointer-events: none;
	line-height: 1.4;
}
.cbi-modal .cbi-value-description {
	font-size: 11.5px;
	line-height: 1.35;
	margin: 3px 0 0 0;
	opacity: 0.78;
}
.cbi-modal .cbi-value-field > select,
.cbi-modal .cbi-value-field > input[type="text"],
.cbi-modal .cbi-value-field > .cbi-dropdown {
	width: auto !important;
	min-width: 170px;
	max-width: 280px;
}
.cbi-modal .cbi-checkbox {
	display: inline-flex;
	width: auto;
}
#cbi-xroute-routing_rule .cbi-section-table th,
#cbi-xroute-routing_rule .cbi-section-table td {
	white-space: nowrap;
	vertical-align: middle;
}
#cbi-xroute-routing_rule .cbi-section-table td[data-name="_match_summary"] {
	white-space: normal !important;
	word-break: break-word;
	overflow-wrap: anywhere;
	min-width: 180px;
	line-height: 1.45;
}
#cbi-xroute-routing_rule .cbi-section-table td.cbi-section-actions > div {
	display: inline-flex;
	flex-wrap: nowrap;
	gap: 4px;
	white-space: nowrap;
}
`;
	document.head.appendChild(style);
}

let toastTimer = null;
function showToast(msg, kind) {
	injectCommonStyles();
	let existing = document.getElementById('xr-toast-el');
	if (existing)
		existing.remove();
	if (toastTimer) {
		clearTimeout(toastTimer);
		toastTimer = null;
	}
	let autoErr = /fail|error|invalid|required|失败|错误/i.test(String(msg || ''));
	let cls = kind || (autoErr ? 'err' : 'ok');
	let el = E('div', { 'id': 'xr-toast-el', 'class': 'xr-toast ' + cls }, String(msg || ''));
	document.body.appendChild(el);
	toastTimer = setTimeout(() => {
		el.remove();
		toastTimer = null;
	}, 2800);
}

function createSwitch(checked, onToggle, disabled) {
	let chk = E('input', Object.assign({
		'type': 'checkbox',
		'class': 'xr-chk',
		'change': () => {
			if (chk.disabled)
				return;
			if (typeof onToggle === 'function')
				onToggle(!!chk.checked, chk);
		}
	}, checked ? { 'checked': '' } : {}, disabled ? { 'disabled': '' } : {}));
	chk._setChecked = (v) => {
		chk.checked = !!v;
	};
	return chk;
}

function nodeLabel(label) {
	label = String(label || '');
	let parts = /^\[([^\]]+)\]\s*(.*)$/.exec(label);
	let name = parts ? parts[2] : label;
	return E('span', { 'class': 'xr-node-label' }, [
		parts ? E('span', { 'class': 'xr-proto' }, parts[1]) : '',
		E('span', { 'class': 'xr-node-name', 'title': name }, name)
	]);
}

function createOutboundSelect(actions, nodes, value, attrs) {
	let toOption = ([id, label]) => E('option', { 'value': id }, label);
	let options = actions.map(toOption);
	let dedicated = Object.entries(nodes).map(toOption);
	if (value && !nodes[value] && !actions.some(([id]) => id === value))
		dedicated.push(toOption([value, value]));
	if (dedicated.length)
		options.push(E('optgroup', { 'label': _('Dedicated Proxy') }, dedicated));
	let select = E('select', Object.assign({
		'class': 'cbi-input-select xr-outbound-select',
		'aria-label': _('Policy')
	}, attrs), options);
	if (value != null)
		select.value = value;
	return select;
}

function parseTags(str) {
	return String(str || '').split(/[\r\n,]+/).map((s) => s.trim()).filter(Boolean);
}

let GEO_SOURCES_META = {
	geoip: [
		{ id: 'xtls', name: 'XTLS Lite', label: 'XTLS Lite (~2.1MB · CN/RU/IR)', sizeMb: 2.1, short: 'XTLS Lite', regions: ['china', 'proxy_mainland_china', 'ir', 'ru'] },
		{ id: 'loyalsoldier', name: 'Loyalsoldier Full', label: 'Loyalsoldier Full (~15.9MB)', sizeMb: 15.9, short: 'Loyalsoldier', regions: null },
		{ id: 'metacubex', name: 'MetaCubeX Full', label: 'MetaCubeX Full (~15.9MB)', sizeMb: 15.9, short: 'MetaCubeX', regions: null },
		{ id: 'chocolate4u', name: 'Chocolate4U Iran Full', label: 'Chocolate4U Iran Full (~15.8MB)', sizeMb: 15.8, short: 'Iran', regions: null },
		{ id: 'dustinwin', name: 'DustinWin Full', label: 'DustinWin Full (~15.9MB)', sizeMb: 15.9, short: 'DustinWin', regions: null },
		{ id: 'runetfreedom', name: 'runetfreedom Russia Full', label: 'runetfreedom Russia Full (~17.3MB)', sizeMb: 17.3, short: 'Russia', regions: null }
	],
	geosite: [
		{ id: 'xtls', name: 'XTLS Lite', label: 'XTLS Lite (~7.4MB)', sizeMb: 7.4, short: 'XTLS Lite', regions: null },
		{ id: 'loyalsoldier', name: 'Loyalsoldier Full', label: 'Loyalsoldier Full (~11.3MB)', sizeMb: 11.3, short: 'Loyalsoldier', regions: null },
		{ id: 'metacubex', name: 'MetaCubeX Full', label: 'MetaCubeX Full (~4.2MB)', sizeMb: 4.2, short: 'MetaCubeX', regions: null },
		{ id: 'chocolate4u', name: 'Chocolate4U Iran Full', label: 'Chocolate4U Iran Full (~8.3MB)', sizeMb: 8.3, short: 'Iran', regions: null },
		{ id: 'dustinwin', name: 'DustinWin Full', label: 'DustinWin Full (~4.9MB · CN)', sizeMb: 4.9, short: 'DustinWin', regions: ['china', 'proxy_mainland_china'] },
		{ id: 'runetfreedom', name: 'runetfreedom Russia Full', label: 'runetfreedom Russia Full (~90.6MB)', sizeMb: 90.6, short: 'Russia', regions: null, largeWarn: true }
	]
};

let REGION_MANDATORY_TAGS = {
	china: { geoip: ['cn'], geosite: ['cn'] },
	proxy_mainland_china: { geoip: ['cn'], geosite: ['cn'] },
	ir: { geoip: ['ir'], geosite: ['category-ir'] },
	ru: { geoip: ['ru'], geosite: ['category-ru'] },
};

let XTLS_GEOIP_KNOWN = new Set(['blacklist-ir', 'blacklist-ru', 'cloudflare', 'cloudfront', 'cn', 'doh', 'facebook', 'fastly', 'google', 'in-cn', 'in-cn@cmcc', 'in-cn@ctcc', 'in-cn@cucc', 'in-ir', 'in-ru', 'ir', 'netflix', 'private', 'ru', 'telegram', 'tor', 'twitter']);
let DUSTINWIN_GEOSITE_TAGS = new Set([
	'ads', 'ai', 'apple-cn', 'appletv', 'bilibili', 'cn', 'disney', 'fakeip-filter', 'games', 'games-cn',
	'gfw', 'google-cn', 'max', 'media', 'microsoft-cn', 'netflix', 'networktest', 'primevideo', 'private',
	'proxy', 'spotify', 'tiktok', 'tld-proxy', 'trackerslist', 'youtube'
]);
let DUSTINWIN_ONLY_GEOSITE = new Set(['ads', 'ai', 'games', 'games-cn', 'media', 'proxy', 'tld-proxy', 'fakeip-filter', 'networktest', 'trackerslist']);
let RU_ONLY_GEOSITE = new Set(['ru-blocked', 'ru-blocked-all', 'ru-available-only-inside', 'antifilter-download', 'antifilter-download-community', 'refilter']);
let RU_ONLY_GEOIP = new Set(['ru-blocked', 'ru-blocked-community', 'ru-whitelist']);

function applyGeoCatalog(cat) {
	if (!cat || typeof cat !== 'object')
		return;
	if (cat.sources && Array.isArray(cat.sources.geoip) && Array.isArray(cat.sources.geosite)) {
		let mapSrc = (list) => list.map((it) => Object.assign({}, it, { label: it.labelEn || it.label }));
		GEO_SOURCES_META = {
			geoip: mapSrc(cat.sources.geoip),
			geosite: mapSrc(cat.sources.geosite)
		};
	}
	if (cat.region_mandatory && typeof cat.region_mandatory === 'object')
		REGION_MANDATORY_TAGS = cat.region_mandatory;
	if (cat.tag_rules && typeof cat.tag_rules === 'object') {
		let tr = cat.tag_rules;
		if (Array.isArray(tr.xtls_geoip_known)) XTLS_GEOIP_KNOWN = new Set(tr.xtls_geoip_known);
		if (Array.isArray(tr.dustinwin_geosite_tags)) DUSTINWIN_GEOSITE_TAGS = new Set(tr.dustinwin_geosite_tags);
		if (Array.isArray(tr.dustinwin_only_geosite)) DUSTINWIN_ONLY_GEOSITE = new Set(tr.dustinwin_only_geosite);
		if (Array.isArray(tr.ru_only_geosite)) RU_ONLY_GEOSITE = new Set(tr.ru_only_geosite);
		if (Array.isArray(tr.ru_only_geoip)) RU_ONLY_GEOIP = new Set(tr.ru_only_geoip);
	}
}

function getGeoSourceList(kind) {
	return GEO_SOURCES_META[kind === 'geoip' ? 'geoip' : 'geosite'] || [];
}

function getGeoSourceShortLabel(src) {
	let s = String(src || 'xtls');
	let list = GEO_SOURCES_META.geoip;
	for (let i = 0; i < list.length; i++)
		if (list[i].id === s) return list[i].short;
	return s;
}

function missingRegionTags(region, data, preset) {
	const required = (preset && data && data.catalog && data.catalog.region_preset_tags || REGION_MANDATORY_TAGS)[region];
	const missing = [];
	if (!required || !data) return missing;
	['geoip', 'geosite'].forEach(function (kind) {
		const tags = data[kind + '_tags'];
		if (!Array.isArray(tags)) return;
		(required[kind] || []).forEach(function (tag) {
			if (tags.indexOf(tag) < 0) missing.push(kind + ':' + tag);
		});
	});
	return missing;
}

function evaluateGeoSourceSwitch(kind, targetSrc, activeRegion, activeTags) {
	let k = (kind === 'geoip') ? 'geoip' : 'geosite';
	let meta = getGeoSourceList(k).find((x) => x.id === targetSrc) || getGeoSourceList(k)[1];
	let region = String(activeRegion || '').trim();
	let req = REGION_MANDATORY_TAGS[region];
	if (req && meta && Array.isArray(meta.regions) && meta.regions.indexOf(region) < 0) {
		return {
			blocked: true,
			meta,
			requiredTags: req[k] || [],
			missingTags: []
		};
	}

	let missing = [];
	let seen = new Set();
	(activeTags || []).forEach((raw) => {
		let t = String(raw || '').trim().toLowerCase();
		if (!t) return;
		let base = t.includes('@') ? t.split('@')[0] : t;
		let willMiss = false;
		if (k === 'geoip') {
			if (targetSrc === 'xtls' && !XTLS_GEOIP_KNOWN.has(base))
				willMiss = true;
			else if (targetSrc !== 'runetfreedom' && RU_ONLY_GEOIP.has(base))
				willMiss = true;
		} else {
			if (targetSrc === 'dustinwin') {
				if (!DUSTINWIN_GEOSITE_TAGS.has(base))
					willMiss = true;
			} else {
				if (base === 'gfw' && (targetSrc === 'xtls' || targetSrc === 'chocolate4u' || targetSrc === 'runetfreedom'))
					willMiss = true;
				else if (DUSTINWIN_ONLY_GEOSITE.has(base))
					willMiss = true;
				else if (targetSrc !== 'runetfreedom' && RU_ONLY_GEOSITE.has(base))
					willMiss = true;
				else if (targetSrc !== 'chocolate4u' && base === 'ir')
					willMiss = true;
			}
		}
		if (willMiss && !seen.has(t)) {
			seen.add(t);
			missing.push(t);
		}
	});

	return {
		blocked: false,
		meta,
		requiredTags: [],
		missingTags: missing,
		largeWarn: !!(meta && meta.largeWarn)
	};
}

function createGeoPicker(opts) {
	let getValue = opts.getValue;
	let setValue = opts.setValue;
	let ruleInput = opts.ruleInput;
	let tagName = ruleInput ? (tag) => tag.replace(/^(?:geoip|geosite):\s*/i, '').toLowerCase() : (tag) => tag;
	let placeholder = opts.placeholder || '';
	let parsedTags = Array.isArray(opts.parsedTags) ? opts.parsedTags : [];
	let tagSet = new Set(parsedTags.map((t) => String(t).toLowerCase()));
	let hasParsed = tagSet.size > 0;
	let kind = opts.kind || 'geosite';

	let isTagSupported = (tag) => {
		if (!hasParsed) return true;
		let t = String(tag || '').trim().toLowerCase();
		if (!t) return true;
		let base = t.includes('@') ? t.split('@')[0] : t;
		return (kind === 'geoip' && base === 'private') || tagSet.has(base);
	};

	let tagsWrap = E('div', { 'class': 'xr-row', 'style': 'gap:4px;' });
	let parsedBox = E('div', { 'style': 'display:flex; flex-direction:column; gap:5px;' });
	let filterQuery = '';
	let fallbackInput = !hasParsed && !ruleInput ? E('input', {
		'type': 'text',
		'class': 'cbi-input-text',
		'style': 'width:100%;',
		'placeholder': placeholder,
		'value': getValue() || ''
	}) : null;

	let toggleTag = (tag) => {
		let arr = parseTags(getValue());
		let on = !arr.some((value) => tagName(value) === tagName(tag));
		arr = on ? [...arr, tag] : arr.filter((value) => tagName(value) !== tagName(tag));
		setValue(arr.join(ruleInput ? ', ' : ','));
		if (!ruleInput) sync();
		return on;
	};

	let parsedListWrap = E('div', {
		'class': 'xr-pick-pills',
		'style': 'max-height:' + (ruleInput ? 'min(320px, 48vh)' : '152px') + '; overflow-y:auto; overscroll-behavior:contain; align-content:flex-start; box-sizing:border-box; padding:6px; border:1px solid rgba(128,128,128,0.22); border-radius:4px; background:rgba(128,128,128,0.02);'
	});
	let parsedFilterEl = E('input', {
		'type': 'search',
		'class': 'cbi-input-text',
		'aria-label': _('Search parsed tags...'),
		'style': 'width:190px; height:25px; font-size:12px; padding:1px 8px;',
		'placeholder': _('Search parsed tags...')
	});
	let parsedCountEl = E('span', { 'style': 'font-size:11.5px; opacity:0.72;' }, '');

	let syncParsedList = (selected) => {
		if (!hasParsed && !ruleInput) {
			parsedBox.style.display = 'none';
			return;
		}
		parsedBox.style.display = 'flex';
		let q = filterQuery.trim().toLowerCase();
		let matched = q ? parsedTags.filter((t) => t.includes(q)) : parsedTags;
		let shown = ruleInput ? matched : matched.slice(0, 160);
		let selectedTags = new Set(selected.map(tagName));
		parsedCountEl.textContent = q
			? _('%d / %d tags').format(matched.length, parsedTags.length)
			: _('%d tags in local .dat').format(parsedTags.length);
		dom.content(parsedListWrap, shown.length ? shown.map((tag) => {
			let on = selectedTags.has(tagName(tag));
			return E('button', {
				'type': 'button', 'aria-pressed': String(on),
				'class': 'xr-pick-pill' + (on ? ' on' : ''),
				'click': (event) => {
					let selected = toggleTag(tag);
					if (ruleInput) {
						let button = event.currentTarget;
						button.classList.toggle('on', selected);
						button.setAttribute('aria-pressed', String(selected));
						button.textContent = (selected ? '✓ ' : '') + tag;
					}
				}
			}, (on ? '✓ ' : '') + tag);
		}) : [E('span', { 'style': 'font-size:11.5px; opacity:0.65;' }, hasParsed ? _('No matching tags') : _('No tags parsed'))]);
	};

	parsedFilterEl.addEventListener('input', () => {
		filterQuery = parsedFilterEl.value;
		syncParsedList(parseTags(getValue()));
		parsedListWrap.scrollTop = 0;
	});

	dom.content(parsedBox, [
		E('div', { 'class': 'xr-row', 'style': 'justify-content:space-between; gap:6px;' }, [
			parsedCountEl,
			parsedFilterEl
		]),
		parsedListWrap
	]);

	if (ruleInput) {
		ruleInput.addEventListener('input', () => {
			let scrollTop = parsedListWrap.scrollTop;
			syncParsedList(parseTags(getValue()));
			parsedListWrap.scrollTop = scrollTop;
		});
		syncParsedList(parseTags(getValue()));
		return parsedBox;
	}

	let sync = () => {
		let curStr = getValue() || '';
		let selected = parseTags(curStr);
		if (fallbackInput && fallbackInput.value !== curStr)
			fallbackInput.value = curStr;
		tagsWrap.style.display = selected.length ? 'flex' : 'none';
		dom.content(tagsWrap, selected.map((tag) => {
			let ok = isTagSupported(tag);
			return E('span', {
				'class': 'xr-tag',
				'style': ok ? '' : 'border-color:#cf222e; color:#cf222e; background:rgba(207,34,46,0.1);',
				'title': ok ? '' : _('Not supported by currently installed GeoData file')
			}, [
				E('span', {}, (ok ? '' : '⚠ ') + tag),
				E('span', { 'class': 'xr-tag-x', 'click': () => toggleTag(tag) }, '×')
			]);
		}));
		syncParsedList(selected);
	};

	if (fallbackInput) {
		fallbackInput.addEventListener('input', () => {
			setValue(fallbackInput.value);
			sync();
		});
	}

	sync();
	return E('div', { 'style': 'display:flex; flex-direction:column; gap:6px; width:100%;' }, [
		tagsWrap,
		fallbackInput,
		parsedBox
	].filter(Boolean));
}

function copyTextWithFallback(text, btn) {
	let done = () => {
		if (btn) {
			let orig = btn.textContent;
			btn.textContent = _('Copied!');
			setTimeout(() => { btn.textContent = orig; }, 1400);
		} else {
			showToast(_('Copied!'), 'ok');
		}
	};
	if (navigator.clipboard && navigator.clipboard.writeText) {
		navigator.clipboard.writeText(text).then(done).catch(() => {
			let ta = document.createElement('textarea');
			ta.value = text;
			ta.style.position = 'fixed';
			ta.style.opacity = '0';
			document.body.appendChild(ta);
			ta.select();
			try { document.execCommand('copy'); done(); } catch (e) {}
			document.body.removeChild(ta);
		});
	} else {
		let ta = document.createElement('textarea');
		ta.value = text;
		ta.style.position = 'fixed';
		ta.style.opacity = '0';
		document.body.appendChild(ta);
		ta.select();
		try { document.execCommand('copy'); done(); } catch (e) {}
		document.body.removeChild(ta);
	}
}

return baseclass.extend({
	injectCommonStyles,
	injectModalStyles,
	showToast,
	createSwitch,
	createOutboundSelect,
	nodeLabel,
	createGeoPicker,
	applyGeoCatalog,
	getGeoSourceList,
	getGeoSourceShortLabel,
	missingRegionTags,
	evaluateGeoSourceSwitch,
	copyTextWithFallback,
	callServiceList,
	callUciCommit,
	callApplyPreset,
	callSetMainNode,
	callNodeHotOp,
	callServiceAction,
	callModeStatus,
	callSetMode,
	callLatencyCheck,
	callEgressIp,
	callSoftwareStatus,
	callInstallUpdate,
	callCheckUpdates,
	callResVersion,
	callResUpdate,
	callLogClean,
	callConntrackFlush,
	callRuntimeStatus,
	callGeoLookup,
	callBindDhcpLease,
	callDnsUnmatchedList,
	callHotRuleAdd,
	callGeoDataTags,
	callCleanUnsupportedGeoTags,
	callConfigWrite,
	callRuleSubsStatus,
	callRuleSubPreview,
	callUpdateRuleSubs,
	callUpdateSubscriptions,
	stubValidator,

	commitUci() {
		return uci.save()
			.then(() => callUciCommit('xroute'))
			.then(() => {
				if (ui.changes && typeof ui.changes.init === 'function')
					ui.changes.init();
				return true;
			});
	},

	commitAndSmartReload() {
		return this.commitUci()
			.then(() => callServiceAction('smart_reload'))
			.catch(() => uci.apply().then(() => ({ result: true, apply_mode: 'full' })));
	},

	commitAndReloadIfRunning() {
		return this.commitUci()
			.then(() => callServiceAction('reload_if_running'))
			.catch(() => uci.apply().then(() => ({ result: true })));
	},

	applyModeHint(mode) {
		if (mode === 'hot') return ' (' + _('hot-applied') + ')';
		if (mode === 'fast') return ' (' + _('fast Xray reload') + ')';
		if (mode === 'full') return ' (' + _('full reload') + ')';
		if (mode === 'noop') return ' (' + _('no change') + ')';
		return '';
	},

	formatVersionDate(v) {
		if (!v) return _('not found');
		let s = String(v);
		return /^\d{8}/.test(s) ? (s.slice(0, 4) + '-' + s.slice(4, 6) + '-' + s.slice(6, 8)) : s;
	},

	getPresetLabels() {
		return {
			'china': '🇨🇳 中国大陆',
			'proxy_mainland_china': '🇨🇳 中国大陆 (回国)',
			'ir': '🇮🇷 ایران',
			'ru': '🇷🇺 Россия',
			'global': '🌐 ' + _('Global Mode')
		};
	},

	getRuleLabelMap() {
		return {
			'LAN & Private': _('LAN & Private'),
			'Block QUIC (UDP 443)': _('Block QUIC (UDP 443)'),
			'Block DoT/DoQ (853)': _('Block DoT/DoQ (853)'),
			'Proxy DNS IPs': _('Proxy DNS IPs'),
			'Proxy IPs': _('Proxy IPs'),
			'Target Region IPs': _('Target Region IPs'),
			'Direct IPs': _('Direct IPs'),
			'Block Local DoH (443)': _('Block Local DoH (443)'),
			'Block Browser/iCloud Canary': _('Block Browser/iCloud Canary'),
			'BT / PT Direct': _('BT / PT Direct'),
			'STUN / VPN UDP Direct': _('STUN / VPN UDP Direct'),
			'SideStore Loopback (10.7.0.1)': _('SideStore Loopback (10.7.0.1)'),
			'Block Ads': _('Block Ads'),
			'Proxy Domains': _('Proxy Domains'),
			'Target Region Domains': _('Target Region Domains'),
			'Direct Domains': _('Direct Domains'),
			'Quick Direct Domains': _('Quick Direct Domains'),
			'Quick Proxy Domains': _('Quick Proxy Domains'),
			'Quick Block Domains': _('Quick Block Domains'),
			'NAT & STUN Direct (Tailscale)': _('NAT & STUN Direct (Tailscale)'),
			'Steam Download CDN Direct': _('Steam Download CDN Direct'),
			'Game Download CDN Direct': _('Game Download CDN Direct'),
			'China One-Key Login Direct': _('China One-Key Login Direct'),
			'China IPTV Direct': _('China IPTV Direct'),
			'Community Direct Patch': _('Community Direct Patch'),
			'AI Services Proxy': _('AI Services Proxy'),
			'Bilibili HK/TW Streaming Proxy': _('Bilibili HK/TW Streaming Proxy'),
			'Community Proxy Patch': _('Community Proxy Patch'),
			'Ads Block (BanAD)': _('Ads Block (BanAD)'),
			'App Ads & Privacy Block (BanProgramAD)': _('App Ads & Privacy Block (BanProgramAD)'),
			'Lightweight Ads & Privacy Block': _('Lightweight Ads & Privacy Block'),
			'China One-Key Login & IPTV Direct': _('China One-Key Login & IPTV Direct'),
			'AI & HK/TW Streaming Proxy': _('AI & HK/TW Streaming Proxy'),
			'Unmatched Fallback': _('Unmatched Fallback'),
			'Migrated Proxy Domains': _('Migrated Proxy Domains'),
			'Migrated Direct Domains': _('Migrated Direct Domains'),
			'局域网与私有地址': _('LAN & Private'),
			'阻断 QUIC (UDP 443)': _('Block QUIC (UDP 443)'),
			'阻断 DoT/DoQ (853)': _('Block DoT/DoQ (853)'),
			'境外 DNS IP': _('Proxy DNS IPs'),
			'境外 IP': _('Proxy IPs'),
			'目标地区 IP': _('Target Region IPs'),
			'境内 IP': _('Direct IPs'),
			'阻断境内 DoH (443)': _('Block Local DoH (443)'),
			'阻断浏览器/iCloud 探测': _('Block Browser/iCloud Canary'),
			'拦截广告': _('Block Ads'),
			'境外域名': _('Proxy Domains'),
			'目标地区域名': _('Target Region Domains'),
			'境内域名': _('Direct Domains'),
			'未匹配兜底': _('Unmatched Fallback')
		};
	},

	translateRuleLabel(lbl) {
		let map = this.getRuleLabelMap();
		return map[lbl] || lbl;
	},

	normalizePresetKey(key) {
		const map = {
			'bypass_mainland_china': 'china',
			'gfwlist': 'china',
			'ir_whitelist': 'ir',
			'ru_whitelist': 'ru',
			'ru_blacklist': 'ru',
		};
		return map[key] || key || '';
	},

	detectFallbackDnsRoute(ucidata) {
		let fbSec = uci.get(ucidata, 'preset_dns_fallback');
		let out = (fbSec && fbSec.outbound) ? fbSec.outbound : 'auto';
		let srv = (fbSec && fbSec.server) ? String(fbSec.server).trim() : '';
		if (!fbSec) {
			let defKey = uci.get(ucidata, 'dns', 'default_server') || 'preset_dns_proxy';
			return (defKey === 'preset_dns_direct' || defKey === 'preset_dns_china' || defKey === 'default-dns') ? 'direct-out' : 'proxy-out';
		}
		if (out === 'direct-out' || out === 'proxy-out')
			return out;
		if (!srv || srv === 'local' || srv === 'wan' || srv === 'localhost')
			return 'direct-out';
		let rawHost = srv.toLowerCase().replace(/^[a-z0-9+.-]+:\/\//, '').split('/')[0];
		let bm = rawHost.match(/^\[([^\]]+)\](?::\d+)?$/);
		let h = bm ? bm[1] : ((rawHost.match(/:/g) || []).length === 1 ? rawHost.replace(/:\d+$/, '') : rawHost);
		if (/^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(h) || h === '::1' || /^(fc|fd|fe[89ab])/.test(h))
			return 'direct-out';
		const domestic = new Set([
			'223.5.5.5', '223.6.6.6', '119.29.29.29', '119.28.28.28', '1.12.12.12', '120.53.53.53',
			'114.114.114.114', '114.114.115.115', '180.76.76.76', '1.2.4.8', '210.2.4.8',
			'dns.alidns.com', 'doh.pub', 'sm2.doh.pub', 'doh.360.cn', 'dns.pub',
			'77.88.8.8', '77.88.8.1', '77.88.8.88', 'dns.yandex.ru', 'common.dot.dns.yandex.net',
			'178.22.122.100', '185.51.200.2'
		]);
		if (domestic.has(h))
			return 'direct-out';
		const foreign = new Set([
			'8.8.8.8', '8.8.4.4', 'dns.google', 'dns.google.com',
			'1.1.1.1', '1.0.0.1', 'cloudflare-dns.com', 'mozilla.cloudflare-dns.com', 'one.one.one.one',
			'9.9.9.9', '149.112.112.112', '9.9.9.11', '149.112.112.11', 'dns.quad9.net', 'dns11.quad9.net',
			'94.140.14.14', '94.140.15.15', 'dns.adguard-dns.com', 'dns.adguard.com',
			'208.67.222.222', '208.67.220.220', 'dns.opendns.com', 'doh.opendns.com',
			'dns.nextdns.io', 'freedns.controld.com'
		]);
		if (foreign.has(h))
			return 'proxy-out';
		return 'xray-route';
	},

	getProxyNodesMap(ucidata) {
		let proxy_nodes = {};
		uci.sections(ucidata, 'node', (res) => {
			let nodeaddr = res.address || '',
			    nodeport = res.port || '';
			let fallback = (res.type === 'chain')
				? res['.name']
				: ((stubValidator.apply('ip6addr', nodeaddr) ? String.format('[%s]', nodeaddr) : nodeaddr) + ':' + nodeport);

			proxy_nodes[res['.name']] =
				(res.subscription_missing === '1' ? '[' + _('Removed from subscription') + '] ' : '') +
				String.format('[%s] %s', res.type || 'node', res.label || fallback);
		});
		return proxy_nodes;
	},

	summarizeMatch(ucidata, secType, sectionId) {
		let s = uci.get(ucidata, sectionId);
		if (!s || s['.type'] !== secType)
			return '-';

		let parts = [];
		let add = (str) => { if (str) parts.push(str); };

		add(formatSummaryList('', s.domains, 4));
		add(formatSummaryList('geosite:', s.geosite, 4));
		add(formatSummaryList('geoip:', s.geoip, 4));
		add(formatSummaryList('!geoip:', s.unexpected_geoip, 3));
		if (s.ip_is_private === '1')
			add('geoip:private');
		if (s.source_ip_is_private === '1')
			add('src:private');
		add(formatSummaryList('domain:', s.domain_suffix, 3));
		add(formatSummaryList('full:', s.domain, 3));
		add(formatSummaryList('kw:', s.domain_keyword, 3));
		add(formatSummaryList('re:', s.domain_regex, 2));
		add(formatSummaryList('ip:', s.ip_cidr, 3));
		add(formatSummaryList('!ip:', s.unexpected_ip_cidr, 3));
		add(formatSummaryList('src:', s.source_ip_cidr, 2));
		add(formatSummaryList('proto:', s.protocol, 3));
		if (s.network)
			add('net:' + s.network);
		add(formatSummaryList('port:', s.port, 3));
		add(formatSummaryList('port:', s.port_range, 3));
		if (Array.isArray(s.rule_set) && s.rule_set.length)
			add('rs:' + s.rule_set.length);
		let subUrls = Array.isArray(s.rule_list_url) ? s.rule_list_url.filter(Boolean) : (s.rule_list_url ? [s.rule_list_url] : []);
		if (subUrls.length)
			add('sub:' + subUrls.length);
		if (s.rule_list_path)
			add('file:' + String(s.rule_list_path).split('/').pop());

		return parts.length ? parts.join(' | ') : _('All (default)');
	},

	openPresetModal(presetValue, proxyNodes, onCancel) {
		let labels = this.getPresetLabels();
		let presetTitle = labels[presetValue] || presetValue;
		let currentPmNode = uci.get('xroute', 'config', 'main_node') || uci.get('xroute', 'preset_main', 'node') || '';
		let nodeKeys = Object.keys(proxyNodes);
		let defaultNode = (currentPmNode === 'urltest' || proxyNodes[currentPmNode])
			? currentPmNode
			: (nodeKeys[0] || '');

		let selectEl = E('select', { 'class': 'cbi-input-select', 'style': 'width: 100%; max-width: 420px;' }, [
			E('option', { 'value': '' }, _('-- None / Configure later --'))
		]);
		if (currentPmNode === 'urltest') {
			let utOpt = E('option', { 'value': 'urltest' }, _('URLTest'));
			if (defaultNode === 'urltest')
				utOpt.selected = true;
			selectEl.appendChild(utOpt);
		}
		for (let id of nodeKeys) {
			let opt = E('option', { 'value': id }, proxyNodes[id]);
			if (id === defaultNode)
				opt.selected = true;
			selectEl.appendChild(opt);
		}

		let statusEl = E('div', { 'style': 'margin-top: 8px; color: #dc2626; font-size: 12px;' });
		let btnCancel, btnLoadOnly, btnLoadApply;

		let setBusy = (busy) => {
			selectEl.disabled = busy;
			btnCancel.disabled = busy;
			btnLoadOnly.disabled = busy;
			btnLoadApply.disabled = busy;
		};

		let doApply = (reloadService) => {
			setBusy(true);
			statusEl.textContent = '';
			let selectedNode = selectEl.value || '-';
			return callApplyPreset(presetValue, selectedNode, reloadService ? '1' : '0').then((res) => {
				if (!res || !res.result) {
					setBusy(false);
					statusEl.textContent = (res && res.error) ? res.error : _('Failed to load preset parameters.');
					return;
				}
				ui.hideModal();
				window.location.reload();
			}).catch((err) => {
				setBusy(false);
				statusEl.textContent = String(err);
			});
		};

		btnCancel = E('button', {
			'class': 'btn',
			'click': () => {
				ui.hideModal();
				if (typeof onCancel === 'function')
					onCancel();
			}
		}, _('Cancel'));

		btnLoadOnly = E('button', {
			'class': 'btn cbi-button-action',
			'click': () => doApply(false)
		}, _('Load Parameters Only'));

		btnLoadApply = E('button', {
			'class': 'btn cbi-button-save',
			'click': () => doApply(true)
		}, _('Load & Apply Now'));

		ui.showModal(_('Load preset') + ': ' + presetTitle, [
			E('p', {}, _('Loading this preset will populate visible parameters in Routing Settings, Routing Nodes (Main), Routing Rules, DNS Settings, DNS Servers, and DNS Rules so every option can be freely edited.')),
			E('p', { 'style': 'opacity: 0.85;' }, _('Your Proxy Nodes, Subscriptions, and Access Control settings will be preserved.')),
			E('div', { 'class': 'cbi-value', 'style': 'margin-top: 10px;' }, [
				E('label', { 'class': 'cbi-value-title' }, _('Primary proxy node')),
				E('div', { 'class': 'cbi-value-field' }, [ selectEl ])
			]),
			statusEl,
			E('div', { 'class': 'right', 'style': 'margin-top: 16px; display: flex; gap: 8px; justify-content: flex-end;' }, [
				btnCancel,
				btnLoadOnly,
				btnLoadApply
			])
		]);
	}
});
