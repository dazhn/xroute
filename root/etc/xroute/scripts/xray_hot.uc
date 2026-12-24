#!/usr/bin/ucode
/*
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * Hot node switching & upsert/remove via Xray local gRPC API (no restart, zero DNS flicker).
 * Usage:
 *   xray_hot.uc switch <node_id>
 *   xray_hot.uc upsert <node_id>
 *   xray_hot.uc remove <node_id>
 *   xray_hot.uc sync_rules
 *   xray_hot.uc smart_apply
 */

'use strict';

import { access, open, readfile, unlink, writefile } from 'fs';
import { rand } from 'math';
import {
	AF_INET, IPPROTO_TCP, SOCK_STREAM,
	create as create_socket
} from 'socket';
import { cursor } from 'uci';
import { xrayPath, executeCommand, getTime, isEmpty, shellQuote, validation, XR_DIR, RUN_DIR } from 'xroute';

const action = ARGV[0];
const node_id = ARGV[1];

if (!(action in ['switch', 'upsert', 'remove', 'sync_rules', 'smart_apply', 'subscription_apply']) ||
    (!(action in ['sync_rules', 'smart_apply', 'subscription_apply']) && (isEmpty(node_id) || !match(node_id, /^[A-Za-z0-9_]+$/)))) {
	warn('Usage: xray_hot.uc <switch|upsert|remove> <node_id> | sync_rules | smart_apply | subscription_apply\n');
	exit(1);
}

/* Serialize all hot gRPC & xray-c.json operations with /etc/init.d/xroute via shared flock */
if (getenv('XR_HOT_LOCKED') !== '1') {
	let cmd = `flock -w 30 9 || exit 1; XR_HOT_LOCKED=1 exec /usr/bin/ucode -S ${shellQuote(XR_DIR + '/scripts/xray_hot.uc')}`;
	for (let a in ARGV)
		cmd += ' ' + shellQuote(a);
	const rc = system(`( ${cmd} ) 9>/var/lock/xroute.lock`);
	exit(rc >= 0 ? rc : 1);
}

function publish_config(dir) {
	const cfg = shellQuote(dir + '/xray-c.json');
	const plan = shellQuote(dir + '/plan.json');
	return system('chgrp xroute ' + cfg + ' && chmod 0640 ' + cfg +
		' && mv -f ' + cfg + ' ' + shellQuote(RUN_DIR + '/xray-c.json') +
		' && mv -f ' + plan + ' ' + shellQuote(RUN_DIR + '/plan.json')) === 0;
}

function sync_disk_config() {
	const sync_dir = `${RUN_DIR}/sync_${time()}_${rand() % 100000}`;
	system(`mkdir -p -m 0700 ${shellQuote(sync_dir)}`);
	const res = executeCommand(
		`XR_RUN_DIR=${shellQuote(sync_dir)} XR_OUTPUT_FILE=${shellQuote(sync_dir + '/xray-c.json')}`,
		`/usr/bin/ucode -S ${shellQuote(XR_DIR + '/scripts/generate_client.uc')}`
	);
	const ok = res.exitcode === 0 && publish_config(sync_dir);
	system('rm -rf ' + shellQuote(sync_dir));
	if (!ok) {
		log('Hot operation could not persist runtime files, requesting reload.');
		exit(1);
	}
}

function log(msg) {
	const f = open(`${RUN_DIR}/xroute.log`, 'a');
	if (f) {
		f.write(`${getTime()} [HOT] ${msg}\n`);
		f.close();
	}
}

/* Ensure running xray-c config & local API port exist */
function resolve_api_port() {
	let p_port = 5329;
	const raw_plan = readfile(`${RUN_DIR}/plan.json`);
	if (!isEmpty(raw_plan)) {
		try {
			const p = json(raw_plan);
			if (p && p.api_port)
				p_port = int(p.api_port);
		} catch (e) {}
	} else {
		const u = cursor();
		u.load('xroute');
		p_port = int(u.get('xroute', 'infra', 'api_port') || 5329);
	}
	return p_port;
}

/* Quick TCP reachability check on 127.0.0.1:api_port */
function api_reachable(port) {
	const sock = create_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
	if (!sock)
		return false;
	const ok = sock.connect('127.0.0.1', port);
	sock.close();
	return !!ok;
}

const uci = cursor();
uci.load('xroute');

if (action === 'smart_apply' || action === 'subscription_apply') {
	if (uci.get('xroute', 'config', 'enabled') !== '1') {
		print('{"mode":"stopped"}\n');
		exit(0);
	}
	const ap = resolve_api_port();
	if (!access(`${RUN_DIR}/xray-c.json`) || !api_reachable(ap)) {
		system('(/etc/init.d/xroute reload >/dev/null 2>&1 </dev/null) 9>&- &');
		print('{"mode":"full"}\n');
		exit(0);
	}

	const probe_dir = `${RUN_DIR}/diff_${time()}_${rand() % 100000}`;
	system(`mkdir -p -m 0700 ${shellQuote(probe_dir)}`);
	const gen_res = executeCommand(
		`XR_RUN_DIR=${shellQuote(probe_dir)} XR_OUTPUT_FILE=${shellQuote(probe_dir + '/xray-c.json')}`,
		`/usr/bin/ucode -S ${shellQuote(XR_DIR + '/scripts/generate_client.uc')}`
	);
	if (gen_res.exitcode !== 0 || !access(`${probe_dir}/xray-c.json`)) {
		system(`rm -rf ${shellQuote(probe_dir)}`);
		system('(/etc/init.d/xroute reload >/dev/null 2>&1 </dev/null) 9>&- &');
		print('{"mode":"full"}\n');
		exit(0);
	}

	/* L3 check: firewall rules.nft changed? */
	let need_full = false;
	try {
		const old_plan = json(readfile(RUN_DIR + '/plan.json'));
		const new_plan = json(readfile(probe_dir + '/plan.json'));
		for (let k in ['effective_global', 'effective_ipv6_support', 'bypass_dns', 'gomemlimit', 'tproxy_port', 'tproxy_fake_port', 'tproxy_nft_port', 'nft_node_port_map', 'dev_outbound_port_map', 'dev_outbound_global_port_map'])
			if (sprintf('%J', old_plan[k]) !== sprintf('%J', new_plan[k]))
				need_full = true;
	} catch (e) {
		need_full = true;
	}

	if (!need_full) {
		const nft_res = executeCommand(`XR_PLAN_FILE=${shellQuote(probe_dir + '/plan.json')}`, `/usr/bin/utpl -S ${shellQuote(XR_DIR + '/scripts/firewall_post.ut')}`);
		const old_nft = readfile(`${RUN_DIR}/rules.nft`) || '';
		if (nft_res.exitcode !== 0 || (nft_res.stdout || '') !== old_nft)
			need_full = true;
	}

	let old_cfg = null, new_cfg = null;
	if (!need_full) {
		try {
			old_cfg = json(readfile(`${RUN_DIR}/xray-c.json`));
			new_cfg = json(readfile(`${probe_dir}/xray-c.json`));
		} catch (e) {
			need_full = true;
		}
	}

	/* If FakeDNS on/off toggled, the bypass resolver must also update -> L3 */
	if (!need_full && old_cfg && new_cfg) {
		if ((old_cfg.fakedns != null) !== (new_cfg.fakedns != null))
			need_full = true;
	}

	if (need_full) {
		system(`rm -rf ${shellQuote(probe_dir)}`);
		system('(/etc/init.d/xroute reload >/dev/null 2>&1 </dev/null) 9>&- &');
		log('Smart-apply escalated to L3 full reload (firewall/dnsmasq/fakedns-toggle changed).');
		print('{"mode":"full"}\n');
		exit(0);
	}

	/* Only replace a live outbound in place if it is the sole runtime change.
	 * New bootstrap domains, chains, pool changes and new listeners need the normal diff path. */
	if (action === 'subscription_apply' &&
	    sprintf('%J', { ...old_cfg, outbounds: null }) === sprintf('%J', { ...new_cfg, outbounds: null }) &&
	    length(old_cfg.outbounds) === length(new_cfg.outbounds)) {
		const changed = [];
		for (let i = 0; i < length(new_cfg.outbounds); i++) {
			const before = old_cfg.outbounds[i], after = new_cfg.outbounds[i];
			if (sprintf('%J', before) === sprintf('%J', after)) continue;
			const m = match(after.tag || '', /^cfg-([a-zA-Z0-9_]+)-out$/);
			if (!m || before.tag !== after.tag || uci.get('xroute', m[1]) !== 'node' ||
			    uci.get('xroute', m[1], 'dialer_proxy') || uci.get('xroute', m[1], 'type') === 'chain') {
				push(changed, null);
				break;
			}
			push(changed, m[1]);
		}
		if (length(changed) === 1 && changed[0] && getenv('XR_HOT_LOCKED') === '1' &&
		    system(['/usr/bin/ucode', '-S', XR_DIR + '/scripts/xray_hot.uc', 'upsert', changed[0]]) === 0) {
			system(['rm', '-rf', probe_dir]);
			print('{"mode":"hot"}\n');
			exit(0);
		}
	}

	/* L1 vs L2 check: compare all non-routing top-level blocks + routing strategy/balancers */
	const without_rules = (cfg) => ({ ...cfg, routing: { ...cfg.routing, rules: null } });
	const non_routing_same = sprintf('%J', without_rules(old_cfg)) === sprintf('%J', without_rules(new_cfg));

	if (non_routing_same) {
		if (sprintf('%J', old_cfg.routing) === sprintf('%J', new_cfg.routing)) {
			system(`rm -rf ${shellQuote(probe_dir)}`);
			print('{"mode":"noop"}\n');
			exit(0);
		}
		/* L1: Only routing.rules changed -> zero-restart hot adrules! */
		const r_file = `${probe_dir}/routing.json`;
		writefile(r_file, sprintf('%J\n', { routing: new_cfg.routing }));
		const add_res = executeCommand(
			`XRAY_LOCATION_ASSET=${shellQuote(XR_DIR + '/resources')}`,
			`${xrayPath()} api adrules --server=${shellQuote('127.0.0.1:' + ap)} -t 5 ${shellQuote(r_file)}`
		);
		if (add_res.exitcode === 0 && publish_config(probe_dir)) {
			system(`rm -rf ${shellQuote(probe_dir)}`);
			log('Smart-applied routing rules via L1 hot-update (zero restart).');
			print('{"mode":"hot"}\n');
			exit(0);
		}
		log(`L1 hot adrules failed, falling back to L2 fast reload: ${trim(add_res.stderr || add_res.stdout || 'unknown')}`);
	}

	/* L2: Only Xray config (e.g. dns/fakedns/outbounds) changed -> fast-reload ONLY xray-c instance */
	system(`rm -rf ${shellQuote(probe_dir)}`);
	system('((/etc/init.d/xroute fast_reload_xray || /etc/init.d/xroute reload) >/dev/null 2>&1 </dev/null) 9>&- &');
	log('Smart-applied Xray config via L2 fast reload (dnsmasq/nftables untouched).');
	print('{"mode":"fast"}\n');
	exit(0);
}

if (!access(`${RUN_DIR}/xray-c.json`))
	exit(2);

const api_port = resolve_api_port();

if (!api_reachable(api_port))
	exit(2);

const server = `127.0.0.1:${api_port}`;

if (uci.get('xroute', 'config', 'enabled') !== '1')
	exit(2);

const balancer_strategy = uci.get('xroute', 'config', 'balancer_strategy') || 'disabled';
const out_tag = `cfg-${node_id}-out`;

function node_domain_registered(nid, visited) {
	visited = visited || {};
	if (isEmpty(nid) || visited[nid])
		return true;
	visited[nid] = true;
	const ntype = uci.get('xroute', nid, 'type');
	const dp = uci.get('xroute', nid, 'dialer_proxy');
	if (!isEmpty(dp) && !node_domain_registered(dp, visited))
		return false;
	if (ntype === 'chain') {
		const ex = uci.get('xroute', nid, 'chain_exit_node');
		return !isEmpty(ex) && node_domain_registered(ex, visited);
	}
	const raw_addr = uci.get('xroute', nid, 'address');
	if (isEmpty(raw_addr))
		return true;
	const clean = lc(replace(trim('' + raw_addr), /\[|\]/g, ''));
	if (validation('ip4addr', clean) || validation('ip6addr', clean))
		return true;
	const raw_cfg = readfile(`${RUN_DIR}/xray-c.json`);
	if (isEmpty(raw_cfg))
		return false;
	return (index(lc(raw_cfg), `"full:${clean}"`) !== -1);
}

function emit_node_json(nid) {
	const tmp_file = `${RUN_DIR}/hot_out_${nid}_${time()}_${rand() % 100000}.json`;
	const res = executeCommand(
		`XR_EMIT_OUTBOUND=${shellQuote(nid)} XR_OUTPUT_FILE=${shellQuote(tmp_file)}`,
		`/usr/bin/ucode -S ${shellQuote(XR_DIR + '/scripts/generate_client.uc')}`
	);
	if (res.exitcode !== 0 || !access(tmp_file)) {
		unlink(tmp_file);
		return null;
	}
	return tmp_file;
}

function xray_rmo(arg) {
	return executeCommand(`${xrayPath()} api rmo --server=${shellQuote(server)} -t 3 ${shellQuote(arg)}`);
}

function xray_ado(json_file) {
	return executeCommand(`${xrayPath()} api ado --server=${shellQuote(server)} -t 3 ${shellQuote(json_file)}`);
}

function xray_bo(tag) {
	return executeCommand(`${xrayPath()} api bo --server=${shellQuote(server)} -t 3 -b main-proxy-balancer ${shellQuote(tag)}`);
}

function upsert_node(nid) {
	if (uci.get('xroute', nid) !== 'node')
		return false;
	const tmp_file = emit_node_json(nid);
	if (!tmp_file)
		return false;
	/* Remove existing outbound(s) if already loaded (ignore errors if not present), then add fresh config */
	xray_rmo(tmp_file);
	const add_res = xray_ado(tmp_file);
	unlink(tmp_file);
	if (add_res.exitcode !== 0) {
		log(`Hot upsert '${nid}' failed: ${trim(add_res.stderr || add_res.stdout || 'unknown error')}`);
		return false;
	}
	return true;
}

if (action === 'switch') {
	if (uci.get('xroute', node_id, 'subscription_missing') === '1') exit(1);
	if (balancer_strategy !== 'disabled' || !node_domain_registered(node_id)) {
		/* Multi-node balancer or brand-new node domain requires full reload to update DNS/selector */
		exit(2);
	}
	if (!upsert_node(node_id))
		exit(1);
	const bo_res = xray_bo(out_tag);
	if (bo_res.exitcode !== 0) {
		log(`Hot switch to '${node_id}' failed: ${trim(bo_res.stderr || bo_res.stdout || 'unknown error')}`);
		exit(1);
	}
	sync_disk_config();
	log(`Hot-switched primary node to '${node_id}' (${out_tag}) without restart.`);
	system(`(/usr/bin/ucode -S ${shellQuote(XR_DIR + '/scripts/probe_proxy_ipv6.uc')} >/dev/null 2>&1 </dev/null) 9>&- &`);
	exit(0);
}

if (action === 'upsert') {
	if (uci.get('xroute', node_id, 'subscription_missing') === '1') exit(2);
	if (!node_domain_registered(node_id)) {
		/* New node hostname must be added to dns-direct-nodes via full reload */
		exit(2);
	}
	if (!upsert_node(node_id))
		exit(1);
	const cur_main = uci.get('xroute', 'config', 'main_node') || uci.get('xroute', 'preset_main', 'node');
	if (cur_main === node_id && balancer_strategy === 'disabled') {
		const bo_res = xray_bo(out_tag);
		if (bo_res.exitcode !== 0)
			exit(1);
	}
	sync_disk_config();
	log(`Hot-upserted node '${node_id}' (${out_tag}) without restart.`);
	exit(0);
}

if (action === 'remove') {
	const cur_main = uci.get('xroute', 'config', 'main_node') || uci.get('xroute', 'preset_main', 'node');
	if (cur_main === node_id || balancer_strategy !== 'disabled') {
		/* Removing active primary node or balancer member falls back to full reload */
		exit(2);
	}
	xray_rmo(out_tag);
	xray_rmo(`${out_tag}-frag`);
	sync_disk_config();
	log(`Hot-removed node '${node_id}' (${out_tag}) without restart.`);
	exit(0);
}

if (action === 'sync_rules') {
	const tmp_file = `${RUN_DIR}/hot_rules_${time()}_${rand() % 100000}.json`;
	const gen_res = executeCommand(
		`XR_EMIT_ROUTING=1 XR_OUTPUT_FILE=${shellQuote(tmp_file)}`,
		`/usr/bin/ucode -S ${shellQuote(XR_DIR + '/scripts/generate_client.uc')}`
	);
	if (gen_res.exitcode !== 0 || !access(tmp_file)) {
		unlink(tmp_file);
		exit(1);
	}
	const add_res = executeCommand(
		`XRAY_LOCATION_ASSET=${shellQuote(XR_DIR + '/resources')}`,
		`${xrayPath()} api adrules --server=${shellQuote(server)} -t 5 ${shellQuote(tmp_file)}`
	);
	unlink(tmp_file);
	if (add_res.exitcode !== 0) {
		log(`Hot routing sync failed: ${trim(add_res.stderr || add_res.stdout || 'unknown error')}`);
		exit(1);
	}
	sync_disk_config();
	log('Hot-reloaded routing rules without restart.');
	exit(0);
}

exit(1);
