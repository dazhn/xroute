#!/usr/bin/ucode
/*
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * Copyright (C) 2026 XRoute
 *
 * Fetch, auto-convert Clash/Mihomo/Surge/Hosts/Plain rule subscriptions,
 * and compile all enabled subscriptions into:
 *   1. /etc/xroute/resources/sub_geosite.dat  (Protobuf GeoSiteList: sub-reject, sub-direct, sub-proxy)
 *   2. /etc/xroute/ruleset/sub_compiled.json  (3-bucket NFT IPv4/IPv6 sets + domain counts)
 *
 * Usage:
 *   update_rule_subs.uc                  (fetch all enabled rule_sub URLs & compile)
 *   update_rule_subs.uc --compile-only   (fetch only uncached enabled rule_sub URLs & compile)
 *   update_rule_subs.uc --id <sub_id>    (fetch specific rule_sub for preview; compile if enabled)
 */

'use strict';

import { md5 } from 'digest';
import { access, lsdir, open, readfile, stat, unlink, writefile } from 'fs';
import { cursor } from 'uci';
import {
	encodeGeoSiteList, getTime, isEmpty, isFastIPv4Cidr, isFastIPv6Cidr,
	parseRuleListContent, shellQuote, XR_DIR, RUN_DIR
} from 'xroute';

if (getenv('XR_RULES_LOCKED') !== '1') {
	let cmd = 'flock -w 20 9 || exit 1; XR_RULES_LOCKED=1 exec /usr/bin/ucode -S ' + shellQuote(XR_DIR + '/scripts/update_rule_subs.uc');
	for (let arg in ARGV) cmd += ' ' + shellQuote(arg);
	const rc = system('( ' + cmd + ' ) 9>/var/lock/xroute-rules.lock');
	exit(rc < 0 ? 1 : rc);
}

function stage_file(path, data) {
	if (writefile(path, data) !== length(data)) {
		unlink(path);
		die('Failed to stage ' + path);
	}
}

function publish_file(tmp, path) {
	if (system('chmod 0644 ' + shellQuote(tmp) + ' && mv -f ' + shellQuote(tmp) + ' ' + shellQuote(path)) !== 0)
		die('Failed to publish ' + path);
}

let target_id = null;
let compile_only = false;
for (let i = 0; i < length(ARGV); i++) {
	if (ARGV[i] === '--id' && i + 1 < length(ARGV))
		target_id = ARGV[++i];
	else if (ARGV[i] === '--compile-only')
		compile_only = true;
}

const RULESET_DIR = `${XR_DIR}/ruleset`;
const RES_DIR = `${XR_DIR}/resources`;
const SUB_DAT_PATH = `${RES_DIR}/sub_geosite.dat`;
const SUB_COMPILED_PATH = `${RULESET_DIR}/sub_compiled.json`;

system(`mkdir -p ${shellQuote(RUN_DIR)} ${shellQuote(RULESET_DIR)} ${shellQuote(RES_DIR)}`);

function log(msg) {
	const f = open(`${RUN_DIR}/xroute.log`, 'a');
	if (f) {
		f.write(`${getTime()} [RULESUB] ${msg}\n`);
		f.close();
	}
}

const uci = cursor();
uci.load('xroute');

const raw_http_port = int(uci.get('xroute', 'infra', 'http_port'));
const http_port = (raw_http_port >= 1 && raw_http_port <= 65535) ? raw_http_port : 5334;
const xray_running = (system('pgrep -f "/var/run/xroute/xray-c.json" >/dev/null 2>&1') === 0);
const proxy_arg = xray_running ? `-x http://127.0.0.1:${http_port}` : '';

function to_urls(val) {
	const arr = (type(val) === 'array') ? val : (!isEmpty(val) ? [val] : []);
	const out = [];
	for (let raw_u in arr) {
		const u = trim('' + raw_u);
		if (match(u, /^https?:\/\//))
			push(out, u);
	}
	return out;
}

function build_mirror_urls(u) {
	const candidates = [u];
	const m = match(u, /^https:\/\/raw\.githubusercontent\.com\/([^\/]+)\/([^\/]+)\/([^\/]+)\/(.+)$/);
	if (m) {
		push(candidates, `https://fastly.jsdelivr.net/gh/${m[1]}/${m[2]}@${m[3]}/${m[4]}`);
		push(candidates, `https://cdn.jsdelivr.net/gh/${m[1]}/${m[2]}@${m[3]}/${m[4]}`);
	}
	return candidates;
}

function download_raw(u, tmp_path) {
	const candidates = build_mirror_urls(u);
	const base_flags = "-fsSL --proto '=http,https' --proto-redir '=http,https' --max-filesize 5242880 --connect-timeout 10 --max-time 25";
	for (let cand in candidates) {
		if (length(proxy_arg)) {
			unlink(tmp_path);
			const rc_p = system(`curl ${base_flags} ${proxy_arg} -o ${shellQuote(tmp_path)} ${shellQuote(cand)} >/dev/null 2>&1`);
			if (rc_p === 0 && (stat(tmp_path)?.size || 0) > 0)
				return true;
		}
		unlink(tmp_path);
		const rc_d = system(`curl ${base_flags} -o ${shellQuote(tmp_path)} ${shellQuote(cand)} >/dev/null 2>&1`);
		if (rc_d === 0 && (stat(tmp_path)?.size || 0) > 0)
			return true;
	}
	unlink(tmp_path);
	return false;
}

/* Collect URLs to fetch */
const urls_to_fetch = {};
let target_is_enabled = false;

uci.foreach('xroute', 'rule_sub', (cfg) => {
	const sid = cfg['.name'];
	if (target_id) {
		if (sid !== target_id)
			return;
		target_is_enabled = (cfg.enabled === '1');
	} else if (cfg.enabled !== '1') {
		return;
	}
	for (let u in to_urls(cfg.url)) {
		const dest = `${RULESET_DIR}/sub_${md5(u)}.list`;
		if (compile_only && !target_id && access(dest) && (stat(dest)?.size || 0) > 0)
			continue;
		urls_to_fetch[u] = true;
	}
});

/* Also support any legacy routing_rule rule_list_url when not targeting a specific rule_sub */
if (!target_id && !compile_only) {
	uci.foreach('xroute', 'routing_rule', (cfg) => {
		if (cfg.enabled !== '1')
			return;
		for (let u in to_urls(cfg.rule_list_url))
			urls_to_fetch[u] = true;
	});
}

let updated = 0, failed = 0, total_domains = 0, total_ips = 0, total_skipped = 0;
const fetch_list = keys(urls_to_fetch);

for (let u in fetch_list) {
	const dest = `${RULESET_DIR}/sub_${md5(u)}.list`;
	const tmp_raw = `${RUN_DIR}/rulesub_${md5(u)}.raw`;
	const tmp_out = `${dest}.tmp`;

	if (!download_raw(u, tmp_raw)) {
		log(`Failed to fetch rule subscription: ${md5(u)}`);
		failed++;
		continue;
	}

	const raw = readfile(tmp_raw);
	unlink(tmp_raw);
	const parsed = parseRuleListContent(raw);
	const d_cnt = length(parsed.domains);
	const i_cnt = length(parsed.ips);
	if (d_cnt === 0 && i_cnt === 0) {
		log(`Rule subscription contained 0 usable rules (skipped=${parsed.skipped}): ${md5(u)}`);
		failed++;
		continue;
	}

	const lines = [
		`# xroute-sub converted=${getTime()} domains=${d_cnt} ips=${i_cnt} skipped=${parsed.skipped}`,
		...parsed.domains,
		...parsed.ips
	];
	stage_file(tmp_out, join('\n', lines) + '\n');
	publish_file(tmp_out, dest);

	updated++;
	total_domains += d_cnt;
	total_ips += i_cnt;
	total_skipped += parsed.skipped;
	log(`Converted ${md5(u)} -> ${d_cnt} domains, ${i_cnt} IPs (skipped ${parsed.skipped}).`);
}

/* Compile all enabled rule_sub entries into 3 GeoSite buckets + 3 NFT IP buckets */
function compile_all_enabled() {
	const dom_buckets = { reject: [], direct: [], proxy: [] };
	const ip4_buckets = { reject: [], direct: [], proxy: [] };
	const ip6_buckets = { reject: [], direct: [], proxy: [] };

	const by_policy = { reject: [], direct: [], proxy: [] };
	const node_order = [];
	const node_urls = {};
	const node_doms = {};
	const node_ip4 = {};
	const node_ip6 = {};

	uci.foreach('xroute', 'rule_sub', (cfg) => {
		if (cfg.enabled !== '1')
			return;
		const raw_pol = trim('' + (cfg.policy || 'proxy'));
		if (raw_pol in ['reject', 'direct', 'proxy']) {
			for (let u in to_urls(cfg.url))
				push(by_policy[raw_pol], u);
		} else if (match(raw_pol, /^[A-Za-z0-9_]+$/) && uci.get('xroute', raw_pol) === 'node') {
			if (!node_urls[raw_pol]) {
				push(node_order, raw_pol);
				node_urls[raw_pol] = [];
				node_doms[raw_pol] = [];
				node_ip4[raw_pol] = [];
				node_ip6[raw_pol] = [];
			}
			for (let u in to_urls(cfg.url))
				push(node_urls[raw_pol], u);
		} else {
			die('Invalid subscription target: ' + raw_pol);
		}
	});

	/* Deduplicate across buckets with priority: reject > direct > dedicated nodes (UCI order) > proxy */
	const seen_dom = {}, seen_ip4 = {}, seen_ip6 = {};
	const ingest_urls = (url_list, d_dst, i4_dst, i6_dst) => {
		for (let u in url_list) {
			const cache_path = `${RULESET_DIR}/sub_${md5(u)}.list`;
			if (!access(cache_path))
				continue;
			const parsed = parseRuleListContent(readfile(cache_path));
			for (let d in parsed.domains) {
				if (!seen_dom[d]) {
					seen_dom[d] = true;
					push(d_dst, d);
				}
			}
			for (let ip in parsed.ips) {
				if (isFastIPv4Cidr(ip)) {
					if (!seen_ip4[ip]) {
						seen_ip4[ip] = true;
						push(i4_dst, ip);
					}
				} else if (isFastIPv6Cidr(ip)) {
					if (!seen_ip6[ip]) {
						seen_ip6[ip] = true;
						push(i6_dst, ip);
					}
				}
			}
		}
	};

	ingest_urls(by_policy.reject, dom_buckets.reject, ip4_buckets.reject, ip6_buckets.reject);
	ingest_urls(by_policy.direct, dom_buckets.direct, ip4_buckets.direct, ip6_buckets.direct);
	for (let nid in node_order)
		ingest_urls(node_urls[nid], node_doms[nid], node_ip4[nid], node_ip6[nid]);
	ingest_urls(by_policy.proxy, dom_buckets.proxy, ip4_buckets.proxy, ip6_buckets.proxy);

	const tag_map = {};
	if (length(dom_buckets.reject)) tag_map['sub-reject'] = dom_buckets.reject;
	if (length(dom_buckets.direct)) tag_map['sub-direct'] = dom_buckets.direct;
	const gs_nodes = {};
	const gs_node_order = [];
	let gs_nodes_total = 0;
	const nft_nodes = {};
	const nft_node_order = [];
	let nft_nodes_total = 0;
	for (let nid in node_order) {
		if (length(node_doms[nid])) {
			tag_map['sub-node-' + lc(nid)] = node_doms[nid];
			gs_nodes[nid] = length(node_doms[nid]);
			push(gs_node_order, nid);
			gs_nodes_total += length(node_doms[nid]);
		}
		if (length(node_ip4[nid]) || length(node_ip6[nid])) {
			nft_nodes[nid] = { v4: node_ip4[nid], v6: node_ip6[nid] };
			push(nft_node_order, nid);
			nft_nodes_total += length(node_ip4[nid]) + length(node_ip6[nid]);
		}
	}
	if (length(dom_buckets.proxy)) tag_map['sub-proxy'] = dom_buckets.proxy;

	const dat_bin = encodeGeoSiteList(tag_map);
	const tmp_dat = SUB_DAT_PATH + '.tmp';
	if (length(dat_bin)) stage_file(tmp_dat, dat_bin);

	const gs_rej = length(dom_buckets.reject);
	const gs_dir = length(dom_buckets.direct);
	const gs_prx = length(dom_buckets.proxy);
	const nft_rej = length(ip4_buckets.reject) + length(ip6_buckets.reject);
	const nft_dir = length(ip4_buckets.direct) + length(ip6_buckets.direct);
	const nft_prx = length(ip4_buckets.proxy) + length(ip6_buckets.proxy);

	const compiled = {
		updated_at: getTime(),
		geosite: {
			reject: gs_rej,
			direct: gs_dir,
			proxy: gs_prx,
			nodes: gs_nodes,
			node_order: gs_node_order,
			total: gs_rej + gs_dir + gs_prx + gs_nodes_total
		},
		nft: {
			reject: { v4: ip4_buckets.reject, v6: ip6_buckets.reject },
			direct: { v4: ip4_buckets.direct, v6: ip6_buckets.direct },
			proxy: { v4: ip4_buckets.proxy, v6: ip6_buckets.proxy },
			nodes: nft_nodes,
			node_order: nft_node_order
		}
	};
	const tmp_json = `${SUB_COMPILED_PATH}.tmp`;
	stage_file(tmp_json, sprintf('%J\n', compiled));
	if (length(dat_bin)) publish_file(tmp_dat, SUB_DAT_PATH);
	else if (access(SUB_DAT_PATH) && !unlink(SUB_DAT_PATH)) die('Cannot clear stale GeoSite file');
	publish_file(tmp_json, SUB_COMPILED_PATH);

	log(sprintf('Compiled sub_geosite.dat (reject=%d, direct=%d, nodes=%d, proxy=%d) & NFT IPs (reject=%d, direct=%d, nodes=%d, proxy=%d).',
		gs_rej, gs_dir, gs_nodes_total, gs_prx, nft_rej, nft_dir, nft_nodes_total, nft_prx));

	/* Garbage-collect orphan sub_<md5>.list files no longer referenced by any rule_sub */
	const referenced_caches = {};
	uci.foreach('xroute', 'rule_sub', (cfg) => {
		for (let u in to_urls(cfg.url))
			referenced_caches[`sub_${md5(u)}.list`] = true;
	});
	const entries = lsdir(RULESET_DIR);
	if (type(entries) === 'array') {
		let gc_cnt = 0;
		for (let fn in entries) {
			if (match(fn, /^sub_[0-9a-f]{32}\.list$/) && !referenced_caches[fn]) {
				unlink(`${RULESET_DIR}/${fn}`);
				gc_cnt++;
			}
		}
		if (gc_cnt > 0)
			log(`Cleaned ${gc_cnt} orphan rule subscription cache file(s).`);
	}

	return {
		updated_at: compiled.updated_at,
		geosite: compiled.geosite,
		nft: {
			reject: nft_rej,
			direct: nft_dir,
			nodes: nft_nodes_total,
			proxy: nft_prx,
			total: nft_rej + nft_dir + nft_nodes_total + nft_prx
		}
	};
}

let compiled_summary = null;
if (failed === 0 && (!target_id || target_is_enabled))
	compiled_summary = compile_all_enabled();

print(sprintf('%J\n', {
	ok: (failed === 0),
	total: length(fetch_list),
	updated,
	failed,
	domains: total_domains,
	ips: total_ips,
	skipped: total_skipped,
	compiled: compiled_summary
}));
exit(failed === 0 ? 0 : 1);
