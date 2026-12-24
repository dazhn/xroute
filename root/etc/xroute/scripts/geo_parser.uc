/*
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * Copyright (C) 2023-2026 ImmortalWrt.org / XRoute
 *
 * Unified binary Protobuf parser for Xray GeoIP (`geoip.dat`) and GeoSite (`geosite.dat`).
 * Shared by firewall_post.ut (kernel nftables GeoIP sets) and luci.xroute (geo_lookup).
 */

'use strict';

import { access, readfile, stat, writefile } from 'fs';
import { md5 } from 'digest';
import { isEmpty } from '/etc/xroute/scripts/xroute.uc';

export function loadGeoIPCidrsByTag(tags, need_v6, resources_dir) {
	const res_dir = resources_dir || '/etc/xroute/resources';
	const by_tag = {};
	const want = {};
	const tag_arr = (type(tags) === 'array') ? tags : (!isEmpty(tags) ? [tags] : []);
	for (let t in tag_arr) {
		const k = uc(trim('' + t));
		if (!isEmpty(k)) {
			want[k] = true;
			by_tag[k] = { v4: [], v6: [] };
		}
	}
	if (isEmpty(keys(want)))
		return by_tag;

	const geoip_path = access(res_dir + '/geoip.dat')
		? (res_dir + '/geoip.dat')
		: (access('/usr/share/xray/geoip.dat') ? '/usr/share/xray/geoip.dat' : null);
	if (!geoip_path)
		return by_tag;

	const st = stat(geoip_path);
	const cache_key = md5(`${geoip_path}:${st ? st.mtime : 0}:${st ? st.size : 0}:${need_v6 ? '6' : '4'}:${join(',', sort(keys(want)))}`);
	const cache_path = `/var/run/xroute/geoip_cache_${cache_key}.json`;
	const cached_raw = readfile(cache_path);
	if (!isEmpty(cached_raw)) {
		try {
			const parsed = json(cached_raw);
			if (type(parsed) === 'object')
				return parsed;
		} catch (e) {}
	}

	const buf = readfile(geoip_path);
	if (isEmpty(buf))
		return by_tag;

	const n = length(buf);
	let pos = 0;
	function rvar() {
		let v = 0, s = 0;
		while (pos < n) {
			const b = ord(buf, pos++);
			v |= (b & 0x7f) << s;
			if (!(b & 0x80))
				return v;
			s += 7;
		}
		return v;
	}

	while (pos < n) {
		const tag = rvar();
		const twire = tag & 7;
		if (twire !== 2) {
			if (twire === 0) rvar();
			else if (twire === 1) pos += 8;
			else if (twire === 5) pos += 4;
			else break;
			continue;
		}
		const len = rvar();
		const end = (pos + len <= n) ? (pos + len) : n;
		if (tag === 10) {
			let cc = '';
			let p = pos;
			while (p < end) {
				pos = p;
				const f = rvar();
				const wire = f & 7;
				const fn = f >> 3;
				if (wire === 2) {
					const flen = rvar();
					const fend = (pos + flen <= end) ? (pos + flen) : end;
					if (fn === 1) {
						cc = uc(substr(buf, pos, fend - pos));
						if (!want[cc])
							break;
					} else if (fn === 2 && want[cc]) {
						const cend = fend;
						let cp = pos;
						let ip_off = -1, ip_len = 0, prefix = 0;
						while (cp < cend) {
							pos = cp;
							const cf = rvar();
							const cwire = cf & 7;
							const cfn = cf >> 3;
							if (cwire === 2) {
								const clen = rvar();
								if (cfn === 1) {
									ip_off = pos;
									ip_len = clen;
								}
								cp = pos + clen;
							} else if (cwire === 0) {
								const cv = rvar();
								if (cfn === 2)
									prefix = cv;
								cp = pos;
							} else if (cwire === 1) {
								cp = pos + 8;
							} else if (cwire === 5) {
								cp = pos + 4;
							} else {
								break;
							}
						}
						if (ip_len === 4 && ip_off >= 0 && ip_off + 4 <= cend) {
							const cidr = sprintf('%d.%d.%d.%d/%d',
								ord(buf, ip_off), ord(buf, ip_off + 1),
								ord(buf, ip_off + 2), ord(buf, ip_off + 3), prefix);
							push(by_tag[cc].v4, cidr);
						} else if (need_v6 && ip_len === 16 && ip_off >= 0 && ip_off + 16 <= cend) {
							const parts = [];
							for (let k = 0; k < 16; k += 2)
								push(parts, sprintf('%x', (ord(buf, ip_off + k) << 8) | ord(buf, ip_off + k + 1)));
							push(by_tag[cc].v6, join(':', parts) + '/' + prefix);
						}
					}
					p = fend;
				} else if (wire === 0) {
					rvar();
					p = pos;
				} else if (wire === 1) {
					p = pos + 8;
				} else if (wire === 5) {
					p = pos + 4;
				} else {
					break;
				}
			}
		}
		pos = end;
	}
	system('rm -f /var/run/xroute/geoip_cache_*.json');
	writefile(cache_path, sprintf('%J', by_tag));
	return by_tag;
};

export function matchGeoSiteDomain(domain, want_base, want_tags, resources_dir) {
	const res_dir = resources_dir || '/etc/xroute/resources';
	const matched_geosites = {};
	const lists = [];

	const gs_path = access(res_dir + '/geosite.dat')
		? (res_dir + '/geosite.dat')
		: (access('/usr/share/xray/geosite.dat') ? '/usr/share/xray/geosite.dat' : null);
	if (!gs_path)
		return { matched: matched_geosites, lists };

	const buf = readfile(gs_path);
	if (isEmpty(buf))
		return { matched: matched_geosites, lists };

	const q = lc(trim('' + domain));
	const n = length(buf);
	let pos = 0;
	function rvar() {
		let v = 0, s = 0;
		while (pos < n) {
			const b = ord(buf, pos++);
			v |= (b & 0x7f) << s;
			if (!(b & 0x80)) return v;
			s += 7;
		}
		return v;
	}

	const q_parts = split(q, '.');
	const q_suffixes = [];
	for (let i = 0; i < length(q_parts); i++) {
		const suf = join('.', slice(q_parts, i));
		if (length(suf) > 0 && length(suf) < 128)
			push(q_suffixes, suf);
	}

	function record_gs_hit(cc, chunk, after_pos) {
		if (!matched_geosites[cc]) {
			matched_geosites[cc] = true;
			if (want_tags && want_tags[cc])
				push(lists, 'geosite:' + cc);
		}
		let ap = after_pos;
		const clen = length(chunk);
		let guard_a = 0;
		while (ap + 2 < clen && ord(chunk, ap) === 0x1a && guard_a++ < 16) {
			const alen = ord(chunk, ap + 1);
			if (alen >= 128 || ap + 2 + alen > clen) break;
			if (alen >= 2 && ord(chunk, ap + 2) === 0x0a) {
				const klen = ord(chunk, ap + 3);
				if (klen < 128 && ap + 4 + klen <= ap + 2 + alen) {
					const ak = lc(substr(chunk, ap + 4, klen));
					const full_tag = `${cc}@${ak}`;
					if (!matched_geosites[full_tag]) {
						matched_geosites[full_tag] = true;
						if (want_tags && want_tags[full_tag])
							push(lists, 'geosite:' + full_tag);
					}
				}
			}
			ap += 2 + alen;
		}
	}

	while (pos < n) {
		const tag = rvar();
		const twire = tag & 7;
		if (twire !== 2) {
			if (twire === 0) rvar();
			else if (twire === 1) pos += 8;
			else if (twire === 5) pos += 4;
			else break;
			continue;
		}
		const len = rvar();
		const end = (pos + len <= n) ? (pos + len) : n;
		if (tag === 10) {
			let cc = '', p = pos;
			if (p < end) {
				pos = p;
				const f = rvar();
				if ((f & 7) === 2 && (f >> 3) === 1) {
					const flen = rvar();
					cc = lc(substr(buf, pos, flen));
					p = pos + flen;
				}
			}
			if (length(cc) && want_base && want_base[cc] && p < end) {
				const chunk = substr(buf, p, end - p);
				const clen = length(chunk);
				for (let suf in q_suffixes) {
					const needle = '\x12' + chr(length(suf)) + suf;
					let rest = chunk, base_off = 0, guard = 0;
					while (length(rest) && guard++ < 32) {
						const idx = index(rest, needle);
						if (idx === -1) break;
						const abs_idx = base_off + idx;
						let dtype = 0;
						if (abs_idx >= 2 && ord(chunk, abs_idx - 2) === 8)
							dtype = ord(chunk, abs_idx - 1);
						if (dtype === 2 || (dtype === 3 && suf === q) || dtype === 0)
							record_gs_hit(cc, chunk, abs_idx + length(needle));
						base_off = abs_idx + 1;
						rest = substr(rest, idx + 1);
					}
				}
				let rrest = chunk, rbase = 0, rguard = 0;
				while (length(rrest) && rguard++ < 256) {
					const ridx = index(rrest, '\x08\x01\x12');
					if (ridx === -1) break;
					const abs_r = rbase + ridx;
					const plen = (abs_r + 3 < clen) ? ord(chunk, abs_r + 3) : 0;
					if (plen > 0 && plen < 128 && abs_r + 4 + plen <= clen) {
						const pat = substr(chunk, abs_r + 4, plen);
						try {
							if (match(q, regexp(pat)))
								record_gs_hit(cc, chunk, abs_r + 4 + plen);
						} catch (e) {}
					}
					rbase = abs_r + 3;
					rrest = substr(rrest, ridx + 3);
				}
			}
		}
		pos = end;
	}
	return { matched: matched_geosites, lists };
};
