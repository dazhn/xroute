/*
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * Copyright (C) 2023 ImmortalWrt.org
 */

import { access, mkstemp } from 'fs';

export function xrayPath() {
	return access('/usr/libexec/xroute/xray', 'x') ? '/usr/libexec/xroute/xray' : '/usr/bin/xray';
};

export function urldecode(str) {
	if (type(str) !== 'string')
		return '';
	return replace(str, /%([0-9A-Fa-f]{2})/g, (_, h) => chr(hex(h)));
};

export function urlencode(str) {
	if (type(str) !== 'string')
		return '';
	let out = '';
	for (let i = 0; i < length(str); i++) {
		const c = ord(str, i);
		if ((c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) ||
		    c === 45 || c === 46 || c === 95 || c === 126)
			out += substr(str, i, 1);
		else
			out += sprintf('%%%02X', c);
	}
	return out;
};

export function urldecode_params(query) {
	const params = {};
	if (type(query) !== 'string' || !length(query))
		return params;
	for (let pair in split(query, '&')) {
		if (!length(pair))
			continue;
		const eq = index(pair, '=');
		if (eq === -1) {
			params[urldecode(pair)] = '';
		} else {
			params[urldecode(substr(pair, 0, eq))] = urldecode(substr(pair, eq + 1));
		}
	}
	return params;
};

/* Global variables start */
export const XR_DIR = '/etc/xroute';
export const RUN_DIR = '/var/run/xroute';
/* Global variables end */

/* Utilities start */
/* Kanged from luci-app-commands */
export function shellQuote(s) {
	return `'${replace(s, "'", "'\\''")}'`;
};

export function isBinary(str) {
	for (let off = 0, byte = ord(str); off < length(str); byte = ord(str, ++off))
		if (byte <= 8 || (byte >= 14 && byte <= 31))
			return true;

	return false;
};

export function executeCommand(...args) {
	let outfd = mkstemp();
	let errfd = mkstemp();

	const exitcode = system(`${join(' ', args)} >&${outfd.fileno()} 2>&${errfd.fileno()}`);

	outfd.seek(0);
	errfd.seek(0);

	const stdout = outfd.read('all') ?? '';
	const stderr = errfd.read('all') ?? '';

	outfd.close();
	errfd.close();

	const binary = isBinary(stdout);

	return {
		command: join(' ', args),
		stdout: binary ? null : stdout,
		stderr,
		exitcode,
		binary
	};
};

export function getTime(epoch) {
	const local_time = localtime(epoch);
	return replace(replace(sprintf(
		'%d-%2d-%2d@%2d:%2d:%2d',
		local_time.year,
		local_time.mon,
		local_time.mday,
		local_time.hour,
		local_time.min,
		local_time.sec
	), ' ', '0'), '@', ' ');

};

export function wGET(url, ua, opts) {
	if (!url || type(url) !== 'string')
		return null;

	if (!ua)
		ua = 'Wget/1.21 (XRoute, like v2rayN)';

	let args = `-fsSL --max-time 15 --max-filesize 8388608 --proto '=https,http' -A ${shellQuote(ua)}`;
	if (type(opts) === 'object' && opts.proxy)
		args += ` -x ${shellQuote(opts.proxy)}`;
	args += ` -- ${shellQuote(url)}`;

	let cmd = `/usr/bin/curl ${args}`;
	if (type(opts) === 'object' && opts.direct && system('id -u xroute >/dev/null 2>&1 && [ -x /sbin/start-stop-daemon ]') === 0)
		cmd = `/sbin/start-stop-daemon -c xroute:xroute -S -x /usr/bin/curl -- ${args}`;

	const output = executeCommand(cmd) || {};
	return output.exitcode === 0 && length(output.stdout || '') <= 8388608 ? trim(output.stdout) : null;
};
/* Utilities end */

/* String helper start */
export function isEmpty(res) {
	return !res || res === 'nil' || (type(res) in ['array', 'object'] && length(res) === 0);
};

export function strToBool(str) {
	return (str === '1') || null;
};

export function strToInt(str) {
	return !isEmpty(str) ? (int(str) || null) : null;
};

export function strToTime(str) {
	return !isEmpty(str) ? (str + 's') : null;
};

export function removeBlankAttrs(res) {
	let content;

	if (type(res) === 'object') {
		content = {};
		map(keys(res), (k) => {
			if (type(res[k]) in ['array', 'object'])
				content[k] = removeBlankAttrs(res[k]);
			else if (res[k] !== null && res[k] !== '')
				content[k] = res[k];
		});
	} else if (type(res) === 'array') {
		content = [];
		map(res, (k, i) => {
			if (type(k) in ['array', 'object'])
				push(content, removeBlankAttrs(k));
			else if (k !== null && k !== '')
				push(content, k);
		});
	} else
		return res;

	return content;
};

export function validateHostname(hostname) {
	return (match(hostname, /^[a-zA-Z0-9_]+$/) != null ||
		(match(hostname, /^[a-zA-Z0-9_][a-zA-Z0-9_%.-]*[a-zA-Z0-9]$/) &&
			match(hostname, /[^0-9.]/)));
};

export function validation(datatype, data) {
	if (!datatype || !data)
		return null;

	const ret = system(`/sbin/validate_data ${shellQuote(datatype)} ${shellQuote(data)} 2>/dev/null`);
	return (ret === 0);
};

/* Fast pure-ucode IP/CIDR/domain validators and Clash/Mihomo/Hosts auto-converter (zero process forks) */
export function isFastIPv4Cidr(str) {
	if (type(str) !== 'string')
		return false;
	const m = match(str, /^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})(\/([0-9]{1,2}))?$/);
	if (!m)
		return false;
	if (int(m[1]) > 255 || int(m[2]) > 255 || int(m[3]) > 255 || int(m[4]) > 255)
		return false;
	if (m[6] !== null && m[6] !== '' && int(m[6]) > 32)
		return false;
	return true;
};

export function isFastIPv6Cidr(str) {
	if (type(str) !== 'string' || index(str, ':') === -1)
		return false;
	const m = match(str, /^([0-9a-fA-F:]+)(\/([0-9]{1,3}))?$/);
	if (!m)
		return false;
	if (match(m[1], /:::/) || !match(m[1], /[0-9a-fA-F:]{2,}/))
		return false;
	if (m[3] !== null && m[3] !== '' && int(m[3]) > 128)
		return false;
	return true;
};

export function isFastDomain(str) {
	if (type(str) !== 'string' || !length(str) || length(str) > 253)
		return false;
	if (index(str, '..') !== -1 || index(str, ' ') !== -1)
		return false;
	return !!match(str, /^[a-zA-Z0-9_]([a-zA-Z0-9._-]*[a-zA-Z0-9])?$/);
};

export function parseRuleListContent(content) {
	if (isEmpty(content))
		return { domains: [], ips: [], skipped: 0 };

	const domains = [];
	const ips = [];
	const seen_d = {};
	const seen_ip = {};
	let skipped = 0;

	const add_dom = (d) => {
		if (!seen_d[d]) {
			seen_d[d] = true;
			push(domains, d);
		}
	};
	const add_ip = (ip) => {
		if (!seen_ip[ip]) {
			seen_ip[ip] = true;
			push(ips, ip);
		}
	};

	const skip_types = {
		'PROCESS-NAME': true, 'PROCESS-PATH': true, 'PROCESS-NAME-REGEX': true, 'PROCESS-PATH-REGEX': true,
		'IP-ASN': true, 'USER-AGENT': true, 'URL-REGEX': true, 'SRC-PORT': true, 'DST-PORT': true,
		'SRC-IP-CIDR': true, 'SRC-IP-CIDR6': true, 'GEOIP': true, 'GEOSITE': true, 'RULE-SET': true,
		'AND': true, 'OR': true, 'NOT': true, 'FINAL': true, 'MATCH': true,
		'IN-PORT': true, 'IN-TYPE': true, 'IN-USER': true, 'IN-NAME': true,
		'NETWORK': true, 'DSCP': true, 'UID': true, 'SCRIPT': true
	};

	for (let raw_line in split(content, /[\r\n]/)) {
		let line = trim(raw_line);
		if (!length(line))
			continue;
		const c0 = substr(line, 0, 1);
		if (c0 === '#' || c0 === ';' || substr(line, 0, 2) === '//')
			continue;

		/* Strip inline comments */
		line = trim(replace(line, /[ \t]+(#|;|\/\/).*$/, ''));
		if (!length(line) || lc(line) === 'payload:' || lc(line) === 'rules:')
			continue;

		/* Strip Clash YAML list prefix "- " and wrapping quotes */
		if (match(line, /^-[ \t]+/)) {
			line = trim(replace(line, /^-[ \t]+/, ''));
			line = trim(replace(line, /^['"]|['"]$/g, ''));
			if (!length(line))
				continue;
		}

		/* Already-canonical Xray rule prefixes */
		if (match(line, /^(full|domain|keyword|regexp|geosite|ext):/)) {
			const colon = index(line, ':');
			const pfx = substr(line, 0, colon);
			const val = trim(substr(line, colon + 1));
			if (!length(val)) {
				skipped++;
				continue;
			}
			if (pfx === 'full' || pfx === 'domain') {
				const clean_h = lc(replace(val, /^\.+|\.+$/g, ''));
				if (isFastDomain(clean_h))
					add_dom(`${pfx}:${clean_h}`);
				else
					skipped++;
			} else {
				add_dom(`${pfx}:${val}`);
			}
			continue;
		}

		/* Clash / Mihomo / Surge / Quantumult X comma-separated rule directives */
		const comma = index(line, ',');
		if (comma !== -1) {
			const rtype = uc(trim(substr(line, 0, comma)));
			const rest = trim(substr(line, comma + 1));
			if (skip_types[rtype]) {
				skipped++;
				continue;
			}
			/* Extract value before any trailing ",no-resolve" / ",DIRECT" / etc. */
			let val = rest;
			if (rtype !== 'DOMAIN-REGEX') {
				const c2 = index(rest, ',');
				if (c2 !== -1)
					val = trim(substr(rest, 0, c2));
			}
			val = trim(replace(val, /^['"]|['"]$/g, ''));
			if (!length(val)) {
				skipped++;
				continue;
			}
			if (rtype === 'DOMAIN' || rtype === 'HOST') {
				const h = lc(replace(val, /^\.+|\.+$/g, ''));
				if (isFastDomain(h))
					add_dom(`full:${h}`);
				else
					skipped++;
			} else if (rtype === 'DOMAIN-SUFFIX' || rtype === 'HOST-SUFFIX') {
				const h = lc(replace(val, /^(\+\.|\*\.|\.)+|\.+$/g, ''));
				if (isFastDomain(h))
					add_dom(`domain:${h}`);
				else
					skipped++;
			} else if (rtype === 'DOMAIN-KEYWORD' || rtype === 'HOST-KEYWORD') {
				add_dom(`keyword:${lc(val)}`);
			} else if (rtype === 'DOMAIN-REGEX') {
				add_dom(`regexp:${val}`);
			} else if (rtype === 'IP-CIDR' || rtype === 'IP-CIDR6' || rtype === 'IP6-CIDR') {
				if (isFastIPv4Cidr(val) || isFastIPv6Cidr(val))
					add_ip(val);
				else
					skipped++;
			} else {
				skipped++;
			}
			continue;
		}

		/* Hosts-file format: "0.0.0.0 example.com" or "127.0.0.1 example.com" */
		const hm = match(line, /^(0\.0\.0\.0|127\.0\.0\.1|::1|::)[ \t]+([^ \t#]+)/);
		if (hm) {
			const h = lc(replace(hm[2], /^\.+|\.+$/g, ''));
			if (h !== 'localhost' && h !== 'localhost.localdomain' && h !== 'local' && isFastDomain(h))
				add_dom(`domain:${h}`);
			else
				skipped++;
			continue;
		}

		/* Bare IPv4 / IPv6 / CIDR */
		if (isFastIPv4Cidr(line) || isFastIPv6Cidr(line)) {
			add_ip(line);
			continue;
		}

		/* Wildcard / plain domain list (e.g. "+.example.com", "*.example.com", ".example.com", "example.com") */
		const bare = lc(replace(line, /^(\+\.|\*\.|\.)+|\.+$/g, ''));
		if (isFastDomain(bare))
			add_dom(`domain:${bare}`);
		else
			skipped++;
	}

	return { domains, ips, skipped };
};

/* Pure-ucode Protobuf GeoSiteList encoder & GeoIP/GeoSite tag parser (zero external deps) */
function pb_varint(n) {
	let out = '';
	let v = int(n);
	while (v >= 0x80) {
		out += chr((v & 0x7f) | 0x80);
		v = v >> 7;
	}
	return out + chr(v & 0x7f);
}

function pb_bytes(field_no, data) {
	return pb_varint((field_no << 3) | 2) + pb_varint(length(data)) + data;
}

export function encodeGeoSiteList(tag_map) {
	let out = '';
	for (let tag in sort(keys(tag_map))) {
		const doms = tag_map[tag];
		if (type(doms) !== 'array' || !length(doms))
			continue;
		let entry_body = pb_bytes(1, uc(tag));
		for (let raw_d in doms) {
			const d = trim('' + raw_d);
			if (!length(d))
				continue;
			let dtype = 2, val = d;
			if (substr(d, 0, 5) === 'full:') {
				dtype = 3;
				val = substr(d, 5);
			} else if (substr(d, 0, 7) === 'domain:') {
				dtype = 2;
				val = substr(d, 7);
			} else if (substr(d, 0, 8) === 'keyword:') {
				dtype = 0;
				val = substr(d, 8);
			} else if (substr(d, 0, 7) === 'regexp:') {
				dtype = 1;
				val = substr(d, 7);
			} else if (substr(d, 0, 8) === 'geosite:' || substr(d, 0, 4) === 'ext:') {
				continue;
			}
			if (!length(val))
				continue;
			const dmsg = (dtype !== 0 ? (pb_varint(8) + pb_varint(dtype)) : '') + pb_bytes(2, val);
			entry_body += pb_bytes(2, dmsg);
		}
		out += pb_bytes(1, entry_body);
	}
	return out;
};

export function parseGeoDatTags(buf) {
	if (isEmpty(buf))
		return [];
	const n = length(buf);
	let pos = 0;
	const seen = {};
	const tags = [];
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
		const wire = tag & 7;
		if (wire !== 2) {
			if (wire === 0) rvar();
			else if (wire === 1) pos += 8;
			else if (wire === 5) pos += 4;
			else break;
			continue;
		}
		const len = rvar();
		const end = (pos + len <= n) ? (pos + len) : n;
		if (tag === 10 && pos < end) {
			const f = rvar();
			if ((f & 7) === 2 && (f >> 3) === 1) {
				const flen = rvar();
				if (pos + flen <= end) {
					const cc = lc(substr(buf, pos, flen));
					if (length(cc) && !seen[cc]) {
						seen[cc] = true;
						push(tags, cc);
					}
				}
			}
		}
		pos = end;
	}
	return sort(tags);
};
/* String helper end */

/* String parser start */
export function decodeBase64Str(str) {
	if (isEmpty(str))
		return null;

	str = replace(trim(str), /[ \t\r\n]+/g, '');
	str = replace(str, '_', '/');
	str = replace(str, '-', '+');

	const padding = length(str) % 4;
	if (padding)
		str = str + substr('====', padding);

	return b64dec(str);
};

export function parseURL(url) {
	if (type(url) !== 'string')
		return null;

	const services = {
		http: '80',
		https: '443'
	};

	const objurl = {};

	objurl.href = url;

	url = replace(url, /#(.*)$/, (_, val) => {
		objurl.hash = val;
		return '';
	});

	url = replace(url, /^([A-Za-z0-9_][A-Za-z0-9\+\-\.]+):/, (_, val) => {
		objurl.protocol = val;
		return '';
	});

	url = replace(url, /\?(.*)$/, (_, val) => {
		objurl.search = val;
		objurl.searchParams = urldecode_params(val);
		return '';
	});

	url = replace(url, /^\/\/([^\/]+)/, (_, val) => {
		val = replace(val, /^(.+)@/, (_, val) => {
			objurl.userinfo = val;
			return '';
		});

		val = replace(val, /:([0-9]+)$/, (_, val) => {
			objurl.port = val;
			return '';
		});

		if (validation('ip4addr', val) ||
		    validation('ip6addr', replace(val, /\[|\]/g, '')) ||
		    validation('hostname', val))
			objurl.hostname = val;

		return '';
	});

	objurl.pathname = url || '/';

	if (!objurl.protocol || !objurl.hostname)
		return null;

	if (objurl.userinfo) {
		objurl.userinfo = replace(objurl.userinfo, /:(.+)$/, (_, val) => {
			objurl.password = val;
			return '';
		});

		if (length(objurl.userinfo) > 0) {
			objurl.username = objurl.userinfo;
			delete objurl.userinfo;
		} else {
			delete objurl.userinfo;
			delete objurl.password;
		}
	};

	if (!objurl.port)
		objurl.port = services[objurl.protocol];

	objurl.host = objurl.hostname + (objurl.port ? `:${objurl.port}` : '');
	objurl.origin = `${objurl.protocol}://${objurl.host}`;

	return objurl;
};
/* String parser end */
