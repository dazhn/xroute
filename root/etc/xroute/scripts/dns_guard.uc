#!/usr/bin/ucode

'use strict';

import { open, readfile, rename, writefile } from 'fs';
import {
	AF_INET, IPPROTO_UDP, POLLIN, SOCK_DGRAM,
	create as create_socket, poll
} from 'socket';

import { xrayPath, getTime, isEmpty, shellQuote } from 'xroute';

const dnsmasq_dir = getenv('XR_DNSMASQ_DIR');
const dns_port = int(getenv('XR_DNS_PORT'));
const run_dir = '/var/run/xroute';
const state_file = run_dir + '/dns-guard.state';

if (isEmpty(dnsmasq_dir) || !dns_port || dns_port < 1 || dns_port > 65535) {
	warn('Invalid dns-guard configuration.\n');
	exit(1);
}

function log(message) {
	const logfile = open(run_dir + '/xroute.log', 'a');
	if (logfile) {
		logfile.write(`${getTime()} [DNS-GUARD] ${message}\n`);
		logfile.close();
	}
	warn(message + '\n');
}

const regions = {
	china: ['geosite:cn', 'www.qq.com', 'www.baidu.com'],
	ru: ['geosite:category-ru', 'ya.ru', 'www.yandex.ru'],
	by: ['geosite:category-ru', 'ya.ru', 'www.yandex.ru'],
	ir: ['domain:ir', 'www.nic.ir', 'www.irna.ir'],
	tr: ['domain:tr', 'www.turkiye.gov.tr', 'www.metu.edu.tr'],
	id: ['domain:id', 'www.ui.ac.id', 'www.itb.ac.id'],
	vn: ['domain:vn', 'www.vnu.edu.vn', 'www.gov.vn'],
	tm: ['domain:tm', 'www.turkmenistan.gov.tm', 'www.gov.tm']
};
let probes = [];
const sentinel = 'healthcheck.xroute.internal';
function healthy(port, domain, host) {
	const sock = create_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	if (!sock)
		return false;

	const id = time() & 65535;
	let query = sprintf('%c%c%c%c%c%c%c%c%c%c%c%c',
		id >> 8, id & 0xff, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0);
	for (let label in split(domain, '.'))
		query += sprintf('%c%s', length(label), label);
	query += '\x00\x00\x01\x00\x01';

	let healthy = false;
	if (sock.connect(host || '127.0.0.1', port) && sock.send(query) === length(query)) {
		const events = poll(1500, sock);
		if (events && length(events) && (events[0][1] & POLLIN)) {
			const reply = sock.recv(512);
			healthy = length(reply) >= 12 && (ord(reply, 6) || ord(reply, 7)) &&
				ord(reply, 0) === (id >> 8) &&
				ord(reply, 1) === (id & 0xff) &&
				(ord(reply, 2) & 0x80) !== 0 &&
				(ord(reply, 3) & 0x0f) === 0;
		}
	}

	sock.close();
	return healthy;
}

const emergency = 45934;
const file = run_dir + '/dns-recovery.json';
const include_file = dnsmasq_dir + '/../dnsmasq-xroute.conf';
const redirect_file = dnsmasq_dir + '/redirect-dns.conf';
const include = 'conf-dir=' + dnsmasq_dir + '\n';
const front = int(getenv('XR_FRONT_PORT') || '53');
function redirect(port) {
	return 'no-poll\nno-resolv\nserver=127.0.0.1#' + port + '\n';
}

function atomic(path, data) {
	return writefile(path + '.new', data) === length(data) && rename(path + '.new', path);
}

function repair(port) {
	return system('/bin/mkdir -p ' + shellQuote(dnsmasq_dir)) === 0 &&
		atomic(redirect_file, redirect(port)) && atomic(include_file, include) &&
		system('/etc/init.d/dnsmasq restart >/dev/null 2>&1') === 0;
}

function stop_helper() {
	system("ubus call service delete '{\"name\":\"xroute-dns-recovery\"}' >/dev/null 2>&1");
}

function config(name) {
	try { return json(readfile(run_dir + '/' + name)); } catch (e) { return {}; }
}

/* Keep the generated domain match order. Only explicitly direct DNS groups
 * may use the emergency upstream. All other queries stay with the main instance. */
function profile(upstream, port) {
	const x = config('xray-c.json');
	const plan = config('plan.json');
	const region = regions[plan.region || 'china'];
	if (!region || !x.dns || plan.effective_global || emergency === dns_port)
		return null;
	let direct = {}, capable = false;
	for (let r in x.routing.rules)
		if (r.outboundTag === 'direct-out')
			for (let tag in r.inboundTag || [])
				direct[tag] = true;
	let servers = [];
	for (let d in x.dns.servers) {
		if (!length(d.domains))
			continue;
		const local = d.tag !== 'dns-direct-nodes' && !!direct[d.tag];
		if (local && index(d.domains, region[0]) >= 0) {
			probes = filter(slice(region, 1), name => !x.dns.hosts?.[name] && !x.dns.hosts?.['full:' + name]);
			capable = length(probes) > 0;
		}
		push(servers, {
			address: local ? upstream : '127.0.0.1', port: local ? port : dns_port,
			domains: d.domains, expectedIPs: local ? d.expectedIPs : null,
			unexpectedIPs: local ? d.unexpectedIPs : null, skipFallback: true, finalQuery: true
		});
	}
	if (!capable)
		return null;
	push(servers, { address: '127.0.0.1', port: dns_port });
	const inbound = filter(x.inbounds, i => i.tag === 'dns-in')[0];
	const out = filter(x.outbounds, o => o.tag === 'direct-out')[0];
	if (!inbound || !out)
		return null;
	inbound.listen = '127.0.0.1';
	inbound.port = emergency;
	inbound.settings.address = '127.0.0.1';
	inbound.settings.port = dns_port;
	delete out.streamSettings.sockopt.interface;
	return {
		dns: { servers, hosts: x.dns.hosts,
			queryStrategy: x.dns.queryStrategy },
		inbounds: [inbound],
		outbounds: [out, { tag: 'dns-out', protocol: 'dns' }],
		routing: { rules: [{ inboundTag: ['dns-in'], outboundTag: 'dns-out' }] }
	};
}

function resolves(port, host) {
	for (let name in probes)
		if (healthy(port, name, host)) return true;
	return false;
}

/* Ask the real UDP upstream as well as the local resolver, so cached
 * answers alone cannot mask an outage or trigger an early switch back. */
function direct_ready() {
	if (!resolves(dns_port)) return false;
	const plan = config('plan.json');
	const addr = plan.direct_dns_addr || '';
	return length(iptoarr(addr)) !== 4 || match(addr, /^(127|0)\./) ||
		resolves(plan.direct_dns_port || 53, addr);
}

function recover() {
	const plan = config('plan.json');
	const options = [[plan.direct_dns_addr, plan.direct_dns_port || 53]];
	for (let line in split(readfile('/tmp/resolv.conf.d/resolv.conf.auto') || '', '\n')) {
		const m = match(line, /^nameserver\s+([0-9.]+)$/);
		if (m) push(options, [m[1], 53]);
	}
	for (let pair in options) {
		const addr = pair[0], port = pair[1];
		if (length(iptoarr(addr || '')) !== 4 || match(addr, /^(127|0)\./) || !resolves(port, addr))
			continue;
		const helper = profile(addr, port);
		if (!helper || !atomic(file, sprintf('%J', helper)))
			return false;
		stop_helper();
		const spec = { name: 'xroute-dns-recovery', instances: { resolver: {
			command: [xrayPath(), 'run', '-c', file],
			env: { XRAY_LOCATION_ASSET: '/etc/xroute/resources', GOMEMLIMIT: '48MiB' },
			user: 'xroute', group: 'xroute', no_new_privs: true
		} } };
		if (system('ubus call service set ' + shellQuote(sprintf('%J', spec)) + ' >/dev/null') !== 0)
			return false;
		for (let i = 0; i < 5; i++) {
			system('sleep 1');
			if (healthy(emergency, sentinel) && resolves(emergency))
				return true;
		}
		stop_helper();
	}
	return false;
}

let state = '', failed = 0, bad = 0, good = 0, missed = 0;
let signal_at = 0, repair_at = 0, recover_at = 0, probe_at = 0;
let active = false, applied = 0, capable = false;
stop_helper();
while (true) {
	const now = time();
	const alive = healthy(dns_port, sentinel);
	failed = alive ? 0 : failed + 1;
	if (failed >= 3 && now >= signal_at) {
		signal_at = now + 60;
		system("ubus call service signal '{\"name\":\"xroute\",\"instance\":\"xray-c\",\"signal\":15}' >/dev/null 2>&1");
		log('Requested local Xray recovery via procd.');
	}
	const checking = now >= probe_at || failed === 3;
	if (checking) {
		capable = !!profile('127.0.0.1', 53);
		const ok = alive && (!capable || direct_ready());
		bad = ok ? 0 : bad + 1;
		good = ok ? good + 1 : 0;
		probe_at = now + (active || bad ? 10 : 60);
	}
	if (!alive) good = 0;
	if (active && (good >= 2 || !capable || !healthy(emergency, sentinel) ||
	    (checking && !resolves(emergency)))) {
		active = false;
		repair_at = 0;
	}
	if (!active && capable && !good && (failed >= 3 || bad >= 3) && now >= recover_at) {
		recover_at = now + 60;
		active = recover();
		if (active) repair_at = 0;
	}
	const port = active ? emergency : dns_port;
	const broken = readfile(include_file) !== include || readfile(redirect_file) !== redirect(port);
	const down = system('pidof dnsmasq >/dev/null') !== 0;
	missed = !down && front && (alive || active) && !healthy(front, sentinel) ? missed + 1 : 0;
	if ((applied !== port || broken || down || missed >= 3) && now >= repair_at) {
		applied = repair(port) ? port : 0;
		log(applied ? 'Refreshed dnsmasq forwarding to port ' + port : 'Failed to repair dnsmasq.');
		repair_at = now + 15;
		missed = 0;
		if (applied === dns_port) stop_helper();
	}
	const next = applied !== port || down || missed >= 3 ? 'redirect_failed' :
		active ? 'direct_recovery' : failed >= 3 ? 'unavailable' :
		failed ? 'retrying' : bad >= 3 ? 'direct_dns_failed' : 'ready';
	if (state !== next) {
		state = next;
		writefile(state_file, state);
		log('Local DNS: ' + state + '; retaining firewall policy.');
	}
	system('/bin/sleep ' + (failed ? 3 : 10));
}
