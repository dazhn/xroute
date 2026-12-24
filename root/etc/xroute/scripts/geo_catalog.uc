/*
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * Copyright (C) 2026 XRoute
 *
 * Single source of truth for the 6 GeoData sources, size estimates,
 * region mandatory tag dependencies, and source-specific tag matrices.
 */

'use strict';

export const GEO_SOURCES_META = {
	geoip: [
		{ id: 'xtls', name: 'XTLS Lite', label: 'XTLS Lite (~2.1MB · 中俄伊)', labelEn: 'XTLS Lite (~2.1MB · CN/RU/IR)', sizeMb: 2.1, short: 'XTLS Lite', regions: ['china', 'proxy_mainland_china', 'ir', 'ru'] },
		{ id: 'loyalsoldier', name: 'Loyalsoldier Full', label: 'Loyalsoldier Full (~15.9MB)', labelEn: 'Loyalsoldier Full (~15.9MB)', sizeMb: 15.9, short: 'Loyalsoldier', regions: null },
		{ id: 'metacubex', name: 'MetaCubeX Full', label: 'MetaCubeX Full (~15.9MB)', labelEn: 'MetaCubeX Full (~15.9MB)', sizeMb: 15.9, short: 'MetaCubeX', regions: null },
		{ id: 'chocolate4u', name: 'Chocolate4U Iran Full', label: 'Chocolate4U Iran Full (~15.8MB)', labelEn: 'Chocolate4U Iran Full (~15.8MB)', sizeMb: 15.8, short: 'Iran', regions: null },
		{ id: 'dustinwin', name: 'DustinWin Full', label: 'DustinWin Full (~15.9MB)', labelEn: 'DustinWin Full (~15.9MB)', sizeMb: 15.9, short: 'DustinWin', regions: null },
		{ id: 'runetfreedom', name: 'runetfreedom Russia Full', label: 'runetfreedom Russia Full (~17.3MB)', labelEn: 'runetfreedom Russia Full (~17.3MB)', sizeMb: 17.3, short: 'Russia', regions: null }
	],
	geosite: [
		{ id: 'xtls', name: 'XTLS Lite', label: 'XTLS Lite (~7.4MB)', labelEn: 'XTLS Lite (~7.4MB)', sizeMb: 7.4, short: 'XTLS Lite', regions: null },
		{ id: 'loyalsoldier', name: 'Loyalsoldier Full', label: 'Loyalsoldier Full (~11.3MB)', labelEn: 'Loyalsoldier Full (~11.3MB)', sizeMb: 11.3, short: 'Loyalsoldier', regions: null },
		{ id: 'metacubex', name: 'MetaCubeX Full', label: 'MetaCubeX Full (~4.2MB)', labelEn: 'MetaCubeX Full (~4.2MB)', sizeMb: 4.2, short: 'MetaCubeX', regions: null },
		{ id: 'chocolate4u', name: 'Chocolate4U Iran Full', label: 'Chocolate4U Iran Full (~8.3MB)', labelEn: 'Chocolate4U Iran Full (~8.3MB)', sizeMb: 8.3, short: 'Iran', regions: null },
		{ id: 'dustinwin', name: 'DustinWin Full', label: 'DustinWin Full (~4.9MB · 仅中国)', labelEn: 'DustinWin Full (~4.9MB · CN)', sizeMb: 4.9, short: 'DustinWin', regions: ['china', 'proxy_mainland_china'] },
		{ id: 'runetfreedom', name: 'runetfreedom Russia Full', label: 'runetfreedom Russia Full (~90.6MB)', labelEn: 'runetfreedom Russia Full (~90.6MB)', sizeMb: 90.6, short: 'Russia', regions: null, largeWarn: true }
	]
};

export const PRESET_ALIASES = {
	bypass_mainland_china: 'china',
	gfwlist: 'china',
	ir_whitelist: 'ir',
	ru_whitelist: 'ru',
	ru_blacklist: 'ru',
};

/* Unified region preset table (verified against XTLS GeoIP Lite and GeoSite).
 * Whitelist vs Blacklist behavior is determined dynamically by Fallback DNS (overseas vs domestic). */
export const REGION_PRESETS = {
	china: {
		mode: 'region',
		direct_geoip: ['cn'],
		direct_geosite: ['cn'],
		direct_domains: [],
		domestic_dns_ips: [
			'223.5.5.5', '223.6.6.6', '119.29.29.29', '119.28.28.28', '1.12.12.12', '120.53.53.53',
			'114.114.114.114', '114.114.115.115', '180.76.76.76', '1.2.4.8', '210.2.4.8'
		],
		domestic_doh_domains: ['dns.alidns.com', 'doh.pub', 'sm2.doh.pub', 'dns.pub', 'doh.360.cn', 'dns.weixin.qq.com'],
		proxy_geoip: ['facebook', 'fastly', 'google', 'netflix', 'telegram', 'twitter'],
		proxy_geosite: ['google', 'greatfire'],
		fakedns_domains: ['geosite:geolocation-!cn'],
		default_fallback_proxy: true,
		domain_strategy: 'IPIfNonMatch'
	},
	proxy_mainland_china: {
		mode: 'back_to_region',
		direct_geoip: [],
		direct_geosite: [],
		direct_domains: [],
		domestic_doh_domains: [],
		proxy_geoip: ['cn'],
		proxy_geosite: ['cn'],
		fakedns_domains: ['geosite:cn'],
		default_fallback_proxy: false,
		domain_strategy: 'IPIfNonMatch'
	},
	ir: {
		mode: 'region',
		direct_geoip: ['ir'],
		direct_geosite: ['category-ir', 'category-gov-ir'],
		direct_domains: ['ir'],
		domestic_dns_ips: [
			'178.22.122.100', '185.51.200.2'
		],
		domestic_doh_domains: ['free.shecan.ir', 'pro.shecan.ir', 'dns.403.online', 'dns.begzar.ir', 'doh.electro.team', 'dns.radar.game'],
		proxy_geoip: ['facebook', 'fastly', 'google', 'netflix', 'telegram', 'twitter'],
		proxy_geosite: ['google', 'youtube', 'telegram', 'twitter', 'facebook', 'instagram', 'whatsapp', 'signal', 'openai'],
		fakedns_domains: ['geosite:geolocation-!cn'],
		default_fallback_proxy: true,
		domain_strategy: 'IPIfNonMatch'
	},
	ru: {
		mode: 'region',
		direct_geoip: ['ru'],
		direct_geosite: ['category-ru', 'category-gov-ru', 'tld-ru'],
		direct_domains: [],
		domestic_dns_ips: [
			'77.88.8.8', '77.88.8.1', '2a02:6b8::feed:0ff', '2a02:6b8:0:1::feed:0ff',
			'77.88.8.88', '77.88.8.2', '2a02:6b8::feed:bad', '2a02:6b8:0:1::feed:bad',
			'77.88.8.7', '77.88.8.3', '2a02:6b8::feed:a11', '2a02:6b8:0:1::feed:a11'
		],
		domestic_doh_domains: ['common.dot.dns.yandex.net', 'safe.dot.dns.yandex.net', 'family.dot.dns.yandex.net', 'dns.yandex.ru', 'doh.moscow', 'dns.comss.one'],
		proxy_geoip: ['facebook', 'fastly', 'google', 'netflix', 'telegram', 'twitter'],
		proxy_geosite: ['google', 'youtube', 'twitter', 'facebook', 'instagram', 'telegram', 'discord', 'netflix', 'spotify', 'openai'],
		fakedns_domains: ['geosite:youtube', 'geosite:twitter', 'geosite:facebook', 'geosite:instagram', 'geosite:discord', 'geosite:openai'],
		default_fallback_proxy: true,
		domain_strategy: 'IPIfNonMatch'
	},
};

export const REGION_MANDATORY_TAGS = {
	china: { geoip: ['cn'], geosite: ['cn'] },
	proxy_mainland_china: { geoip: ['cn'], geosite: ['cn'] },
	ir: { geoip: ['ir'], geosite: ['category-ir'] },
	ru: { geoip: ['ru'], geosite: ['category-ru'] },
};

export const GEO_TAG_RULES = {
	xtls_geoip_known: ['blacklist-ir', 'blacklist-ru', 'cloudflare', 'cloudfront', 'cn', 'doh', 'facebook', 'fastly', 'google', 'in-cn', 'in-cn@cmcc', 'in-cn@ctcc', 'in-cn@cucc', 'in-ir', 'in-ru', 'ir', 'netflix', 'private', 'ru', 'telegram', 'tor', 'twitter'],
	dustinwin_geosite_tags: [
		'ads', 'ai', 'apple-cn', 'appletv', 'bilibili', 'cn', 'disney', 'fakeip-filter', 'games', 'games-cn',
		'gfw', 'google-cn', 'max', 'media', 'microsoft-cn', 'netflix', 'networktest', 'primevideo', 'private',
		'proxy', 'spotify', 'tiktok', 'tld-proxy', 'trackerslist', 'youtube'
	],
	dustinwin_only_geosite: ['ads', 'ai', 'games', 'games-cn', 'media', 'proxy', 'tld-proxy', 'fakeip-filter', 'networktest', 'trackerslist'],
	ru_only_geosite: ['ru-blocked', 'ru-blocked-all', 'ru-available-only-inside', 'antifilter-download', 'antifilter-download-community', 'refilter'],
	ru_only_geoip: ['ru-blocked', 'ru-blocked-community', 'ru-whitelist']
};

export function getGeoCatalog() {
	const preset_tags = {};
	for (let key, p in REGION_PRESETS) {
		preset_tags[key] = {
			geoip: uniq([...p.direct_geoip, ...p.proxy_geoip]),
			geosite: uniq([...p.direct_geosite, ...p.proxy_geosite])
		};
	}
	return {
		sources: GEO_SOURCES_META,
		region_mandatory: REGION_MANDATORY_TAGS,
		region_preset_tags: preset_tags,
		tag_rules: GEO_TAG_RULES
	};
};
