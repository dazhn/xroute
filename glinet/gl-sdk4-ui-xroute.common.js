/*
 * SPDX-License-Identifier: GPL-2.0-only
 * XRoute Full Native UI for GL.iNet SDK 4.x (Vue 2 / oui-httpd)
 */
(function () {
  "use strict";

  function softwareUpdates(call, draw, notify, alive, zh) {
    var versions = {}, busy = false, job = null, misses = 0;
    var stages = zh ? {
      metadata: '获取发布信息', version: '版本核对', verify: '校验文件', download: '下载中',
      platform: '架构或解压工具', space: '可用空间或内存', config: '配置校验', install: '安装中',
      gl: 'GL 界面安装', reload: '内核重载', timeout: '等待超时'
    } : {
      metadata: 'Release info', version: 'Version check', verify: 'Verifying', download: 'Downloading',
      platform: 'Platform or unzip', space: 'Storage or RAM', config: 'Config check', install: 'Installing',
      gl: 'GL UI install', reload: 'Reloading', timeout: 'Timeout'
    };
    function render() {
      var rows = ['plugin', 'xray'].map(function (id) {
        var v = versions[id] || {}, active = job && job.component === id;
        var name = id === 'plugin' ? (zh ? '插件' : 'XRoute') : (zh ? 'Xray 内核' : 'Xray');
        var action = v.status === 'update' ? (zh ? '更新' : 'Update') :
          v.status === 'current' ? (zh ? '最新' : 'Current') :
          v.status === 'ahead' ? (zh ? '较新' : 'Newer') :
        v.status === 'stale' ? (zh ? '缓存 · 重查' : 'Cached · Retry') :
        v.status === 'unknown' ? (zh ? '本地版本未知' : 'Unknown') : (zh ? '重新查询' : 'Retry');
        return { id: id, name: name, version: v.installed || '—',
          latest: (v.status === 'update' || (v.status === 'stale' && v.installed !== v.latest)) ? v.latest : '', disabled: busy || !!job,
          label: active ? stages[job.stage] || '…' : busy ? '…' : action };
      });
      draw(rows);
    }
    function check(force) {
      busy = true;
      render();
      call('check_updates', { refresh: force ? '1' : '0' }).then(function (data) {
        if (!data || (!data.plugin && !data.xray)) throw Error();
        versions = data;
      }).catch(function () { notify(zh ? '版本查询失败，请重新查询' : 'Version check failed', true); }).then(function () { busy = false; render(); });
    }
    function poll() {
      if (!alive()) return;
      call('software_status').then(function (data) {
        if (!data || !data.state || (job && data.state === 'idle')) throw Error();
        misses = 0;
        if (data.state === 'busy') {
          job = data;
          busy = false;
          render();
          setTimeout(poll, 1800);
          return;
        }
        if (job) {
          if (data.state === 'done') notify(zh ? '更新完成' : 'Update installed', false);
          else notify(data.stage === 'config'
          ? (zh ? '新内核未通过配置校验，已保留原内核' : 'Config check failed. Existing core retained.')
          : (zh ? '更新失败 · ' : 'Update failed · ') + (stages[data.stage] || data.stage), true);
        }
        job = null;
        check();
      }).catch(function () {
        if (job && ++misses < 20) { setTimeout(poll, 2000); return; }
        if (job) notify(zh ? '无法确认更新结果，请刷新页面' : 'Cannot confirm update. Refresh the page.', true);
        job = null;
        check();
      });
    }
    busy = true;
    render();
    setTimeout(poll, 100);
    return function (id) {
      if (busy || job) return;
      var v = versions[id];
      if (!v || v.status !== 'update') return check(true);
      job = { component: id, stage: 'metadata' };
      render();
      call('install_update', { component: id, version: v.latest }).then(function (r) {
        if (!r || !r.ok) throw Error();
        setTimeout(poll, 800);
      }).catch(function () {
        job = null;
        notify(zh ? '无法启动更新，请检查后台任务' : 'Could not start update. Check background jobs.', true);
        poll();
      });
    };
  }

  function splitRuleTokens(text) {
    return String(text || "").split(/[\r\n,]+/).map(function (value) { return value.trim(); }).filter(Boolean);
  }

  function openGeoTagDialog(dialog, input, search) {
    var viewport = document.documentElement;
    var edge = 12;
    var gap = 6;
    var minHeight = 180;
    var width = Math.min(560, viewport.clientWidth - 2 * edge);
    var anchor = input.getBoundingClientRect();
    if (viewport.clientHeight - anchor.bottom - edge - gap < minHeight) {
      input.scrollIntoView({ block: "center", inline: "nearest", behavior: "instant" });
      anchor = input.getBoundingClientRect();
    }

    var below = viewport.clientHeight - anchor.bottom - gap - edge;
    var above = anchor.top - gap - edge;
    var placeBelow = below >= minHeight || below >= above;
    Object.assign(dialog.style, {
      width: width + "px",
      left: Math.max(edge, Math.min(anchor.left, viewport.clientWidth - width - edge)) + "px",
      top: placeBelow ? (anchor.bottom + gap) + "px" : "auto",
      bottom: placeBelow ? "auto" : (viewport.clientHeight - anchor.top + gap) + "px",
      maxHeight: (placeBelow ? below : above) + "px"
    });
    dialog.showModal();
    search.focus({ preventScroll: true });
  }

  function isRuleIp(value) {
    var parts = value.split("/");
    var ip = parts[0], prefix = parts[1];
    if (parts.length > 2 || (prefix !== undefined && !/^\d{1,3}$/.test(prefix))) return false;
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(ip)) {
      return (prefix === undefined || Number(prefix) <= 32) &&
        ip.split(".").every(function (octet) { return Number(octet) <= 255; });
    }
    if (ip.indexOf(":") < 0 || !/^[0-9a-f:.]+$/i.test(ip) || (prefix !== undefined && Number(prefix) > 128)) return false;
    try { return !!new URL("http://[" + ip + "]").hostname; }
    catch (error) { return false; }
  }

  function parseRuleDnat(target) {
    var match = /^(\[[0-9a-f:]+\]|(?:\d{1,3}\.){3}\d{1,3}|self)(?::(\d+))?$/i.exec(target);
    var address = match ? match[1].replace(/^\[|\]$/g, "") : target;
    return { self: address.toLowerCase() === "self", address: address.toLowerCase() === "self" ? "" : address, port: match && match[2] || "" };
  }

  if (typeof document !== "undefined" && !document.getElementById("gl-xr-style")) {
    var st = document.createElement("style");
    st.id = "gl-xr-style";
    st.textContent = [
      "@keyframes xrgl-pulse { 0%, 100% { opacity: 1; transform: scale(1); } 50% { opacity: 0.45; transform: scale(0.82); } }",
      ".xrgl-dot { display: inline-block; width: 7px; height: 7px; border-radius: 50%; background: currentColor; flex-shrink: 0; }",
      ".xrgl-dot.live { animation: xrgl-pulse 2s ease-in-out infinite; }",
      ".xrgl-wrap { padding: 4px 0 36px; font-size: 13.5px; line-height: 1.5; color: var(--text-regular, #141427); }",
      ".xrgl-tabs { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 18px; border-bottom: 1px solid var(--border, #e5e7eb); }",
      ".xrgl-tabs-nav { display: flex; flex-wrap: wrap; gap: 4px; }",
      ".xrgl-tab { position: relative; padding: 10px 16px; cursor: pointer; font: inherit; font-weight: 500; font-size: 14px; color: var(--text-weak, #64748b); background: transparent; border: 0; border-bottom: 2px solid transparent; margin-bottom: -1px; }",
      ".xrgl-tab:hover { color: var(--text-regular, #141427); }",
      ".xrgl-tab.active { color: var(--primary, #5272f7); font-weight: 600; border-bottom-color: var(--primary, #5272f7); }",
      ".xrgl-subtabs { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin: 18px 0 12px; }",
      ".xrgl-subtab { padding: 6px 14px; border-radius: 6px; cursor: pointer; font-size: 13px; font-weight: 500; color: var(--text-weak, #64748b); background: var(--background-title, #f4f5f9); border: 1px solid transparent; user-select: none; transition: all .15s; }",
      ".xrgl-subtab:hover { color: var(--text-regular, #141427); border-color: var(--border, #d2d2d6); }",
      ".xrgl-subtab.active { background: var(--primary-background, #eef1fe); color: var(--primary, #5272f7); border-color: rgba(82,114,247,0.3); font-weight: 600; }",
      ".xrgl-grid2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; margin-bottom: 18px; }",
      "@media (max-width: 960px) { .xrgl-grid2 { grid-template-columns: 1fr; } }",
      ".xrgl-card { border: 1px solid var(--border, #e2e4ec); border-radius: 10px; padding: 16px 18px; background: var(--background-card, #fff); box-shadow: 0 2px 8px rgba(15,23,42,0.04); display: flex; flex-direction: column; gap: 12px; transition: border-color .15s, box-shadow .15s; }",
      ".xrgl-card:hover { border-color: rgba(82,114,247,0.28); box-shadow: 0 4px 14px rgba(15,23,42,0.06); }",
      ".xrgl-card-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; font-weight: 600; font-size: 14px; color: var(--text-title, #1f1f3d); padding-bottom: 9px; border-bottom: 1px solid var(--border, rgba(140,140,140,0.14)); }",
      ".xrgl-active-bar { display: flex; align-items: center; gap: 8px; padding: 7px 10px; border-radius: 7px; background: var(--primary-background, rgba(82,114,247,0.08)); border: 1px solid rgba(82,114,247,0.16); font-size: 12.5px; min-width: 0; }",
      ".xrgl-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; font-size: 13px; }",
      ".xrgl-metrics { display: flex; flex-wrap: wrap; gap: 6px; }",
      ".xrgl-metric { display: inline-flex; align-items: center; gap: 5px; padding: 3px 9px; border-radius: 6px; background: var(--background-title, #f4f5f9); font-size: 12px; font-variant-numeric: tabular-nums; color: var(--text-regular, inherit); }",
      ".xrgl-metric-lbl { color: var(--text-weak, #64748b); font-weight: 500; }",
      ".xrgl-form-row { display: flex; align-items: center; gap: 12px; margin-bottom: 10px; }",
      ".xrgl-form-row:last-child { margin-bottom: 0; }",
      ".xrgl-form-row.top { align-items: flex-start; }",
      ".xrgl-form-lbl { flex: 0 0 120px; font-weight: 500; font-size: 13px; white-space: nowrap; color: var(--text-weak, #555); }",
      ".xrgl-form-lbl.sm { flex: 0 0 76px; }",
      ".xrgl-form-ctl { flex: 1; min-width: 0; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }",
      ".xrgl-hint { font-size: 12px; color: var(--text-weak, #666); width: 100%; margin-top: 2px; }",
      ".xrgl-alert { padding: 10px 14px; border-radius: 8px; font-size: 13px; margin-bottom: 14px; border: 1px solid var(--warning, #d69e2e); background: var(--warning-background, rgba(191,135,0,0.1)); color: var(--text-regular, #975a16); }",
      ".xrgl-badge { display: inline-flex; align-items: center; gap: 4px; padding: 2px 8px; border-radius: 6px; font-size: 12px; font-weight: 600; line-height: 1.45; white-space: nowrap; font-variant-numeric: tabular-nums; }",
      ".xrgl-badge.ok { background: rgba(0,200,181,0.14); color: var(--success, #009688); }",
      ".xrgl-badge.err { background: rgba(229,62,62,0.14); color: var(--error, #dc2626); }",
      ".xrgl-badge.warn { background: rgba(214,158,46,0.16); color: var(--warning, #b7791f); }",
      ".xrgl-badge.info { background: var(--primary-background, rgba(82,114,247,0.14)); color: var(--primary, #5272f7); }",
      ".xrgl-badge.purple { background: rgba(139,92,246,0.14); color: #7c3aed; }",
      ".xrgl-badge.muted { background: var(--background-title, rgba(128,128,128,0.14)); color: var(--text-weak, #64748b); }",
      ".xrgl-proto { display: inline-block; padding: 1px 6px; border-radius: 4px; font-size: 11px; font-weight: 600; font-family: Consolas, Monaco, monospace; text-transform: uppercase; background: var(--background-title, #f1f3f9); color: var(--text-weak, #475569); border: 1px solid var(--border, rgba(140,140,140,0.2)); }",
      ".xrgl-geo-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }",
      ".xrgl-geo-tile { display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 8px 11px; border-radius: 8px; background: var(--background-title, #f5f6fa); border: 1px solid var(--border, rgba(140,140,140,0.16)); }",
      ".xrgl-lat-grid { display: grid; grid-template-columns: 0.72fr 0.72fr 1.56fr; gap: 8px; }",
      ".xrgl-lat-tile { display: flex; flex-direction: column; gap: 3px; padding: 7px 10px; border-radius: 8px; background: var(--background-title, #f5f6fa); border: 1px solid var(--border, rgba(140,140,140,0.14)); min-width: 0; transition: border-color .15s, background .15s; }",
      ".xrgl-lat-tile.clickable { cursor: pointer; }",
      ".xrgl-lat-tile.clickable:hover { border-color: var(--primary, #5272f7); background: var(--primary-background, rgba(82,114,247,0.06)); }",
      ".xrgl-lat-lbl { font-size: 11.5px; color: var(--text-weak, #64748b); }",
      ".xrgl-lat-val { font-size: 12.5px; font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-variant-numeric: tabular-nums; }",
      ".xrgl-tag { display: inline-flex; align-items: center; gap: 5px; padding: 3px 9px; border-radius: 6px; background: var(--primary-background, rgba(82,114,247,0.12)); color: var(--primary, #5272f7); font-size: 12px; font-weight: 500; max-width: 100%; }",
      ".xrgl-tag-x { cursor: pointer; font-weight: 700; opacity: 0.7; padding: 0 2px; }",
      ".xrgl-tag-x:hover { opacity: 1; color: var(--error, #cf222e); }",
      ".xrgl-pick-pills { display: flex; flex-wrap: wrap; gap: 6px; width: 100%; }",
      ".xrgl-pick-pill { padding: 3px 9px; border-radius: 5px; border: 1px solid var(--border, #cbd5e1); background: var(--background-card, #fff); color: var(--text-regular, #1e293b); font-size: 12px; font-weight: 500; cursor: pointer; user-select: none; transition: all .12s; }",
      ".xrgl-pick-pill:hover { border-color: var(--primary, #5272f7); color: var(--primary, #5272f7); background: var(--primary-background, #eef1fe); }",
      ".xrgl-pick-pill.on { background: var(--primary, #5272f7); border-color: var(--primary, #5272f7); color: #fff; font-weight: 600; }",
      ".xrgl-sec { border: 1px solid var(--border, #e2e8f0); border-radius: 8px; padding: 12px 14px; background: var(--background-title, #f8fafc); margin-bottom: 12px; }",
      ".xrgl-sec:last-child { margin-bottom: 0; }",
      ".xrgl-sec-title { font-size: 12px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.03em; color: var(--primary, #5272f7); margin-bottom: 10px; display: flex; align-items: center; justify-content: space-between; }",
      ".xrgl-grid-2c { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }",
      ".xrgl-grid-geo { display: grid; grid-template-columns: 1.4fr 1fr; gap: 12px; align-items: stretch; margin-bottom: 10px; }",
      "@media (max-width: 720px) { .xrgl-grid-geo { grid-template-columns: 1fr; } }",
      ".xrgl-grid-3c { display: grid; grid-template-columns: 1.2fr 0.8fr 1fr; gap: 10px; }",
      ".xrgl-field { display: flex; flex-direction: column; gap: 5px; margin-bottom: 10px; }",
      ".xrgl-field:last-child { margin-bottom: 0; }",
      ".xrgl-field-lbl { font-size: 12.5px; font-weight: 600; color: var(--text-regular, #1e293b); }",
      ".xrgl-switch { position: relative; display: inline-flex; align-items: center; width: 38px; height: 21px; border-radius: 11px; background: var(--background-badge, #c0c4cc); cursor: pointer; transition: background .2s; flex-shrink: 0; border: none; padding: 0; vertical-align: middle; }",
      ".xrgl-switch::after { content: ''; position: absolute; left: 2px; top: 2px; width: 17px; height: 17px; border-radius: 50%; background: #fff; box-shadow: 0 1px 3px rgba(0,0,0,0.25); transition: transform .2s; }",
      ".xrgl-switch.on { background: var(--primary, #5272f7); }",
      ".xrgl-switch.on::after { transform: translateX(17px); }",
      ".xrgl-switch:disabled { opacity: 0.5; cursor: not-allowed; }",
      ".xrgl-btn { display: inline-flex; align-items: center; justify-content: center; gap: 4px; height: 32px; padding: 0 13px; border-radius: 6px; border: 1px solid var(--border, #cbd5e1); background: var(--background-title, #f1f5f9); color: var(--text-strong, var(--text-regular, #141427)); cursor: pointer; font-size: 12.5px; font-weight: 600; white-space: nowrap; transition: all .15s; }",
      ".xrgl-btn:hover:not(:disabled) { border-color: var(--primary, #5272f7); background: var(--primary-background, #eef1fe); color: var(--primary, #5272f7); }",
      ".xrgl-btn:disabled { opacity: 0.48; cursor: not-allowed; }",
      ".xrgl-btn.primary { background: var(--primary, #5272f7); color: #fff; border-color: var(--primary, #5272f7); box-shadow: 0 1px 2px rgba(82,114,247,0.25); }",
      ".xrgl-btn.primary:hover:not(:disabled) { background: var(--primary-hover, #425bc6); border-color: var(--primary-hover, #425bc6); color: #fff; }",
      ".xrgl-btn.success { background: var(--success, #00b8a9); color: #fff; border-color: var(--success, #00b8a9); }",
      ".xrgl-btn.success:hover:not(:disabled) { background: var(--success-hover, #009688); color: #fff; }",
      ".xrgl-btn.danger { background: rgba(239,68,68,0.09); color: var(--error, #dc2626); border-color: rgba(239,68,68,0.38); }",
      ".xrgl-btn.danger:hover:not(:disabled) { background: var(--error, #dc2626); color: #fff; border-color: var(--error, #dc2626); }",
      ".xrgl-btn.ghost { background: var(--background-title, #f1f5f9); border: 1px solid var(--border, #cbd5e1); color: var(--text-strong, var(--text-regular, #1e293b)); padding: 0 10px; margin-right: 5px; }",
      ".xrgl-btn.ghost:last-child { margin-right: 0; }",
      ".xrgl-btn.ghost:hover:not(:disabled) { background: var(--primary-background, #eef1fe); color: var(--primary, #5272f7); border-color: var(--primary, #5272f7); }",
      ".xrgl-btn.ghost.danger { background: rgba(239,68,68,0.09); border-color: rgba(239,68,68,0.35); color: var(--error, #dc2626); }",
      ".xrgl-btn.ghost.danger:hover:not(:disabled) { background: var(--error, #dc2626); color: #fff; border-color: var(--error, #dc2626); }",
      ".xrgl-btn.sm { height: 28px; padding: 0 10px; font-size: 12px; }",
      ".xrgl-input, .xrgl-select, .xrgl-textarea { width: 100%; box-sizing: border-box; padding: 5px 10px; border-radius: 6px; border: 1px solid var(--border, #d2d2d6); background: var(--background-card, #fff); color: var(--text-regular, inherit); font-size: 13px; outline: none; transition: border-color .15s, box-shadow .15s; }",
      ".xrgl-input, .xrgl-select { height: 32px; }",
      ".xrgl-input:focus, .xrgl-select:focus, .xrgl-textarea:focus { border-color: var(--primary, #5272f7); box-shadow: 0 0 0 2px rgba(82,114,247,0.12); }",
      ".xrgl-select option { background: var(--background-card, #fff); color: var(--text-regular, #141427); }",
      ".xrgl-toolbar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; padding: 10px 14px; border: 1px solid var(--border, #e2e4ec); border-bottom: none; border-radius: 10px 10px 0 0; background: var(--background-title, #f7f8fc); }",
      ".xrgl-table-wrap { width: 100%; overflow-x: auto; border: 1px solid var(--border, #e2e4ec); border-radius: 0 0 10px 10px; background: var(--background-card, #fff); }",
      ".xrgl-table-wrap.full { border-radius: 8px; }",
      ".xrgl-basic-wrap { container-type: inline-size; min-width: 0; max-width: 100%; box-sizing: border-box; }",
      ".xrgl-table.xrgl-basic { table-layout: fixed; }",
      ".xrgl-table.xrgl-basic :is(th,td) { box-sizing: border-box; padding: 8px 6px; overflow-wrap: anywhere; white-space: normal; }",
      ".xrgl-table.xrgl-basic :is(th,td):first-child { padding-left: 10px; width: 30%; }",
      ".xrgl-table.xrgl-basic .xrgl-col-enable { width: 54px; }",
      ".xrgl-table.xrgl-basic :is(th,td):nth-child(4) { width: 84px; text-align: center; }",
      ".xrgl-table.xrgl-basic .xrgl-policy-cell { justify-content: center; }",
      ".xrgl-table.xrgl-basic .xrgl-col-actions { width: 64px; text-align: center; }",
      ".xrgl-basic .xrgl-addr { white-space: normal; overflow-wrap: anywhere; line-height: 1.5; }",
      "@container (max-width: 620px) { .xrgl-basic thead { display:none; } .xrgl-basic tbody { display:block; } .xrgl-basic tbody tr { display:grid; grid-template-columns:minmax(0,1fr) auto auto; align-items:center; gap:6px; padding:10px; border-bottom:1px solid var(--border,#e2e4ec); } .xrgl-table.xrgl-basic tbody tr td:nth-child(n) { width:auto; min-width:0; border:0; padding:0; } .xrgl-basic td:first-child { grid-column:1/3; } .xrgl-basic td:nth-child(3) { grid-column:1; } .xrgl-basic td:nth-child(2) { justify-self:end; } .xrgl-basic td.xrgl-empty { grid-column:1/-1; } }",
      ".xrgl-table { width: 100%; border-collapse: collapse; font-size: 13px; }",
      ".xrgl-table th, .xrgl-table td { padding: 9px 12px; text-align: left; border-bottom: 1px solid var(--border, rgba(140,140,140,0.14)); color: var(--text-regular, inherit); vertical-align: middle; }",
      ".xrgl-table tbody tr:last-child td { border-bottom: none; }",
      ".xrgl-table tbody tr:hover { background: var(--background-title, rgba(82,114,247,0.03)); }",
      ".xrgl-table th { font-weight: 600; font-size: 12px; color: var(--text-weak, #64748b); background: var(--background-title, #f7f8fc); white-space: nowrap; }",
      ".xrgl-table .xrgl-col-enable { width: 64px; text-align: center; }",
      ".xrgl-table .xrgl-col-actions { white-space: nowrap; text-align: right; }",
      ".xrgl-policy-cell { display: flex; flex-wrap: wrap; gap: 5px; align-items: center; min-width: 0; }",
      ".xrgl-policy-detail { max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }",
      ".xrgl-node-label { display: inline-flex; align-items: center; gap: 6px; min-width: 0; max-width: 100%; }",
      ".xrgl-node-label > .xrgl-proto { flex: none; }",
      ".xrgl-node-name { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }",
      ".xrgl-dashboard-node { text-align: left; color: inherit; font: inherit; padding: 0; border: 0; background: transparent; }",
      ".xrgl-traffic-actions { display: inline-flex; align-items: center; gap: 4px; }",
      ".xrgl-traffic-actions .xrgl-traffic-btn { background: transparent; color: var(--xrgl-traffic-color); }",
      ".xrgl-traffic-actions .xrgl-traffic-btn.active { border-color: currentColor; font-weight: 700; }",
      ".xrgl-traffic-direct { --xrgl-traffic-color: var(--success, #16804a); }",
      ".xrgl-traffic-proxy { --xrgl-traffic-color: var(--primary, #2563eb); }",
      ".xrgl-traffic-block { --xrgl-traffic-color: var(--error, #c12938); }",
      ".xrgl-wrap :is(button, input, select, textarea):focus-visible { outline: 2px solid var(--primary, #5272f7); outline-offset: 2px; }",
      ".xrgl-table tr.active-row { background: var(--primary-background, rgba(82,114,247,0.07)); }",
      ".xrgl-table tr.active-row td:first-child { box-shadow: inset 3px 0 0 var(--primary, #5272f7); }",
      ".xrgl-table tr.disabled-row { opacity: 0.52; }",
      ".xrgl-table tr.disabled-row:hover { opacity: 0.85; }",
      ".xrgl-addr { max-width: 210px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-family: Consolas, Monaco, monospace; font-size: 12px; color: var(--text-weak, #555); }",
      ".xrgl-node-name { font-weight: 500; max-width: 280px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }",
      ".xrgl-empty { text-align: center; padding: 30px 12px; color: var(--text-weak, #888); font-size: 13px; }",
      ".xrgl-pre { max-height: 460px; overflow: auto; margin: 0; padding: 12px 14px; border-radius: 8px; background: #14171f; color: #e2e8f0; font-family: Consolas, Monaco, monospace; font-size: 12px; line-height: 1.6; white-space: pre-wrap; word-break: break-all; }",
      ".xrgl-log-line { padding: 1px 4px; border-radius: 3px; }",
      ".xrgl-log-line.err { color: #fca5a5; background: rgba(239,68,68,0.08); }",
      ".xrgl-log-line.warn { color: #fcd34d; }",
      ".xrgl-log-line.info { color: #93c5fd; }",
      ".xrgl-log-hl { background: #facc15; color: #111827; padding: 0 2px; border-radius: 2px; font-weight: 700; }",
      ".xrgl-modal-mask { position: fixed; inset: 0; background: rgba(15,23,42,0.52); backdrop-filter: blur(3px); z-index: 9999; display: flex; align-items: center; justify-content: center; padding: 16px; }",
      ".xrgl-modal { background: var(--background-card, #fff); color: var(--text-regular, #141427); width: 680px; max-width: 100%; max-height: 90vh; border-radius: 12px; display: flex; flex-direction: column; box-shadow: 0 20px 50px rgba(15,23,42,0.28); overflow: hidden; border: 1px solid var(--border, rgba(140,140,140,0.22)); }",
      ".xrgl-modal-head { padding: 14px 18px; font-weight: 600; font-size: 15px; color: var(--text-title, inherit); border-bottom: 1px solid var(--border, rgba(140,140,140,0.18)); display: flex; justify-content: space-between; align-items: center; flex-shrink: 0; }",
      ".xrgl-modal-body { padding: 16px 18px; overflow-y: auto; flex: 1; min-height: 0; }",
      ".xrgl-modal-foot { padding: 12px 18px; border-top: 1px solid var(--border, rgba(140,140,140,0.18)); display: flex; justify-content: flex-end; gap: 8px; background: var(--background-title, rgba(128,128,128,0.03)); flex-shrink: 0; }",
      ".xrgl-qr-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; }",
      ".xrgl-qr-card { display: flex; flex-direction: column; align-items: center; gap: 6px; padding: 12px; border: 1px solid var(--border, rgba(140,140,140,0.22)); border-radius: 8px; }",
      ".xrgl-toast { position: fixed; bottom: 24px; right: 24px; z-index: 10000; display: flex; align-items: center; gap: 8px; padding: 11px 18px; border-radius: 8px; background: #1e293b; color: #f8fafc; font-weight: 500; font-size: 13px; border-left: 4px solid var(--primary, #5272f7); box-shadow: 0 10px 28px rgba(15,23,42,0.28); }",
      ".xrgl-toast.ok { border-left-color: var(--success, #10b981); }",
      ".xrgl-toast.err { border-left-color: var(--error, #ef4444); }",
      ".xrgl-rule-form, .xrgl-rule-controls { display: flex; flex-direction: column; min-width: 0; gap: 6px; }",
      ".xrgl-rule-form { gap: 12px; }",
      ".xrgl-rule-row { display: grid; grid-template-columns: 110px minmax(0, 1fr); gap: 10px; align-items: start; }",
      ".xrgl-rule-row > .xrgl-field-lbl { padding-top: 7px; }",
      ".xrgl-rule-name { display: grid; grid-template-columns: minmax(0, 1fr) auto; align-items: center; gap: 10px; }",
      ".xrgl-rule-tip { color: var(--text-weak, #64748b); font-size: 12px; line-height: 1.4; }",
      ".xrgl-rule-helper { display: grid; grid-template-columns: minmax(135px, 1fr) minmax(0, 2fr) auto; align-items: center; gap: 6px; }",
      ".xrgl-geo-match { display: flex; min-width: 0; }",
      ".xrgl-geo-match input { min-width: 0; }",
      ".xrgl-geo-match-toggle { white-space: nowrap; padding: 0 8px; margin-left: 4px; }",
      ".xrgl-geo-dialog { position: fixed; inset: auto; margin: 0; box-sizing: border-box; padding: 0; border: 1px solid var(--border, #aaa); border-radius: 8px; background: var(--background-card, #fff); color: var(--text-regular, #141427); }",
      ".xrgl-geo-dialog[open], .xrgl-geo-dialog .xrgl-modal-body { display: flex; flex-direction: column; }",
      ".xrgl-geo-dialog .xrgl-modal-body > div { min-height: 0; }",
      ".xrgl-geo-dialog::backdrop { background: rgba(0,0,0,.35); }",
      ".xrgl-rule-matches { font-family: ui-monospace, Consolas, monospace; line-height: 1.5; resize: vertical; }",
      ".xrgl-rule-dnat { padding: 10px; border: 1px solid var(--border, #d2d2d6); border-radius: 6px; display: flex; flex-direction: column; gap: 8px; }",
      ".xrgl-rule-dnat-target { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(155px, 100%), 1fr)); gap: 8px; }",
      "@media (max-width: 600px) { .xrgl-rule-row { grid-template-columns: minmax(0, 1fr); gap: 4px; } .xrgl-rule-row > .xrgl-field-lbl { padding-top: 0; } }",
      "@media (max-width: 420px) { .xrgl-rule-helper { grid-template-columns: minmax(0, 1fr) auto; } .xrgl-rule-helper select { grid-column: 1 / -1; } }",
      ".xrgl-re-engbar { display: flex; width: 100%; border: 1px solid var(--border, #d2d2d6); border-radius: 8px; overflow: hidden; background: var(--background-title, #f4f5f9); margin: 8px 0 12px; }",
      ".xrgl-re-engtab { flex: 1; height: 36px; border: none; border-right: 1px solid var(--border, #d2d2d6); background: transparent; cursor: pointer; font-size: 13px; font-weight: 600; color: var(--text-weak, #64748b); transition: all .15s; }",
      ".xrgl-re-engtab:last-child { border-right: none; }",
      ".xrgl-re-engtab:hover:not(:disabled) { color: var(--text-regular, #141427); background: rgba(82,114,247,0.06); }",
      ".xrgl-re-engtab.active { background: var(--primary, #5272f7); color: #fff; }",
      ".xrgl-re-engtab:disabled { opacity: 0.35; cursor: not-allowed; }",
      ".xrgl-re-pane { border: 1px solid var(--border, #e2e8f0); border-radius: 8px; padding: 11px 12px; background: var(--background-title, #f8fafc); display: flex; flex-direction: column; gap: 9px; min-width: 0; }",
      ".xrgl-re-list { height: 350px; overflow-y: auto; display: flex; flex-direction: column; gap: 6px; padding-right: 2px; }",
      ".xrgl-re-card { display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 9px 11px; border-radius: 7px; border: 1px solid var(--border, #e2e8f0); background: var(--background-card, #fff); transition: border-color .15s; }",
      ".xrgl-re-card:hover { border-color: rgba(82,114,247,0.45); }",
      ".xrgl-re-card-main { min-width: 0; flex: 1; display: flex; flex-direction: column; gap: 4px; }",
      ".xrgl-re-val { font-family: Consolas, Monaco, monospace; font-size: 12.5px; font-weight: 600; word-break: break-all; line-height: 1.35; color: var(--text-regular, #141427); }",
      ".xrgl-re-meta { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }",
      ".xrgl-re-type { display: inline-block; padding: 1px 6px; border-radius: 4px; font-size: 10.5px; font-weight: 600; font-family: Consolas, Monaco, monospace; border: 1px solid rgba(82,114,247,0.35); background: rgba(82,114,247,0.09); color: var(--primary, #5272f7); }",
      ".xrgl-re-type.geo { border-color: rgba(124,58,237,0.35); background: rgba(124,58,237,0.09); color: #7c3aed; }",
      ".xrgl-re-type.ip { border-color: rgba(217,119,6,0.35); background: rgba(217,119,6,0.1); color: #b45309; }",
      ".xrgl-re-type.l4 { border-color: rgba(16,185,129,0.35); background: rgba(16,185,129,0.1); color: #059669; }",
      ".xrgl-re-pol { font-size: 11px; font-weight: 600; color: var(--text-weak, #64748b); letter-spacing: 0.02em; white-space: nowrap; }",
      ".xrgl-re-modbox { margin-top: 10px; padding: 9px 12px; border: 1px solid var(--border, #e2e8f0); border-radius: 8px; background: var(--background-title, #f8fafc); display: flex; flex-direction: column; gap: 8px; }",
      ".xrgl-re-modhead { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }",
      ".xrgl-re-chk { display: inline-flex; align-items: center; gap: 6px; font-size: 12.5px; font-weight: 600; cursor: pointer; user-select: none; color: var(--text-regular, #141427); }",
    ].join("\n");
    document.head.appendChild(st);
  }

  /* Minimal ISO/IEC 18004 QR SVG encoder (Byte mode, EC-L, V1-V20) */
  var GF_EXP = new Uint8Array(512), GF_LOG = new Uint8Array(256);
  (function () {
    var x = 1, i;
    for (i = 0; i < 255; i++) { GF_EXP[i] = x; GF_LOG[x] = i; x <<= 1; if (x & 256) x ^= 285; }
    for (i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
  })();
  function gfMul(a, b) { return (a === 0 || b === 0) ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]]; }
  function rsRem(data, ecLen) {
    var p = [1], i, j, next, f;
    for (i = 0; i < ecLen; i++) {
      next = new Array(p.length + 1).fill(0); f = GF_EXP[i];
      for (j = 0; j < p.length; j++) { next[j] ^= p[j]; next[j + 1] ^= gfMul(p[j], f); }
      p = next;
    }
    var rem = new Uint8Array(ecLen);
    for (i = 0; i < data.length; i++) {
      f = data[i] ^ rem[0];
      for (j = 0; j < ecLen - 1; j++) rem[j] = rem[j + 1] ^ gfMul(p[j + 1], f);
      rem[ecLen - 1] = gfMul(p[ecLen], f);
    }
    return rem;
  }
  var VER_L = [null,[26,7,1,19,0,0],[44,10,1,34,0,0],[70,15,1,55,0,0],[100,20,1,80,0,0],[134,26,1,108,0,0],[172,18,2,68,0,0],[196,20,2,78,0,0],[242,24,2,97,0,0],[292,30,2,116,0,0],[346,18,2,68,2,69],[404,20,4,81,0,0],[466,24,2,92,2,93],[532,26,4,107,0,0],[581,30,3,115,1,116],[655,22,5,87,1,88],[733,24,5,98,1,99],[815,28,1,107,5,108],[901,30,5,120,1,121],[991,28,3,113,4,114],[1085,28,3,107,5,108]];
  var ALIGN = [null,[],[6,18],[6,22],[6,26],[6,30],[6,34],[6,22,38],[6,24,42],[6,26,46],[6,28,50],[6,30,54],[6,32,58],[6,34,62],[6,26,46,66],[6,26,48,70],[6,26,50,74],[6,30,54,78],[6,30,56,82],[6,30,58,86],[6,34,62,90]];
  function renderQrSvg(text, px) {
    var bytes = typeof TextEncoder !== "undefined" ? Array.from(new TextEncoder().encode(String(text || ""))) : [];
    var ver = 0, v, info, cap, hb;
    for (v = 1; v <= 20; v++) { info = VER_L[v]; cap = info[2] * info[3] + info[4] * info[5]; hb = 4 + (v < 10 ? 8 : 16); if (hb + bytes.length * 8 <= cap * 8) { ver = v; break; } }
    if (!ver) return null;
    info = VER_L[ver]; var ecLen = info[1], g1 = info[2], d1 = info[3], g2 = info[4], d2 = info[5]; cap = g1 * d1 + g2 * d2;
    var bits = [], i, j, b;
    function pb(val, len) { for (var k = len - 1; k >= 0; k--) bits.push((val >>> k) & 1); }
    pb(4, 4); pb(bytes.length, ver < 10 ? 8 : 16);
    for (i = 0; i < bytes.length; i++) pb(bytes[i], 8);
    for (i = 0; i < 4 && bits.length < cap * 8; i++) bits.push(0);
    while (bits.length % 8) bits.push(0);
    var dcw = [];
    for (i = 0; i < bits.length; i += 8) { var val = 0; for (j = 0; j < 8; j++) val = (val << 1) | bits[i + j]; dcw.push(val); }
    var pt = 0; while (dcw.length < cap) { dcw.push(pt ? 17 : 236); pt ^= 1; }
    var blks = [], ecs = [], off = 0, blk;
    for (i = 0; i < g1; i++) { blk = dcw.slice(off, off + d1); off += d1; blks.push(blk); ecs.push(rsRem(blk, ecLen)); }
    for (i = 0; i < g2; i++) { blk = dcw.slice(off, off + d2); off += d2; blks.push(blk); ecs.push(rsRem(blk, ecLen)); }
    var fb = [], maxD = Math.max(d1, d2);
    for (i = 0; i < maxD; i++) for (j = 0; j < blks.length; j++) if (i < blks[j].length) for (b = 7; b >= 0; b--) fb.push((blks[j][i] >>> b) & 1);
    for (i = 0; i < ecLen; i++) for (j = 0; j < ecs.length; j++) for (b = 7; b >= 0; b--) fb.push((ecs[j][i] >>> b) & 1);
    var sz = ver * 4 + 17, mod = [], isF = [];
    for (i = 0; i < sz; i++) { mod.push(new Uint8Array(sz)); isF.push(new Uint8Array(sz)); }
    function sf(r, c, d) { if (r >= 0 && r < sz && c >= 0 && c < sz) { mod[r][c] = d ? 1 : 0; isF[r][c] = 1; } }
    function df(r0, c0) { for (var dr = -1; dr <= 7; dr++) for (var dc = -1; dc <= 7; dc++) sf(r0 + dr, c0 + dc, dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6 && (dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4))); }
    df(0, 0); df(0, sz - 7); df(sz - 7, 0);
    for (i = 8; i < sz - 8; i++) { sf(6, i, i % 2 === 0); sf(i, 6, i % 2 === 0); }
    var ap = ALIGN[ver];
    for (i = 0; i < ap.length; i++) for (j = 0; j < ap.length; j++) {
      var r0 = ap[i], c0 = ap[j];
      if ((r0 === 6 && c0 === 6) || (r0 === 6 && c0 === sz - 7) || (r0 === sz - 7 && c0 === 6)) continue;
      for (var dr = -2; dr <= 2; dr++) for (var dc = -2; dc <= 2; dc++) sf(r0 + dr, c0 + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1);
    }
    for (i = 0; i <= 8; i++) if (i !== 6) { sf(8, i, false); sf(i, 8, false); }
    for (i = sz - 8; i < sz; i++) { sf(8, i, false); sf(i, 8, false); }
    sf(sz - 8, 8, true);
    if (ver >= 7) {
      var vr = ver << 12; for (i = 17; i >= 12; i--) if (vr & (1 << i)) vr ^= 0x1f25 << (i - 12);
      var vb = (ver << 12) | vr;
      for (i = 0; i < 18; i++) { var bit = ((vb >>> i) & 1) === 1, aa = Math.floor(i / 3), bb = sz - 11 + (i % 3); sf(aa, bb, bit); sf(bb, aa, bit); }
    }
    var bi = 0, up = true;
    for (var right = sz - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5;
      for (var step = 0; step < sz; step++) {
        var rr = up ? sz - 1 - step : step;
        for (var dx = 0; dx < 2; dx++) { var cc = right - dx; if (!isF[rr][cc]) mod[rr][cc] = bi < fb.length ? fb[bi++] : 0; }
      }
      up = !up;
    }
    for (var r = 0; r < sz; r++) for (var c = 0; c < sz; c++) if (!isF[r][c] && ((r + c) % 2 === 0)) mod[r][c] ^= 1;
    var fd = (1 << 3) | 0, fr = fd << 10; for (i = 14; i >= 10; i--) if (fr & (1 << i)) fr ^= 0x537 << (i - 10);
    var fbits = ((fd << 10) | fr) ^ 0x5412;
    function fbit(k) { return (fbits >>> k) & 1; }
    for (i = 0; i <= 5; i++) mod[8][i] = fbit(14 - i);
    mod[8][7] = fbit(8); mod[8][8] = fbit(7); mod[7][8] = fbit(6);
    for (i = 0; i <= 5; i++) mod[5 - i][8] = fbit(5 - i);
    for (i = 0; i <= 6; i++) mod[sz - 1 - i][8] = fbit(14 - i);
    for (i = 0; i <= 7; i++) mod[8][sz - 8 + i] = fbit(7 - i);
    mod[sz - 8][8] = 1;
    var q = 4, tot = sz + q * 2, d = [];
    for (r = 0; r < sz; r++) { c = 0; while (c < sz) { if (mod[r][c]) { var s0 = c; while (c < sz && mod[r][c]) c++; d.push("M" + (s0 + q) + "," + (r + q) + "h" + (c - s0) + "v1h-" + (c - s0) + "z"); } else c++; } }
    return '<svg xmlns="http://www.w3.org/2000/svg" width="' + (px || 220) + '" height="' + (px || 220) + '" viewBox="0 0 ' + tot + " " + tot + '" shape-rendering="crispEdges"><rect width="' + tot + '" height="' + tot + '" fill="#fff"/><path d="' + d.join("") + '" fill="#000"/></svg>';
  }

  function b64Utf8(str) {
    var bytes = new TextEncoder().encode(String(str || "")), bin = "";
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }
  function decB64(str) {
    var s = String(str || "").trim().replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    var bin = atob(s);
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder().decode(bytes);
  }

  function calcMd5(e) {
    function h(a, b) { var c = a & 2147483648, d = b & 2147483648, x = a & 1073741824, y = b & 1073741824, g = (a & 1073741823) + (b & 1073741823); return x & y ? g ^ 2147483648 ^ c ^ d : x | y ? g & 1073741824 ? g ^ 3221225472 ^ c ^ d : g ^ 1073741824 ^ c ^ d : g ^ c ^ d; }
    function k(a, b, c, d, x, s, t) { return h((a = h(a, h(h(b & c | ~b & d, x), t))) << s | a >>> 32 - s, b); }
    function l(a, b, c, d, x, s, t) { return h((a = h(a, h(h(b & d | c & ~d, x), t))) << s | a >>> 32 - s, b); }
    function m(a, b, c, d, x, s, t) { return h((a = h(a, h(h(b ^ c ^ d, x), t))) << s | a >>> 32 - s, b); }
    function n(a, b, c, d, x, s, t) { return h((a = h(a, h(h(c ^ (b | ~d), x), t))) << s | a >>> 32 - s, b); }
    function p(a) { var b = "", d = ""; for (var c = 0; c <= 3; c++) { d = "0" + (a >>> 8 * c & 255).toString(16); b += d.substr(d.length - 2, 2); } return b; }
    e = String(e || "").replace(/\r\n/g, "\n");
    var utf = "", i, c;
    for (i = 0; i < e.length; i++) { c = e.charCodeAt(i); utf += c < 128 ? String.fromCharCode(c) : c < 2048 ? String.fromCharCode(c >> 6 | 192) + String.fromCharCode(c & 63 | 128) : String.fromCharCode(c >> 12 | 224) + String.fromCharCode(c >> 6 & 63 | 128) + String.fromCharCode(c & 63 | 128); }
    var len = utf.length, words = Array(16 * (((len + 8) - (len + 8) % 64) / 64 + 1));
    for (i = 0; i < len; i++) words[(i - i % 4) / 4] |= utf.charCodeAt(i) << (i % 4 * 8);
    words[(i - i % 4) / 4] |= 128 << (i % 4 * 8); words[words.length - 2] = len << 3; words[words.length - 1] = len >>> 29;
    var a = 1732584193, b = 4023233417, cc = 2562383102, d = 271733878;
    for (i = 0; i < words.length; i += 16) {
      var q = a, r = b, s = cc, t = d;
      a = k(a, b, cc, d, words[i+0], 7, 3614090360); d = k(d, a, b, cc, words[i+1], 12, 3905402710); cc = k(cc, d, a, b, words[i+2], 17, 606105819); b = k(b, cc, d, a, words[i+3], 22, 3250441966);
      a = k(a, b, cc, d, words[i+4], 7, 4118548399); d = k(d, a, b, cc, words[i+5], 12, 1200080426); cc = k(cc, d, a, b, words[i+6], 17, 2821735955); b = k(b, cc, d, a, words[i+7], 22, 4249261313);
      a = k(a, b, cc, d, words[i+8], 7, 1770035416); d = k(d, a, b, cc, words[i+9], 12, 2336552879); cc = k(cc, d, a, b, words[i+10], 17, 4294925233); b = k(b, cc, d, a, words[i+11], 22, 2304563134);
      a = k(a, b, cc, d, words[i+12], 7, 1804603682); d = k(d, a, b, cc, words[i+13], 12, 4254626195); cc = k(cc, d, a, b, words[i+14], 17, 2792965006); b = k(b, cc, d, a, words[i+15], 22, 1236535329);
      a = l(a, b, cc, d, words[i+1], 5, 4129170786); d = l(d, a, b, cc, words[i+6], 9, 3225465664); cc = l(cc, d, a, b, words[i+11], 14, 643717713); b = l(b, cc, d, a, words[i+0], 20, 3921069994);
      a = l(a, b, cc, d, words[i+5], 5, 3593408605); d = l(d, a, b, cc, words[i+10], 9, 38016083); cc = l(cc, d, a, b, words[i+15], 14, 3634488961); b = l(b, cc, d, a, words[i+4], 20, 3889429448);
      a = l(a, b, cc, d, words[i+9], 5, 568446438); d = l(d, a, b, cc, words[i+14], 9, 3275163606); cc = l(cc, d, a, b, words[i+3], 14, 4107603335); b = l(b, cc, d, a, words[i+8], 20, 1163531501);
      a = l(a, b, cc, d, words[i+13], 5, 2850285829); d = l(d, a, b, cc, words[i+2], 9, 4243563512); cc = l(cc, d, a, b, words[i+7], 14, 1735328473); b = l(b, cc, d, a, words[i+12], 20, 2368359562);
      a = m(a, b, cc, d, words[i+5], 4, 4294588738); d = m(d, a, b, cc, words[i+8], 11, 2272392833); cc = m(cc, d, a, b, words[i+11], 16, 1839030562); b = m(b, cc, d, a, words[i+14], 23, 4259657740);
      a = m(a, b, cc, d, words[i+1], 4, 2763975236); d = m(d, a, b, cc, words[i+4], 11, 1272893353); cc = m(cc, d, a, b, words[i+7], 16, 4139469664); b = m(b, cc, d, a, words[i+10], 23, 3200236656);
      a = m(a, b, cc, d, words[i+13], 4, 681279174); d = m(d, a, b, cc, words[i+0], 11, 3936430074); cc = m(cc, d, a, b, words[i+3], 16, 3572445317); b = m(b, cc, d, a, words[i+6], 23, 76029189);
      a = m(a, b, cc, d, words[i+9], 4, 3654602809); d = m(d, a, b, cc, words[i+12], 11, 3873151461); cc = m(cc, d, a, b, words[i+15], 16, 530742520); b = m(b, cc, d, a, words[i+2], 23, 3299628645);
      a = n(a, b, cc, d, words[i+0], 6, 4096336452); d = n(d, a, b, cc, words[i+7], 10, 1126891415); cc = n(cc, d, a, b, words[i+14], 15, 2878612391); b = n(b, cc, d, a, words[i+5], 21, 4237533241);
      a = n(a, b, cc, d, words[i+12], 6, 1700485571); d = n(d, a, b, cc, words[i+3], 10, 2399980690); cc = n(cc, d, a, b, words[i+10], 15, 4293915773); b = n(b, cc, d, a, words[i+1], 21, 2240044497);
      a = n(a, b, cc, d, words[i+8], 6, 1873313359); d = n(d, a, b, cc, words[i+15], 10, 4264355552); cc = n(cc, d, a, b, words[i+6], 15, 2734768916); b = n(b, cc, d, a, words[i+13], 21, 1309151649);
      a = n(a, b, cc, d, words[i+4], 6, 4149444226); d = n(d, a, b, cc, words[i+11], 10, 3174756917); cc = n(cc, d, a, b, words[i+2], 15, 718787259); b = n(b, cc, d, a, words[i+9], 21, 3951481745);
      a = h(a, q); b = h(b, r); cc = h(cc, s); d = h(d, t);
    }
    return (p(a) + p(b) + p(cc) + p(d)).toLowerCase();
  }

  function parseShareLink(raw) {
    var s = String(raw || "").trim();
    var idx = s.indexOf("://");
    if (idx < 1) return null;
    var proto = s.slice(0, idx).toLowerCase(), body = s.slice(idx + 3);
    try {
      var u, p, cfg = null;
      if (proto === "vless") {
        u = new URL("http://" + body); p = u.searchParams;
        var net = p.get("type") || "tcp"; if (net === "splithttp") net = "xhttp";
        if (["kcp", "quic", "http", "h2"].indexOf(net) >= 0) return null;
        var sec = p.get("security") || "";
        var wsPath = net === "ws" ? (p.get("path") || "") : "", wsEd = "", wsEdHdr = "";
        if (wsPath.indexOf("?ed=") >= 0) { wsEd = wsPath.split("?ed=")[1]; wsPath = wsPath.split("?ed=")[0]; wsEdHdr = "Sec-WebSocket-Protocol"; }
        cfg = {
          label: u.hash ? decodeURIComponent(u.hash.slice(1)) : (u.hostname + ":" + (u.port || "443")),
          type: "vless", address: u.hostname.replace(/^\[|\]$/g, ""), port: u.port || "443",
          uuid: decodeURIComponent(u.username || ""),
          transport: (net === "tcp" || net === "raw") ? "" : net,
          tls: (sec === "tls" || sec === "xtls" || sec === "reality") ? "1" : "0",
          tls_sni: p.get("sni") || "", tls_utls: p.get("fp") || (sec === "reality" ? "chrome" : ""),
          tls_alpn: p.get("alpn") ? decodeURIComponent(p.get("alpn")).split(",").map(function (x) { return x.trim(); }).filter(Boolean) : [],
          tls_reality: sec === "reality" ? "1" : "0",
          tls_reality_public_key: p.get("pbk") || "", tls_reality_short_id: p.get("sid") || "",
          vless_flow: (sec === "tls" || sec === "reality") ? (p.get("flow") || "") : "",
          ws_host: net === "ws" ? (p.get("host") || "") : "", ws_path: wsPath,
          websocket_early_data: wsEd, websocket_early_data_header: wsEdHdr,
          grpc_servicename: net === "grpc" ? (p.get("serviceName") || "") : "",
          httpupgrade_host: net === "httpupgrade" ? (p.get("host") || "") : "", http_path: net === "httpupgrade" ? (p.get("path") || "") : "",
          xhttp_mode: net === "xhttp" ? (p.get("mode") || "auto") : "", xhttp_host: net === "xhttp" ? (p.get("host") || "") : "", xhttp_path: net === "xhttp" ? (p.get("path") || "") : "", xhttp_extra: net === "xhttp" ? (p.get("extra") || "") : ""
        };
      } else if (proto === "vmess") {
        var j = JSON.parse(decB64(body));
        var vnet = j.net || "tcp"; if (vnet === "splithttp") vnet = "xhttp";
        if (["kcp", "quic", "http", "h2"].indexOf(vnet) >= 0) return null;
        var vWsPath = vnet === "ws" ? (j.path || "") : "", vWsEd = "", vWsEdHdr = "";
        if (vWsPath.indexOf("?ed=") >= 0) { vWsEd = vWsPath.split("?ed=")[1]; vWsPath = vWsPath.split("?ed=")[0]; vWsEdHdr = "Sec-WebSocket-Protocol"; }
        cfg = {
          label: j.ps || (j.add + ":" + j.port), type: "vmess",
          address: String(j.add || "").replace(/^\[|\]$/g, ""), port: String(j.port || "443"),
          uuid: j.id || "", vmess_encrypt: j.scy || "auto",
          transport: (vnet === "tcp" || vnet === "raw") ? "" : vnet,
          tls: (j.tls === "tls" || j.tls === "1") ? "1" : "0",
          tls_sni: j.sni || j.host || "", tls_utls: j.fp || "",
          tls_alpn: j.alpn ? String(j.alpn).split(",").map(function (x) { return x.trim(); }).filter(Boolean) : [],
          ws_host: vnet === "ws" ? (j.host || "") : "", ws_path: vWsPath,
          websocket_early_data: vWsEd, websocket_early_data_header: vWsEdHdr,
          grpc_servicename: vnet === "grpc" ? (j.path || "") : "",
          httpupgrade_host: vnet === "httpupgrade" ? (j.host || "") : "", http_path: vnet === "httpupgrade" ? (j.path || "") : "",
          xhttp_mode: vnet === "xhttp" ? (j.type || "auto") : "", xhttp_host: vnet === "xhttp" ? (j.host || "") : "", xhttp_path: vnet === "xhttp" ? (j.path || "") : ""
        };
      } else if (proto === "trojan") {
        u = new URL("http://" + body); p = u.searchParams;
        var tnet = p.get("type") || "tcp"; if (tnet === "splithttp") tnet = "xhttp";
        if (["kcp", "quic", "http", "h2"].indexOf(tnet) >= 0) return null;
        var tWsPath = tnet === "ws" ? (p.get("path") || "") : "", tWsEd = "", tWsEdHdr = "";
        if (tWsPath.indexOf("?ed=") >= 0) { tWsEd = tWsPath.split("?ed=")[1]; tWsPath = tWsPath.split("?ed=")[0]; tWsEdHdr = "Sec-WebSocket-Protocol"; }
        cfg = {
          label: u.hash ? decodeURIComponent(u.hash.slice(1)) : (u.hostname + ":" + (u.port || "443")),
          type: "trojan", address: u.hostname.replace(/^\[|\]$/g, ""), port: u.port || "443",
          password: decodeURIComponent(u.username || ""), tls: "1", tls_sni: p.get("sni") || "", tls_utls: p.get("fp") || "",
          tls_alpn: p.get("alpn") ? decodeURIComponent(p.get("alpn")).split(",").map(function (x) { return x.trim(); }).filter(Boolean) : [],
          transport: (tnet === "tcp" || tnet === "raw") ? "" : tnet,
          ws_host: tnet === "ws" ? (p.get("host") || "") : "", ws_path: tWsPath,
          websocket_early_data: tWsEd, websocket_early_data_header: tWsEdHdr,
          grpc_servicename: tnet === "grpc" ? (p.get("serviceName") || "") : "",
          httpupgrade_host: tnet === "httpupgrade" ? (p.get("host") || "") : "", http_path: tnet === "httpupgrade" ? (p.get("path") || "") : "",
          xhttp_mode: tnet === "xhttp" ? (p.get("mode") || "auto") : "", xhttp_host: tnet === "xhttp" ? (p.get("host") || "") : "", xhttp_path: tnet === "xhttp" ? (p.get("path") || "") : "", xhttp_extra: tnet === "xhttp" ? (p.get("extra") || "") : ""
        };
      } else if (proto === "ss") {
        var parts = body.split("#"), frag = parts[1] ? decodeURIComponent(parts[1]) : "", main = parts[0];
        if (main.indexOf("@") < 0) main = decB64(main);
        u = new URL("http://" + main);
        if (u.searchParams.get("plugin")) return null;
        var ui = u.password ? [u.username, decodeURIComponent(u.password)] : decB64(decodeURIComponent(u.username)).split(":");
        cfg = {
          label: frag || (u.hostname + ":" + u.port), type: "shadowsocks",
          address: u.hostname.replace(/^\[|\]$/g, ""), port: u.port || "8388",
          shadowsocks_encrypt_method: ui[0] || "aes-256-gcm", password: ui.slice(1).join(":")
        };
      } else if (proto === "hysteria2" || proto === "hy2") {
        u = new URL("http://" + body); p = u.searchParams;
        cfg = {
          label: u.hash ? decodeURIComponent(u.hash.slice(1)) : (u.hostname + ":" + (u.port || "443")),
          type: "hysteria2", address: u.hostname.replace(/^\[|\]$/g, ""), port: u.port || "443",
          password: decodeURIComponent(u.username + (u.password ? (":" + u.password) : "")),
          tls: "1", tls_sni: p.get("sni") || "",
          hysteria_hopping_port: p.get("mport") ? decodeURIComponent(p.get("mport")).split(",").map(function (x) { return x.trim().replace(/-/g, ":"); }).filter(Boolean) : [],
          hysteria_obfs_type: p.get("obfs") || "", hysteria_obfs_password: p.get("obfs-password") || ""
        };
      } else if (proto === "socks" || proto === "socks5" || proto === "http" || proto === "https") {
        u = new URL("http://" + body);
        cfg = {
          label: u.hash ? decodeURIComponent(u.hash.slice(1)) : (u.hostname + ":" + (u.port || "80")),
          type: proto.indexOf("socks") === 0 ? "socks" : "http",
          address: u.hostname.replace(/^\[|\]$/g, ""), port: u.port || (proto === "https" ? "443" : "1080"),
          username: u.username ? decodeURIComponent(u.username) : "",
          password: u.password ? decodeURIComponent(u.password) : "",
          tls: proto === "https" ? "1" : "0"
        };
      }
      if (cfg && cfg.address && cfg.port) return cfg;
    } catch (e) {}
    return null;
  }

  function buildShareLink(cfg) {
    if (!cfg || !cfg.type || !cfg.address || !cfg.port) return null;
    var host = String(cfg.address).indexOf(":") >= 0 && cfg.address[0] !== "[" ? ("[" + cfg.address + "]") : String(cfg.address);
    var port = String(cfg.port), label = cfg.label || (cfg.address + ":" + port), frag = "#" + encodeURIComponent(label);
    var q = new URLSearchParams();
    function setIf(k, v) { if (v != null && String(v) !== "") q.set(k, String(v)); }
    if (cfg.type === "vless") {
      setIf("encryption", "none");
      var sec = cfg.tls === "1" ? (cfg.tls_reality === "1" ? "reality" : "tls") : "none";
      setIf("security", sec);
      if (sec !== "none") {
        setIf("sni", cfg.tls_sni); setIf("fp", cfg.tls_utls);
        if (Array.isArray(cfg.tls_alpn) && cfg.tls_alpn.length) setIf("alpn", cfg.tls_alpn.join(","));
        if (sec === "reality") { setIf("pbk", cfg.tls_reality_public_key); setIf("sid", cfg.tls_reality_short_id); }
        setIf("flow", cfg.vless_flow);
      }
      var net = cfg.transport || "tcp"; setIf("type", net);
      if (net === "ws") { setIf("host", cfg.ws_host); setIf("path", cfg.ws_path); }
      else if (net === "grpc") setIf("serviceName", cfg.grpc_servicename);
      else if (net === "httpupgrade") { setIf("host", cfg.httpupgrade_host); setIf("path", cfg.http_path); }
      else if (net === "xhttp") { setIf("mode", cfg.xhttp_mode || "auto"); setIf("host", cfg.xhttp_host); setIf("path", cfg.xhttp_path); setIf("extra", cfg.xhttp_extra); }
      return "vless://" + encodeURIComponent(cfg.uuid || "") + "@" + host + ":" + port + "?" + q.toString() + frag;
    }
    if (cfg.type === "vmess") {
      var vnet = cfg.transport || "tcp";
      return "vmess://" + b64Utf8(JSON.stringify({ v: "2", ps: label, add: String(cfg.address), port: port, id: cfg.uuid || "", aid: "0", scy: cfg.vmess_encrypt || "auto", net: vnet, type: vnet === "xhttp" ? (cfg.xhttp_mode || "auto") : "none", host: vnet === "ws" ? (cfg.ws_host || "") : (vnet === "httpupgrade" ? (cfg.httpupgrade_host || "") : (vnet === "xhttp" ? (cfg.xhttp_host || "") : "")), path: vnet === "ws" ? (cfg.ws_path || "") : (vnet === "grpc" ? (cfg.grpc_servicename || "") : (vnet === "httpupgrade" ? (cfg.http_path || "") : (vnet === "xhttp" ? (cfg.xhttp_path || "") : ""))), tls: cfg.tls === "1" ? "tls" : "", sni: cfg.tls_sni || "", alpn: Array.isArray(cfg.tls_alpn) ? cfg.tls_alpn.join(",") : "", fp: cfg.tls_utls || "" }));
    }
    if (cfg.type === "trojan") {
      var tsec = cfg.tls === "1" ? "tls" : "none";
      setIf("security", tsec);
      if (tsec === "tls") {
        setIf("sni", cfg.tls_sni); setIf("fp", cfg.tls_utls);
        if (Array.isArray(cfg.tls_alpn) && cfg.tls_alpn.length) setIf("alpn", cfg.tls_alpn.join(","));
      }
      var tnet = cfg.transport || "tcp"; setIf("type", tnet);
      if (tnet === "ws") { setIf("host", cfg.ws_host); setIf("path", cfg.ws_path); }
      else if (tnet === "grpc") setIf("serviceName", cfg.grpc_servicename);
      else if (tnet === "httpupgrade") { setIf("host", cfg.httpupgrade_host); setIf("path", cfg.http_path); }
      else if (tnet === "xhttp") { setIf("mode", cfg.xhttp_mode || "auto"); setIf("host", cfg.xhttp_host); setIf("path", cfg.xhttp_path); setIf("extra", cfg.xhttp_extra); }
      return "trojan://" + encodeURIComponent(cfg.password || "") + "@" + host + ":" + port + "?" + q.toString() + frag;
    }
    if (cfg.type === "shadowsocks") {
      return "ss://" + b64Utf8((cfg.shadowsocks_encrypt_method || "aes-256-gcm") + ":" + (cfg.password || "")) + "@" + host + ":" + port + frag;
    }
    if (cfg.type === "hysteria2") {
      setIf("sni", cfg.tls_sni);
      if (cfg.hysteria_obfs_type) { setIf("obfs", cfg.hysteria_obfs_type); setIf("obfs-password", cfg.hysteria_obfs_password); }
      if (Array.isArray(cfg.hysteria_hopping_port) && cfg.hysteria_hopping_port.length) setIf("mport", cfg.hysteria_hopping_port.map(function (p) { return String(p).replace(/:/g, "-"); }).join(","));
      var qs = q.toString();
      return "hysteria2://" + encodeURIComponent(cfg.password || "") + "@" + host + ":" + port + (qs ? ("?" + qs) : "") + frag;
    }
    if (cfg.type === "socks" || cfg.type === "http") {
      var auth = (cfg.username || cfg.password) ? (encodeURIComponent(cfg.username || "") + ":" + encodeURIComponent(cfg.password || "") + "@") : "";
      if (cfg.type === "socks") return "socks5://" + auth + host + ":" + port + frag;
      return (cfg.tls === "1" ? "https://" : "http://") + auth + host + ":" + port + frag;
    }
    return null;
  }

  var REGIONS = [
    ["china", "🇨🇳 中国大陆"],
    ["proxy_mainland_china", "🇨🇳 中国大陆 (回国)"],
    ["ir", "🇮🇷 ایران"],
    ["ru", "🇷🇺 Россия"],
  ];

  var RULE_ZH = {
    "LAN & Private": "局域网与私有地址",
    "Block QUIC (UDP 443)": "阻断 QUIC (UDP 443)",
    "Block DoT/DoQ (853)": "阻断 DoT/DoQ (853)",
    "Proxy DNS IPs": "境外 DNS IP",
    "Proxy IPs": "境外 IP",
    "Target Region IPs": "目标地区 IP",
    "Direct IPs": "境内 IP",
    "Block Local DoH (443)": "阻断境内 DoH (443)",
    "Block Browser/iCloud Canary": "阻断浏览器/iCloud 探测",
    "BT / PT Direct": "BT / PT 流量直连",
    "STUN / VPN UDP Direct": "STUN / VPN 穿透直连",
    "Block Ads": "阻断广告",
    "Proxy Domains": "境外域名",
    "Target Region Domains": "目标地区域名",
    "Direct Domains": "境内域名",
    "Quick Direct Domains": "自定义直连域名",
    "Quick Proxy Domains": "自定义代理域名",
    "Quick Block Domains": "自定义阻断域名",
    "SideStore Loopback (10.7.0.1)": "SideStore 回环转发 (10.7.0.1)",
    "NAT & STUN Direct (Tailscale)": "NAT / P2P 打洞直连 (Tailscale)",
    "Steam Download CDN Direct": "Steam 下载 CDN 直连",
    "Game Download CDN Direct": "游戏下载 CDN 直连",
    "China One-Key Login Direct": "国内一键登录直连",
    "China IPTV Direct": "国内 IPTV 直连",
    "Community Direct Patch": "社区直连纠偏补丁",
    "AI Services Proxy": "AI 服务代理",
    "Bilibili HK/TW Streaming Proxy": "哔哩哔哩港澳台代理",
    "Community Proxy Patch": "社区代理纠偏补丁",
    "Ads Block (BanAD)": "网页广告拦截 (BanAD)",
    "App Ads & Privacy Block (BanProgramAD)": "应用广告与隐私拦截 (BanProgramAD)",
    "Lightweight Ads & Privacy Block": "轻量去广告与隐私拦截",
    "China One-Key Login & IPTV Direct": "国内一键登录与 IPTV 直连",
    "AI & HK/TW Streaming Proxy": "AI 与港澳台流媒体代理",
    "Unmatched Fallback": "未匹配兜底"
  };

  var GEO_SOURCES_META = {
    geoip: [
      { id: "xtls", name: "XTLS Lite", label: "XTLS Lite (~2.1MB · 中俄伊)", labelEn: "XTLS Lite (~2.1MB · CN/RU/IR)", sizeMb: 2.1, short: "XTLS Lite", regions: ["china", "proxy_mainland_china", "ir", "ru"] },
      { id: "loyalsoldier", name: "Loyalsoldier Full", label: "Loyalsoldier Full (~15.9MB)", labelEn: "Loyalsoldier Full (~15.9MB)", sizeMb: 15.9, short: "Loyalsoldier", regions: null },
      { id: "metacubex", name: "MetaCubeX Full", label: "MetaCubeX Full (~15.9MB)", labelEn: "MetaCubeX Full (~15.9MB)", sizeMb: 15.9, short: "MetaCubeX", regions: null },
      { id: "chocolate4u", name: "Chocolate4U Iran Full", label: "Chocolate4U Iran Full (~15.8MB)", labelEn: "Chocolate4U Iran Full (~15.8MB)", sizeMb: 15.8, short: "Iran", regions: null },
      { id: "dustinwin", name: "DustinWin Full", label: "DustinWin Full (~15.9MB)", labelEn: "DustinWin Full (~15.9MB)", sizeMb: 15.9, short: "DustinWin", regions: null },
      { id: "runetfreedom", name: "runetfreedom Russia Full", label: "runetfreedom Russia Full (~17.3MB)", labelEn: "runetfreedom Russia Full (~17.3MB)", sizeMb: 17.3, short: "Russia", regions: null }
    ],
    geosite: [
      { id: "xtls", name: "XTLS Lite", label: "XTLS Lite (~7.4MB)", labelEn: "XTLS Lite (~7.4MB)", sizeMb: 7.4, short: "XTLS Lite", regions: null },
      { id: "loyalsoldier", name: "Loyalsoldier Full", label: "Loyalsoldier Full (~11.3MB)", labelEn: "Loyalsoldier Full (~11.3MB)", sizeMb: 11.3, short: "Loyalsoldier", regions: null },
      { id: "metacubex", name: "MetaCubeX Full", label: "MetaCubeX Full (~4.2MB)", labelEn: "MetaCubeX Full (~4.2MB)", sizeMb: 4.2, short: "MetaCubeX", regions: null },
      { id: "chocolate4u", name: "Chocolate4U Iran Full", label: "Chocolate4U Iran Full (~8.3MB)", labelEn: "Chocolate4U Iran Full (~8.3MB)", sizeMb: 8.3, short: "Iran", regions: null },
      { id: "dustinwin", name: "DustinWin Full", label: "DustinWin Full (~4.9MB · 仅中国)", labelEn: "DustinWin Full (~4.9MB · CN)", sizeMb: 4.9, short: "DustinWin", regions: ["china", "proxy_mainland_china"] },
      { id: "runetfreedom", name: "runetfreedom Russia Full", label: "runetfreedom Russia Full (~90.6MB)", labelEn: "runetfreedom Russia Full (~90.6MB)", sizeMb: 90.6, short: "Russia", regions: null, largeWarn: true }
    ]
  };
  var REGION_MANDATORY_TAGS = {
    china: { geoip: ["cn"], geosite: ["cn"] },
    proxy_mainland_china: { geoip: ["cn"], geosite: ["cn"] },
    ir: { geoip: ["ir"], geosite: ["category-ir"] },
    ru: { geoip: ["ru"], geosite: ["category-ru"] },
  };
  var XTLS_GEOIP_KNOWN = {"blacklist-ir": 1, "blacklist-ru": 1, "cloudflare": 1, "cloudfront": 1, "cn": 1, "doh": 1, "facebook": 1, "fastly": 1, "google": 1, "in-cn": 1, "in-cn@cmcc": 1, "in-cn@ctcc": 1, "in-cn@cucc": 1, "in-ir": 1, "in-ru": 1, "ir": 1, "netflix": 1, "private": 1, "ru": 1, "telegram": 1, "tor": 1, "twitter": 1};
  var DUSTINWIN_GEOSITE_TAGS = { ads: 1, ai: 1, "apple-cn": 1, appletv: 1, bilibili: 1, cn: 1, disney: 1, "fakeip-filter": 1, games: 1, "games-cn": 1, gfw: 1, "google-cn": 1, max: 1, media: 1, "microsoft-cn": 1, netflix: 1, networktest: 1, primevideo: 1, private: 1, proxy: 1, spotify: 1, tiktok: 1, "tld-proxy": 1, trackerslist: 1, youtube: 1 };
  var DUSTINWIN_ONLY_GEOSITE = { ads: 1, ai: 1, games: 1, "games-cn": 1, media: 1, proxy: 1, "tld-proxy": 1, "fakeip-filter": 1, networktest: 1, trackerslist: 1 };
  var RU_ONLY_GEOSITE = { "ru-blocked": 1, "ru-blocked-all": 1, "ru-available-only-inside": 1, "antifilter-download": 1, "antifilter-download-community": 1, refilter: 1 };
  var RU_ONLY_GEOIP = { "ru-blocked": 1, "ru-blocked-community": 1, "ru-whitelist": 1 };
  function applyGeoCatalog(cat) {
    if (!cat || typeof cat !== "object") return;
    if (cat.sources && Array.isArray(cat.sources.geoip) && Array.isArray(cat.sources.geosite)) {
      GEO_SOURCES_META = { geoip: cat.sources.geoip, geosite: cat.sources.geosite };
    }
    if (cat.region_mandatory && typeof cat.region_mandatory === "object") {
      REGION_MANDATORY_TAGS = cat.region_mandatory;
    }
    if (cat.tag_rules && typeof cat.tag_rules === "object") {
      var toMap = function (arr) { var m = {}; (arr || []).forEach(function (x) { m[x] = 1; }); return m; };
      if (Array.isArray(cat.tag_rules.xtls_geoip_known)) XTLS_GEOIP_KNOWN = toMap(cat.tag_rules.xtls_geoip_known);
      if (Array.isArray(cat.tag_rules.dustinwin_geosite_tags)) DUSTINWIN_GEOSITE_TAGS = toMap(cat.tag_rules.dustinwin_geosite_tags);
      if (Array.isArray(cat.tag_rules.dustinwin_only_geosite)) DUSTINWIN_ONLY_GEOSITE = toMap(cat.tag_rules.dustinwin_only_geosite);
      if (Array.isArray(cat.tag_rules.ru_only_geosite)) RU_ONLY_GEOSITE = toMap(cat.tag_rules.ru_only_geosite);
      if (Array.isArray(cat.tag_rules.ru_only_geoip)) RU_ONLY_GEOIP = toMap(cat.tag_rules.ru_only_geoip);
    }
  }
  function geoSourceShort(src) {
    var s = String(src || "xtls"), list = GEO_SOURCES_META.geoip;
    for (var i = 0; i < list.length; i++) if (list[i].id === s) return list[i].short;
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
    var k = kind === "geoip" ? "geoip" : "geosite";
    var list = GEO_SOURCES_META[k], meta = list[1];
    for (var i = 0; i < list.length; i++) if (list[i].id === targetSrc) { meta = list[i]; break; }
    var reg = String(activeRegion || "").trim();
    var req = REGION_MANDATORY_TAGS[reg];
    if (req && meta && Array.isArray(meta.regions) && meta.regions.indexOf(reg) < 0) {
      return { blocked: true, meta: meta, requiredTags: req[k] || [], missingTags: [] };
    }
    var missing = [], seen = {};
    (activeTags || []).forEach(function (raw) {
      var t = String(raw || "").trim().toLowerCase();
      if (!t) return;
      var base = t.indexOf("@") >= 0 ? t.split("@")[0] : t;
      var miss = false;
      if (k === "geoip") {
        if (targetSrc === "xtls" && !XTLS_GEOIP_KNOWN[base]) miss = true;
        else if (targetSrc !== "runetfreedom" && RU_ONLY_GEOIP[base]) miss = true;
      } else {
        if (targetSrc === "dustinwin") {
          if (!DUSTINWIN_GEOSITE_TAGS[base]) miss = true;
        } else {
          if (base === "gfw" && (targetSrc === "xtls" || targetSrc === "chocolate4u" || targetSrc === "runetfreedom")) miss = true;
          else if (DUSTINWIN_ONLY_GEOSITE[base]) miss = true;
          else if (targetSrc !== "runetfreedom" && RU_ONLY_GEOSITE[base]) miss = true;
          else if (targetSrc !== "chocolate4u" && base === "ir") miss = true;
        }
      }
      if (miss && !seen[t]) { seen[t] = 1; missing.push(t); }
    });
    return { blocked: false, meta: meta, requiredTags: [], missingTags: missing, largeWarn: !!(meta && meta.largeWarn) };
  }

  function nodeLabel(h, label) {
    label = String(label || "");
    var parts = /^\[([^\]]+)\]\s*(.*)$/.exec(label);
    var name = parts ? parts[2] : label;
    return h("span", { class: "xrgl-node-label" }, [
      parts ? h("span", { class: "xrgl-proto" }, parts[1]) : null,
      h("span", { class: "xrgl-node-name", attrs: { title: name } }, name)
    ]);
  }

  function option(h, id, label, value) {
    return h("option", { key: id, attrs: { value: id }, domProps: { selected: id === value } }, label);
  }

  var XRouteApp = {
    name: "XRouteGL",
    data: function () {
      return {
        loading: true,
        activeTab: "home",
        activeSubTab: "node",
        activeDnsTab: "dns",
        state: null,
        pollTimer: null,
        toastMsg: "",
        /* Dashboard */
        selMode: "proxy",
        selRegion: "china",
        selGeoIpSource: "xtls",
        selGeoSiteSource: "xtls",
        geoDraftIpSource: "xtls",
        geoDraftSiteSource: "xtls",
        geoRuleDraft: {},
        geoDirty: false,
        geoSaving: false,
        cleaningGeoTags: false,
        geoSwitchModal: null,
        busyAction: false,
        latBaidu: { txt: "-", cls: "muted" },
        latGoogle: { txt: "-", cls: "muted" },
        exitIp: { txt: "-", cls: "muted", tip: "" },
        softwareRows: [],
        updatingRes: {},
        updatingRuleSubs: false,
        /* Node toolbar */
        nodeSearch: "",
        /* Rule filter */
        ruleSearch: "",
        toastKind: "info",
        /* Forms */
        basicForm: { ipv6_support: "0", proxy_nodes: [], balancer_strategy: "disabled", balancer_probe_url: "", balancer_probe_interval: "" },
        subForm: { auto_update: "0", auto_update_time: "2", update_via_proxy: "0", urlsText: "", filter_nodes: "disabled", keywordsText: "", user_agent: "", packet_encoding: "xudp" },
        dnsForm: {
          dns_redirect: "1", direct_dns: "", proxy_dns: "https://1.1.1.1/dns-query", fallback_dns: "",
          fakedns_enabled: "0", fakedns_pool_v4: "198.18.0.0/15", fakedns_pool_v6: "fc00::/18", fakedns_pool_size: "65535", fakednsGeoText: "", fakednsDomainsText: "",
          domain_strategy: "auto", client_subnet: "", proxy_dns_ipv4_only: "0", default_strategy: "",
          proxy_protocol: "tcp_udp", proxy_router_output: "1", ipv6_support: "0",
          static_hosts_enabled: "0", staticHostsText: "", sniff_enabled: "1", sniff_route_only: "1", gomemlimit: "", auto_flush_ct: "0"
        },
        ctrlForm: { lan_proxy_mode: "disabled", listen_interfaces: [], bind_interface: "" },
        /* Lookup */
        lookupInput: "",
        lookupLines: [],
        /* Modals */
        presetModal: null,
        qrModal: null,
        subQrModal: null,
        importModal: false,
        importText: "",
        nodeModal: null,
        ruleModal: null,
        subEditModal: null,
        subPreviewModal: null,
        ruleSubDraft: [],
        ruleSubDeletedIds: [],
        ruleSubDirty: false,
        geoTagFilter: { geoip: "", geosite: "" },
        lanModal: null,
        /* Logs */
        logSource: "xray-c",
        logLevel: "warn",
        logText: "",
        unmatchedCat: "fallback",
        unmatchedCounts: { fallback: 0, proxy: 0, direct: 0, all: 0 },
        unmatchedItems: [],
        unmatchedFallback: "",
        unmatchedBusy: {},
        logQuery: "",
        logQuickFilter: "all",
        logAutoScroll: true
      };
    },
    computed: {
      isZh: function () {
        var lang = (this.$i18n && this.$i18n.locale) || (typeof navigator !== "undefined" && navigator.language) || "en";
        return /^zh/i.test(String(lang));
      },
      subTabs: function () {
        var urls = (this.state && this.state.subscription && this.state.subscription.subscription_url) || [];
        return urls.map(function (u) {
          var clean = u.replace(/#.*$/, ""), title = clean;
          try { var pu = new URL(u); title = pu.hash ? decodeURIComponent(pu.hash.slice(1)) : pu.hostname; } catch (e) {}
          return { hash: calcMd5(clean), title: title, url: u };
        });
      },
      nodeMap: function () {
        var m = {}, list = (this.state && this.state.nodes) || [];
        list.forEach(function (n) { m[n.id] = (n.subscription_missing === "1" ? "[\u8ba2\u9605\u5df2\u79fb\u9664] " : "") + "[" + (n.type || "node") + "] " + (n.label || n.id); });
        return m;
      },
      allTabNodes: function () {
        var self = this, list = (this.state && this.state.nodes) || [], subH = {};
        this.subTabs.forEach(function (t) { subH[t.hash] = true; });
        return list.filter(function (n) {
          if (self.activeSubTab === "node") return !n.grouphash || !subH[n.grouphash];
          if (self.activeSubTab.indexOf("sub_") === 0) return n.grouphash === self.activeSubTab.slice(4);
          return false;
        });
      },
      visibleNodes: function () {
        var q = (this.nodeSearch || "").trim().toLowerCase();
        return !q ? this.allTabNodes.slice() : this.allTabNodes.filter(function (n) {
          return (n.label + " " + n.address + " " + n.type).toLowerCase().indexOf(q) >= 0;
        });
      }
    },
    mounted: function () {
      var self = this;
      this._updateSoftware = softwareUpdates(function (method, p) {
        return self.callRpc(method, p, { timeout: 20000 }).then(function (r) {
          return r && r.result && typeof r.result === "object" ? r.result : r;
        });
      },
        function (rows) { self.softwareRows = rows; },
        function (msg, err) { self.toast(msg, err ? "err" : "ok"); },
        function () { return !self._isDestroyed; }, this.isZh);
      this.loadAll().then(function () {
        self.refreshHomeLatency();
        if (self.subTabs.length) self.activeSubTab = "sub_" + self.subTabs[0].hash;
        if (self.state && self.state.runtime && self.state.runtime.running) self.refreshExitIp();
      });
      this.pollTimer = setInterval(function () {
        if (self.activeTab === "home") self.pollStatus();
        else if (self.activeTab === "logs") self.loadLogs();
      }, 5000);
      this._onKeyDown = function (e) {
        if (e.key === "Escape") {
          if (self.qrModal) self.qrModal = null;
          else if (self.subQrModal) self.subQrModal = null;
          else if (self.importModal) self.importModal = false;
          else if (self.nodeModal) self.nodeModal = null;
          else if (self.ruleModal) self.ruleModal = null;
          else if (self.subEditModal) self.subEditModal = null;
          else if (self.subPreviewModal) self.subPreviewModal = null;
          else if (self.geoSwitchModal) self.geoSwitchModal = null;
          else if (self.lanModal) self.lanModal = null;
          else if (self.presetModal && !self.presetModal.busy) self.presetModal = null;
        }
      };
      if (typeof window !== "undefined") window.addEventListener("keydown", this._onKeyDown);
    },
    beforeDestroy: function () {
      clearTimeout(this.latBaiduTimer);
      clearTimeout(this.latGoogleTimer);
      if (this.pollTimer) clearInterval(this.pollTimer);
      if (this._reloadTimer) clearTimeout(this._reloadTimer);
      if (this._onKeyDown && typeof window !== "undefined") window.removeEventListener("keydown", this._onKeyDown);
    },
    methods: {
      t: function (zh, en) { return this.isZh ? zh : en; },
      ruleLbl: function (lbl) { return this.isZh ? (RULE_ZH[lbl] || lbl) : lbl; },
      applyModeHint: function (mode) {
        if (mode === "hot") return this.t("（免重启热更）", " (hot-applied)");
        if (mode === "fast") return this.t("（极速重载 Xray，不断 DNS）", " (fast Xray reload)");
        if (mode === "full") return this.t("（完整重载中）", " (full reload)");
        if (mode === "noop") return this.t("（配置无变化）", " (no change)");
        return "";
      },
      scheduleReload: function (delay) {
        var self = this;
        if (this._reloadTimer) clearTimeout(this._reloadTimer);
        this._reloadTimer = setTimeout(function () {
          self._reloadTimer = null;
          if (!self._isDestroyed) self.loadAll();
        }, delay || 1000);
      },
      toast: function (msg, kind) {
        var self = this;
        var autoErr = /失败|错误|failed|error|required|invalid/i.test(String(msg || ""));
        this.toastKind = kind || (autoErr ? "err" : "ok");
        this.toastMsg = msg;
        setTimeout(function () { if (self.toastMsg === msg) self.toastMsg = ""; }, 2800);
      },
      callRpc: function (method, params, opts) {
        var fn = this.$rpcRequest || (typeof window !== "undefined" && window.$rpcRequest);
        if (fn) return fn.call(this, "call", ["sid", "xroute", method, params || {}], opts || { timeout: 30000 });
        var m = document.cookie.match(/(?:^|;\s*)Admin-Token=([^;]+)/);
        var sid = m ? decodeURIComponent(m[1]) : "";
        return fetch("/rpc", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: Date.now(), method: "call", params: [sid, "xroute", method, params || {}] })
        }).then(function (r) { return r.json(); }).then(function (j) {
          if (j && j.error) return Promise.reject(new Error(j.error.message || "RPC error"));
          return (j && j.result !== undefined) ? j.result : j;
        });
      },
      loadAll: function () {
        var self = this;
        this.loading = true;
        var seq = this._loadSeq = (this._loadSeq || 0) + 1;
        return this.callRpc("get_all").then(function (res) {
          if (seq !== self._loadSeq) return;
          self.state = res;
          if (res && res.geodata_tags && res.geodata_tags.catalog) applyGeoCatalog(res.geodata_tags.catalog);
          self.selMode = (res.mode && res.mode.effective_mode) || "proxy";
          var rp = (res.config && res.config.routing_preset) || "china";
          self.selRegion = REGIONS.some(function (x) { return x[0] === rp; }) ? rp : "china";
          var fbSrc = (res.config && res.config.geodata_source) || "xtls";
          self.selGeoIpSource = (res.config && res.config.geoip_source) || fbSrc;
          self.selGeoSiteSource = (res.config && res.config.geosite_source) || fbSrc;
          if (!self.geoDirty) {
            self.geoRevision = (res.rule_subs_data || {}).geo_revision;
            self.geoDraftIpSource = self.selGeoIpSource;
            self.geoDraftSiteSource = self.selGeoSiteSource;
            var gMap = {}, gIds = { rule_xray_ads: 1, rule_xray_proxy_dom: 1, rule_xray_direct_dom: 1, rule_nft_proxy_ip: 1, rule_nft_direct_ip: 1 };
            (res.rules || []).forEach(function (r) { if (gIds[r.id]) gMap[r.id] = r.enabled === "1" ? "1" : "0"; });
            self.geoRuleDraft = gMap;
            self.geoDirty = false;
          }
          self.logLevel = (res.config && res.config.log_level) || "warn";
          self.basicForm = {
            ipv6_support: (res.config && res.config.ipv6_support) || "0",
            proxy_nodes: (res.config && res.config.proxy_nodes) ? res.config.proxy_nodes.slice() : [],
            balancer_strategy: (res.config && res.config.balancer_strategy) || "disabled",
            balancer_probe_url: (res.config && res.config.balancer_probe_url) || "",
            balancer_probe_interval: (res.config && res.config.balancer_probe_interval) || ""
          };
          self.subForm = {
            auto_update: (res.subscription && res.subscription.auto_update) || "0",
            auto_update_time: (res.subscription && res.subscription.auto_update_time) || "2",
            update_via_proxy: (res.subscription && res.subscription.update_via_proxy) || "0",
            urlsText: ((res.subscription && res.subscription.subscription_url) || []).join("\n"),
            filter_nodes: (res.subscription && res.subscription.filter_nodes) || "disabled",
            keywordsText: ((res.subscription && res.subscription.filter_keywords) || []).join("\n"),
            user_agent: (res.subscription && res.subscription.user_agent) || "",
            packet_encoding: (res.subscription && res.subscription.packet_encoding) || "xudp"
          };
          var d = res.dns || {}, c = res.config || {};
          var fkAll = d.fakedns_domains || [];
          var fkGeo = fkAll.filter(function (x) { return String(x).indexOf("geosite:") === 0; }).map(function (x) { return String(x).slice(8); });
          var fkDom = fkAll.filter(function (x) { return String(x).indexOf("geosite:") !== 0; });
          self.dnsForm = {
            dns_redirect: d.dns_redirect || "1",
            direct_dns: d.direct_dns || "",
            proxy_dns: d.proxy_dns || "https://1.1.1.1/dns-query",
            fallback_dns: d.fallback_dns || "",
            fakedns_enabled: d.fakedns_enabled || "0",
            fakedns_pool_v4: d.fakedns_pool_v4 || "198.18.0.0/15",
            fakedns_pool_v6: d.fakedns_pool_v6 || "fc00::/18",
            fakedns_pool_size: d.fakedns_pool_size || "65535",
            fakednsGeoText: fkGeo.join(","),
            fakednsDomainsText: fkDom.join("\n"),
            domain_strategy: d.domain_strategy || "auto",
            client_subnet: d.client_subnet || "",
            proxy_dns_ipv4_only: d.proxy_dns_ipv4_only || "0",
            default_strategy: d.default_strategy || "",
            proxy_protocol: c.proxy_protocol || "tcp_udp",
            proxy_router_output: c.proxy_router_output || "1",
            ipv6_support: c.ipv6_support || "0",
            static_hosts_enabled: d.static_hosts_enabled || "0",
            staticHostsText: (d.static_hosts || []).join("\n"),
            sniff_enabled: c.sniff_enabled || "1",
            sniff_route_only: c.sniff_route_only || "1",
            gomemlimit: c.gomemlimit || "",
            auto_flush_ct: c.auto_flush_ct || "0"
          };
          self.ctrlForm = {
            lan_proxy_mode: (res.control && res.control.lan_proxy_mode) || "disabled",
            listen_interfaces: (res.control && res.control.listen_interfaces) ? res.control.listen_interfaces.slice() : [],
            bind_interface: (res.control && res.control.bind_interface) || ""
          };
          if (!self.ruleSubDirty) {
            self.subRevision = (res.rule_subs_data || {}).revision;
            var rsItems = (res.rule_subs_data && Array.isArray(res.rule_subs_data.items)) ? res.rule_subs_data.items : [];
            self.ruleSubDraft = rsItems.map(function (it) {
              return {
                id: it.id || "",
                label: it.label || it.id || "",
                enabled: it.enabled === "1" ? "1" : "0",
                policy: String(it.policy || "proxy"),
                url: Array.isArray(it.url) ? it.url.slice() : []
              };
            });
            self.ruleSubDeletedIds = [];
            self.ruleSubDirty = false;
          }
          self.loading = false;
        }).catch(function (err) {
          self.loading = false;
          self.toast("RPC Error: " + String(err && err.message || err));
        });
      },
      pollStatus: function () {
        var self = this;
        if (this._pollingStatus) return;
        this._pollingStatus = true;
        this.callRpc("get_status").then(function (res) {
          if (self.state && res) {
            self.state.runtime = res.runtime || self.state.runtime;
            self.state.mode = res.mode || self.state.mode;
            self.state.geoip = res.geoip || self.state.geoip;
            self.state.geosite = res.geosite || self.state.geosite;
          }
        }).catch(function () {}).finally(function () { self._pollingStatus = false; });
      },
      doService: function (action) {
        var self = this;
        this.busyAction = true;
        this.callRpc("service_action", { action: action }).then(function (res) {
          if (res && (res.ok === false || res.result === false)) {
            self.busyAction = false;
            self.toast(res.error || self.t("操作失败", "Action failed"));
            return;
          }
          self.toast(self.t("已发送服务指令：" + action, "Service action: " + action));
          setTimeout(function () { self.busyAction = false; if (!self._isDestroyed) self.loadAll(); }, 1800);
        }).catch(function () { self.busyAction = false; self.toast(self.t("请求失败", "Request failed")); });
      },
      doSwitchMode: function () {
        var self = this;
        this.callRpc("set_mode", { mode: this.selMode }).then(function (res) {
          if (res && (res.result === false || res.ok === false)) self.toast(res.error || "Failed");
          else { self.toast(self.t("运行模式已切换", "Mode switched")); self.scheduleReload(1000); }
        }).catch(function () { self.toast(self.t("切换失败", "Switch failed")); });
      },
      openPresetConfirm: function () {
        var lbl = this.selRegion;
        REGIONS.forEach(function (r) { if (r[0] === lbl) lbl = r[1]; });
        var curNode = (this.state && this.state.config && this.state.config.main_node) || "-";
        this.presetModal = { key: this.selRegion, title: lbl, node: curNode, busy: false };
      },
      doApplyPreset: function (reload) {
        var self = this, pm = this.presetModal;
        if (!pm) return;
        pm.busy = true;
        this.callRpc("preset_apply", { preset: pm.key, node: pm.node || "-", reload: reload ? "1" : "0" }).then(function (res) {
          self.presetModal = null;
          if (res && (res.result === false || res.ok === false)) self.toast(res.error || "Failed");
          else { self.toast(self.t("地区预设已加载", "Region preset applied")); self.scheduleReload(1000); }
        }).catch(function () { if (self.presetModal) self.presetModal.busy = false; self.toast(self.t("应用失败", "Apply failed")); });
      },
      doSaveBasic: function () {
        var self = this;
        this.callRpc("save_basic", this.basicForm).then(function (res) {
          if (res && res.ok === false) { self.toast(res.error || self.t("保存失败", "Save failed")); return; }
          self.toast(self.t("基础选项已保存并重载", "Options saved and reloading"));
          self.scheduleReload(1000);
        }).catch(function () { self.toast(self.t("保存失败", "Save failed")); });
      },
      doUpdateRes: function (rtype, srcOverride) {
        var self = this;
        if (this.updatingRes[rtype]) return;
        this.$set(this.updatingRes, rtype, true);
        var finishRes = function (info) {
          self.$set(self.updatingRes, rtype, false);
          if (info && info.auto_region) self.toast(self.t("GeoData 已就绪，已自动切换至地区：" + info.auto_region, "GeoData ready, switched to: " + info.auto_region));
          else if (info && info.update_state === "done") self.toast(rtype.toUpperCase() + " " + self.t("更新成功", "updated"));
          else if (info && info.update_state === "uptodate") self.toast(rtype.toUpperCase() + " " + self.t("已是最新", "already up to date"));
          else self.toast(rtype.toUpperCase() + " " + self.t("更新失败，请查看日志", "update failed, check logs"));
          self.loadAll().then(function () {
            var unsup = (self.state && self.state.geodata_tags && Array.isArray(self.state.geodata_tags.unsupported)) ? self.state.geodata_tags.unsupported : [];
            if (unsup.length > 0 && info && (info.update_state === "done" || info.update_state === "uptodate")) {
              setTimeout(function () {
                self.toast(self.t("注意：当前 GeoData 不支持 " + unsup.length + " 个已启用标签，请检查页面警告", "Warning: " + unsup.length + " active tag(s) unsupported by current GeoData"), "err");
              }, 1600);
            }
          });
        };
        var pollRes = function (tries) {
          if (self._isDestroyed) return;
          if (tries > 90) {
            self.$set(self.updatingRes, rtype, false);
            self.toast(rtype.toUpperCase() + " " + self.t("后台更新超时", "update timed out"));
            return;
          }
          setTimeout(function () {
            if (self._isDestroyed) return;
            self.callRpc("get_status").then(function (st) {
              var info = st && st[rtype];
              if (self.state && st) {
                if (st.geoip) self.state.geoip = st.geoip;
                if (st.geosite) self.state.geosite = st.geosite;
              }
              if (info && info.update_state && info.update_state !== "running") {
                finishRes(info);
              } else {
                pollRes(tries + 1);
              }
            }).catch(function () { pollRes(tries + 1); });
          }, 1500);
        };
        var defSrc = (rtype === "geoip") ? this.selGeoIpSource : this.selGeoSiteSource;
        this.callRpc("res_update", { type: rtype, lang: (navigator && navigator.language) || "", source: srcOverride || defSrc }, { timeout: 10000 }).then(function (res) {
          if (res && res.async) {
            if (res.status === 2) self.toast(rtype.toUpperCase() + " " + self.t("已在后台更新中...", "update already running..."));
            else self.toast(self.t("正在后台更新 " + rtype.toUpperCase() + "（不影响使用）...", "Updating " + rtype.toUpperCase() + " in background..."));
            pollRes(0);
          } else {
            self.$set(self.updatingRes, rtype, false);
            if (res && res.auto_region) self.toast(self.t("GeoData 已就绪，已自动切换至地区：" + res.auto_region, "GeoData ready, switched to: " + res.auto_region));
            else if (res && (res.status === 0 || res.status === 3)) self.toast(rtype.toUpperCase() + " " + self.t("已是最新", "updated"));
            else self.toast(rtype.toUpperCase() + " " + self.t("更新失败", "update failed"));
            self.loadAll();
          }
        }).catch(function () {
          self.$set(self.updatingRes, rtype, false);
          self.toast(rtype.toUpperCase() + " " + self.t("更新请求失败", "update request failed"));
        });
      },
      collectActiveGeoTags: function (kind) {
        var self = this, set = {}, rules = (this.state && this.state.rules) || [];
        rules.forEach(function (r) {
          var en = (self.geoRuleDraft && self.geoRuleDraft[r.id] !== undefined) ? self.geoRuleDraft[r.id] : r.enabled;
          if (en !== "1") return;
          if (kind === "geoip") {
            (r.geoip || []).forEach(function (t) { set[t] = 1; });
            if (r.dns_fallback === "1") (r.dns_expected_geoip || []).forEach(function (t) { set[String(t).replace(/^geoip:/i, "")] = 1; });
          } else {
            (r.geosite || []).forEach(function (t) { set[t] = 1; });
            (r.domains || []).forEach(function (d) {
              if (String(d).toLowerCase().indexOf("geosite:") === 0) set[String(d).slice(8)] = 1;
            });
          }
        });
        if (kind === "geosite" && this.state && this.state.dns && this.state.dns.fakedns_enabled === "1") {
          (this.state.dns.fakedns_domains || []).forEach(function (d) {
            if (String(d).toLowerCase().indexOf("geosite:") === 0) set[String(d).slice(8)] = 1;
          });
        }
        return Object.keys(set);
      },
      onGeoSourceSelectChange: function (kind, nextSrc) {
        var curRegion = (this.state && this.state.config && this.state.config.routing_preset) || "";
        var regLbl = curRegion;
        REGIONS.forEach(function (r) { if (r[0] === curRegion) regLbl = r[1]; });
        var ev = evaluateGeoSourceSwitch(kind, nextSrc, curRegion, this.collectActiveGeoTags(kind));
        if (ev.blocked) {
          this.geoSwitchModal = {
            blocked: true,
            kind: kind,
            nextSrc: nextSrc,
            regionName: regLbl || this.t("当前地区", "Current Region"),
            meta: ev.meta,
            requiredTags: ev.requiredTags || [],
            missingTags: [],
            largeWarn: false,
            summaryText: ""
          };
          return;
        }
        if (kind === "geoip") this.geoDraftIpSource = nextSrc;
        else this.geoDraftSiteSource = nextSrc;
        this.geoDirty = true;
      },
      commitGeoSection: function () {
        if (this.geoSaving || this.updatingRes.geoip || this.updatingRes.geosite) return;
        var ipChanged = this.geoDraftIpSource !== this.selGeoIpSource;
        var gsChanged = this.geoDraftSiteSource !== this.selGeoSiteSource;
        var curRegion = (this.state && this.state.config && this.state.config.routing_preset) || "";
        var warnTags = [], largeWarn = false, summaryParts = [];
        if (ipChanged) {
          var evIp = evaluateGeoSourceSwitch("geoip", this.geoDraftIpSource, curRegion, this.collectActiveGeoTags("geoip"));
          summaryParts.push("GeoIP → " + (evIp.meta ? evIp.meta.name : this.geoDraftIpSource) + " (~" + (evIp.meta ? evIp.meta.sizeMb : "?") + " MB)");
          (evIp.missingTags || []).forEach(function (t) { warnTags.push("geoip:" + t); });
        }
        if (gsChanged) {
          var evGs = evaluateGeoSourceSwitch("geosite", this.geoDraftSiteSource, curRegion, this.collectActiveGeoTags("geosite"));
          summaryParts.push("GeoSite → " + (evGs.meta ? evGs.meta.name : this.geoDraftSiteSource) + " (~" + (evGs.meta ? evGs.meta.sizeMb : "?") + " MB)");
          if (evGs.largeWarn) largeWarn = true;
          (evGs.missingTags || []).forEach(function (t) { warnTags.push("geosite:" + t); });
        }
        if (warnTags.length || largeWarn) {
          this.geoSwitchModal = {
            blocked: false,
            kind: ipChanged && gsChanged ? "geodata" : (ipChanged ? "geoip" : "geosite"),
            nextSrc: "",
            regionName: "",
            meta: null,
            requiredTags: [],
            missingTags: warnTags,
            largeWarn: largeWarn,
            summaryText: summaryParts.join("；")
          };
          return;
        }
        this.applyGeoSection();
      },
      applyGeoSection: function () {
        var self = this;
        var ipChanged = this.geoDraftIpSource !== this.selGeoIpSource;
        var gsChanged = this.geoDraftSiteSource !== this.selGeoSiteSource;
        this.geoSwitchModal = null;
        this.geoSaving = true;
        this.callRpc("save_geodata", {
          revision: this.geoRevision,
          geoip_source: this.geoDraftIpSource,
          geosite_source: this.geoDraftSiteSource,
          rules: this.geoRuleDraft,
          skip_reload: (ipChanged || gsChanged) ? "1" : "0"
        }).then(function (r) {
          self.geoSaving = false;
          if (r && r.ok === false) {
            self.toast(r.error || self.t("保存失败", "Save failed"), "err");
            return;
          }
          self.geoRevision = r && r.revision;
          self.selGeoIpSource = self.geoDraftIpSource;
          self.selGeoSiteSource = self.geoDraftSiteSource;
          self.geoDirty = false;
          if (ipChanged || gsChanged) {
            if (ipChanged) self.doUpdateRes("geoip", self.selGeoIpSource);
            if (gsChanged) self.doUpdateRes("geosite", self.selGeoSiteSource);
          } else {
            self.toast(self.t("GeoData 分流设置已保存", "GeoData settings saved") + self.applyModeHint(r && r.apply_mode));
            self.loadAll();
          }
        }).catch(function () {
          self.geoSaving = false;
          self.toast(self.t("保存 GeoData 设置失败", "Failed to save GeoData settings"), "err");
        });
      },
      doCleanUnsupportedGeoTags: function () {
        var self = this;
        if (this.cleaningGeoTags) return;
        this.cleaningGeoTags = true;
        this.callRpc("clean_unsupported_geotags", {}).then(function (r) {
          self.cleaningGeoTags = false;
          if (r && r.ok) {
            self.toast(self.t("已清理 " + (r.removed || 0) + " 个失效标签", "Removed " + (r.removed || 0) + " unsupported tag(s)") + self.applyModeHint(r.apply_mode));
            self.loadAll();
          } else {
            self.toast((r && r.error) || self.t("清理失效标签失败", "Failed to clean unsupported tags"), "err");
          }
        }).catch(function () {
          self.cleaningGeoTags = false;
          self.toast(self.t("清理失效标签失败", "Failed to clean unsupported tags"), "err");
        });
      },
      doSaveRuleSubs: function (fetchAll) {
        var self = this;
        if (this.updatingRuleSubs) return;
        this.updatingRuleSubs = true;
        this.toast(fetchAll
          ? self.t("正在拉取并编译订阅规则（GeoData + NFT）...", "Fetching & compiling subscription rules...")
          : self.t("正在保存并编译订阅规则（GeoData + NFT）...", "Saving & compiling subscription rules..."));
        this.callRpc("save_rule_subs", {
          revision: this.subRevision,
          items: this.ruleSubDraft,
          delete_ids: this.ruleSubDeletedIds,
          fetch_all: fetchAll ? "1" : "0"
        }, { timeout: 65000 }).then(function (r) {
          if (r && r.ok) {
            var c = r.compiled || {};
            var domCnt = (c.geosite && c.geosite.total) || 0;
            var ipCnt = (c.nft && c.nft.total) || 0;
            self.toast(self.t("已编译 " + domCnt + " 域名 (GeoData) · " + ipCnt + " IP (NFT)", "Compiled " + domCnt + " dom (GeoData) · " + ipCnt + " ip (NFT)") + self.applyModeHint(r.apply_mode));
          } else {
            self.toast((r && r.error) || self.t("订阅更新失败，请检查日志", "Subscription update failed. Check the log."), "err");
          }
          if (r && (r.saved || r.ok)) self.ruleSubDirty = false;
          self.loadAll();
        }).catch(function () {
          self.toast(self.t("保存/编译订阅规则失败，请查看日志", "Failed to compile rule subscriptions"), "err");
        }).finally(function () {
          self.updatingRuleSubs = false;
        });
      },
      openSubPreview: function (sub) {
        var self = this;
        if (!sub || !sub.id) return;
        this.subPreviewModal = { id: sub.id, label: sub.label || sub.id, policy: sub.policy || "proxy", loading: true, fetching: false, tab: "domains", query: "", limit: 200, data: null };
        this.callRpc("rule_sub_preview", { id: sub.id }, { timeout: 15000 }).then(function (r) {
          if (!self.subPreviewModal || self.subPreviewModal.id !== sub.id) return;
          self.subPreviewModal.loading = false;
          var pd = (r && r.ok) ? r : { ok: false, cached: false, domains_list: [], ips_list: [] };
          self.subPreviewModal.data = pd;
          if (pd.cached && !(pd.domains_list && pd.domains_list.length) && (pd.ips_list && pd.ips_list.length)) {
            self.subPreviewModal.tab = "ips";
          }
        }).catch(function () {
          if (!self.subPreviewModal || self.subPreviewModal.id !== sub.id) return;
          self.subPreviewModal.loading = false;
          self.subPreviewModal.data = { ok: false, cached: false, domains_list: [], ips_list: [] };
        });
      },
      fetchSubPreview: function () {
        var self = this, pm = this.subPreviewModal;
        if (!pm || !pm.id || pm.fetching) return;
        pm.fetching = true;
        this.toast(self.t("正在拉取并自动转换订阅规则...", "Fetching & converting rule subscription..."));
        this.callRpc("update_rule_subs", { id: pm.id, compile_only: "0" }, { timeout: 65000 }).then(function (r) {
          if (r && r.ok) {
            self.toast(self.t("已自动转换 " + (r.domains || 0) + " 域名 / " + (r.ips || 0) + " IP", "Converted " + (r.domains || 0) + " dom / " + (r.ips || 0) + " ip"));
          } else {
            self.toast(self.t("拉取订阅规则失败，请查看日志", "Failed to fetch rule subscription"), "err");
          }
          self.loadAll();
          self.openSubPreview({ id: pm.id, label: pm.label, policy: pm.policy });
        }).catch(function () {
          self.toast(self.t("拉取订阅规则失败，请查看日志", "Failed to fetch rule subscription"), "err");
          if (self.subPreviewModal) self.subPreviewModal.fetching = false;
        });
      },
      openSubEdit: function (sub) {
        if (sub) {
          this.subEditModal = {
            isNew: false,
            _ref: sub,
            id: sub.id || "",
            label: sub.label || "",
            enabled: sub.enabled === "1" ? "1" : "0",
            policy: String(sub.policy || "proxy"),
            url: (sub.url && sub.url[0]) ? sub.url[0] : ""
          };
        } else {
          this.subEditModal = {
            isNew: true,
            _ref: null,
            id: "",
            label: "",
            enabled: "1",
            policy: "proxy",
            url: ""
          };
        }
      },
      doSaveSubEdit: function () {
        var em = this.subEditModal;
        if (!em) return;
        var u = String(em.url || "").trim();
        if (!u) {
          this.toast(this.t("请填写规则订阅链接", "Please enter a rule subscription URL"), "err");
          return;
        }
        if (!em.policy) {
          this.toast(this.t("选择代理节点", "Select proxy node"), "err");
          return;
        }
        var lbl = (em.label || "").trim() || this.t("自定义订阅规则", "Custom Subscription");
        if (em.isNew) {
          this.ruleSubDraft.push({ id: "", label: lbl, enabled: em.enabled, policy: em.policy, url: [u] });
        } else if (em._ref) {
          em._ref.label = lbl;
          em._ref.enabled = em.enabled;
          em._ref.policy = em.policy;
          em._ref.url = [u];
        }
        this.subEditModal = null;
        this.ruleSubDirty = true;
        this.toast(this.t("已暂存修改，点击「保存并应用」编译生效", "Staged change; click 'Save & Apply' to compile"));
      },
      doMoveRule: function (id, direction) {
        var self = this;
        this.callRpc("move_rule", { id: id, direction: direction }).then(function (r) {
          if (r && r.ok === false) {
            self.toast(r.error || self.t("排序失败", "Reorder failed"), "err");
            return;
          }
          if (r && r.apply_mode !== "noop")
            self.toast(self.t("规则优先级已更新", "Rule order updated") + self.applyModeHint(r && r.apply_mode));
          self.loadAll();
        }).catch(function () {
          self.toast(self.t("排序失败", "Reorder failed"), "err");
        });
      },
      refreshExitIp: function () {
        var self = this;
        this.exitIp = { txt: "...", cls: "muted", tip: "" };
        return this.callRpc("egress_ip").then(function (r) {
          if (r && r.ok && r.ip) {
            var loc = [r.cc, r.country].filter(Boolean).join(" ");
            self.exitIp = { txt: loc ? (r.ip + " · " + loc) : r.ip, cls: "ok", tip: r.isp || "" };
          } else {
            self.exitIp = { txt: self.t("获取失败", "N/A"), cls: "err", tip: "" };
          }
        }).catch(function () { self.exitIp = { txt: self.t("获取失败", "N/A"), cls: "err", tip: "" }; });
      },
      refreshHomeLatency: function () {
        this.testSingleLatency("baidu");
        this.testSingleLatency("google");
      },
      testSingleLatency: function (site) {
        var self = this, key = site === "baidu" ? "latBaidu" : "latGoogle";
        var request = (this["_" + key] || 0) + 1;
        this["_" + key] = request;
        clearTimeout(this[key + "Timer"]);
        this[key] = { txt: "...", cls: "muted" };
        return this.callRpc("latency_check", { site: site, request: String(Date.now()) }).catch(function () { return null; }).then(function (r) {
          if (self._isDestroyed || self["_" + key] !== request) return;
          self[key] = r && r.ok ? { txt: r.ms + " ms", cls: r.ms < 250 ? "ok" : (r.ms < 600 ? "warn" : "err") }
            : { txt: self.t("超时", "timeout"), cls: "err" };
          self[key + "Timer"] = setTimeout(function () { self[key] = { txt: "-", cls: "muted" }; }, 30000);
        });
      },
      doActivateNode: function (id) {
        var self = this;
        this.callRpc("set_main_node", { node: id }).then(function (r) {
          if (r && (r.result === false || r.ok === false)) {
            self.toast(r.error || self.t("切换主节点失败", "Failed to switch active node"));
            return;
          }
          self.toast(r && r.apply_mode === "stopped" ? self.t("节点已保存，服务保持停止", "Node saved. Service remains stopped.") : r && r.hot ? self.t("已热切换主代理节点（无重启）", "Hot-switched active node (no restart)") : self.t("已切换主代理节点并重载", "Active node switched and reloading"));
          self.scheduleReload(r && r.hot ? 300 : 1000);
        }).catch(function () { self.toast(self.t("切换主节点失败", "Failed to switch active node")); });
      },
      openQr: function (title, link) {
        this.qrModal = { title: title, link: link, svg: renderQrSvg(link, 230) };
      },
      openAllSubQrs: function () {
        if (!this.subTabs.length) return;
        if (this.subTabs.length === 1) { this.openQr(this.subTabs[0].title, this.subTabs[0].url); return; }
        this.subQrModal = this.subTabs.map(function (t) { return { title: t.title, url: t.url, svg: renderQrSvg(t.url, 180) }; });
      },
      copyText: function (txt) {
        var ta = document.createElement("textarea");
        ta.value = txt; ta.style.position = "fixed"; ta.style.opacity = "0";
        document.body.appendChild(ta); ta.select();
        try { document.execCommand("copy"); this.toast(this.t("已复制链接", "Link copied")); } catch (e) {}
        document.body.removeChild(ta);
      },
      openNodeModal: function (n) {
        var base = {
          id: "", label: "", type: "vless", address: "", port: "443", uuid: "", password: "", username: "",
          shadowsocks_encrypt_method: "aes-256-gcm", vmess_encrypt: "auto", vless_flow: "", packet_encoding: "xudp",
          transport: "", ws_host: "", ws_path: "", websocket_early_data: "", grpc_servicename: "", httpupgrade_host: "", http_path: "",
          xhttp_mode: "auto", xhttp_host: "", xhttp_path: "", xhttp_extra: "",
          tls: "1", tls_sni: "", tls_utls: "chrome", tls_alpn_text: "", tls_cert_sha256: "", tls_verify_name: "",
          tls_reality: "0", tls_reality_public_key: "", tls_reality_short_id: "",
          hysteria_obfs_type: "", hysteria_obfs_password: "", hysteria_hopping_text: "", hysteria_hop_interval: "", hysteria_down_mbps: "", hysteria_up_mbps: "",
          wireguard_local_text: "", wireguard_private_key: "", wireguard_peer_public_key: "", wireguard_pre_shared_key: "", wireguard_reserved_text: "", wireguard_mtu: "1420", wireguard_persistent_keepalive_interval: "",
          multiplex: "0", multiplex_max_streams: "8", udp_over_tcp: "0", udp_over_tcp_version: "2", tcp_fast_open: "0", tcp_multi_path: "0",
          dialer_proxy: "", chain_exit_node: "", tls_fragment: "0", tls_fragment_packets: "tlshello", tls_fragment_length: "100-200", tls_fragment_interval: "10-20",
          _showPwd: false
        };
        if (n) {
          Object.keys(base).forEach(function (k) { if (n[k] !== undefined) base[k] = n[k]; });
          base.tls_alpn_text = (n.tls_alpn || []).join(",");
          base.hysteria_hopping_text = (n.hysteria_hopping_port || []).join(",");
          base.wireguard_local_text = (n.wireguard_local_address || []).join(",");
          base.wireguard_reserved_text = (n.wireguard_reserved || []).join(",");
        }
        this.nodeModal = base;
      },
      doSaveNode: function () {
        var self = this, nm = Object.assign({}, this.nodeModal);
        delete nm._showPwd;
        if (nm.type === "chain") {
          if (!nm.dialer_proxy || !nm.chain_exit_node) { this.toast(this.t("请选择前置入口节点和落地出口节点", "Select both entry and exit nodes")); return; }
          if (nm.dialer_proxy === nm.chain_exit_node) { this.toast(this.t("前置节点和出口节点不能相同", "Entry and exit nodes must be different")); return; }
          nm.address = ""; nm.port = ""; nm.tls = "0"; nm.tls_fragment = "0";
        } else {
          if (!nm.address || !nm.port) { this.toast(this.t("请填写地址和端口", "Address and port required")); return; }
          nm.chain_exit_node = "";
        }
        nm.tls_alpn = (nm.tls_alpn_text || "").split(",").map(function (s) { return s.trim(); }).filter(Boolean);
        nm.hysteria_hopping_port = (nm.hysteria_hopping_text || "").split(",").map(function (s) { return s.trim(); }).filter(Boolean);
        nm.wireguard_local_address = (nm.wireguard_local_text || "").split(",").map(function (s) { return s.trim(); }).filter(Boolean);
        nm.wireguard_reserved = (nm.wireguard_reserved_text || "").split(",").map(function (s) { return s.trim(); }).filter(Boolean);
        if (nm.type === "socks" || nm.type === "shadowsocks" || nm.type === "wireguard") nm.tls = "0";
        if (nm.type === "hysteria2") nm.tls = "1";
        if (nm.dialer_proxy) nm.tls_fragment = "0";
        this.callRpc("save_node", nm).then(function (r) {
          if (r && r.ok === false) { self.toast(r.error || self.t("保存失败", "Save failed")); return; }
          self.nodeModal = null;
          self.toast(r && r.hot ? self.t("节点已热更新（无重启）", "Node hot-updated (no restart)") : self.t("节点已保存", "Node saved"));
          self.loadAll();
        }).catch(function () { self.toast(self.t("保存失败", "Save failed")); });
      },
      doImportLinks: function () {
        var self = this;
        var lines = (this.importText || "").split(/\r?\n/).map(function (s) { return s.trim(); }).filter(Boolean);
        var parsed = [];
        lines.forEach(function (l) {
          var cfg = parseShareLink(l);
          if (cfg) { cfg.id = calcMd5(l); parsed.push(cfg); }
        });
        if (!parsed.length) { this.toast(self.t("未识别到有效分享链接", "No valid share links found")); return; }
        this.callRpc("import_links", { nodes: parsed }).then(function (r) {
          if (r && r.ok === false) { self.toast(r.error || self.t("导入失败", "Import failed")); return; }
          self.importModal = false; self.importText = "";
          self.toast(self.t("成功导入 " + (r.imported || parsed.length) + " 个节点", "Imported " + (r.imported || parsed.length) + " nodes"));
          self.loadAll();
        }).catch(function () { self.toast(self.t("导入失败", "Import failed")); });
      },
      doSaveSub: function () {
        var self = this;
        var urls = this.subForm.urlsText.split(/\r?\n/).map(function (s) { return s.trim(); }).filter(Boolean);
        var kws = this.subForm.keywordsText.split(/\r?\n/).map(function (s) { return s.trim(); }).filter(Boolean);
        this.callRpc("save_subscription", {
          auto_update: this.subForm.auto_update, auto_update_time: this.subForm.auto_update_time,
          update_via_proxy: this.subForm.update_via_proxy, subscription_url: urls,
          filter_nodes: this.subForm.filter_nodes, filter_keywords: kws,
          user_agent: this.subForm.user_agent, packet_encoding: this.subForm.packet_encoding
        }).then(function (r) {
          if (r && r.ok === false) { self.toast(r.error || self.t("保存失败", "Save failed")); return; }
          self.toast(self.t("订阅设置已保存", "Subscription settings saved")); self.loadAll();
        }).catch(function () { self.toast(self.t("保存失败", "Save failed")); });
      },
      doUpdateSubs: function () {
        var self = this;
        this.toast(self.t("正在拉取订阅...", "Updating subscriptions..."));
        this.callRpc("update_subscriptions", {}, { timeout: 65000 }).then(function (r) {
          if (r && r.ok === false) {
            self.toast(r.code === 3 ? self.t("\u8ba2\u9605\u5df2\u79fb\u9664\u6b63\u5728\u4f7f\u7528\u7684\u8282\u70b9\uff0c\u8bf7\u66f4\u6362", "Replace nodes removed from subscription") : (r.error || self.t("\u8ba2\u9605\u66f4\u65b0\u5931\u8d25", "Subscription update failed")));
            if (r.partial) self.loadAll();
            return;
          }
          self.toast(self.t("订阅更新完成", "Subscriptions updated"));
          self.loadAll();
        }).catch(function (e) {
          self.toast((e && e.message) || self.t("订阅更新失败，请查看 XRoute 日志", "Subscription update failed, check XRoute log"));
        });
      },
      doSaveDnsAdv: function () {
        var self = this, f = Object.assign({}, this.dnsForm);
        var fkGeo = (f.fakednsGeoText || "").split(/[\r\n,]+/).map(function (s) { return s.trim(); }).filter(Boolean).map(function (s) { return s.indexOf("geosite:") === 0 ? s : ("geosite:" + s); });
        var fkDom = (f.fakednsDomainsText || "").split(/[\r\n,]+/).map(function (s) { return s.trim(); }).filter(Boolean);
        var fkMerged = [];
        fkGeo.concat(fkDom).forEach(function (x) { if (fkMerged.indexOf(x) < 0) fkMerged.push(x); });
        f.fakedns_domains = fkMerged;
        f.static_hosts = (f.staticHostsText || "").split(/\r?\n/).map(function (s) { return s.trim(); }).filter(Boolean);
        this.callRpc("save_dns_adv", f).then(function (r) {
          if (r && r.ok === false) { self.toast(r.error || self.t("保存失败", "Save failed")); return; }
          self.toast(self.t("路由与 DNS 设置已保存", "Routing & DNS saved") + self.applyModeHint(r && r.apply_mode));
          self.loadAll();
        }).catch(function () { self.toast(self.t("保存失败", "Save failed")); });
      },
      doLookup: function (action) {
        var self = this, q = (this.lookupInput || "").trim();
        if (!q) return;
        this.lookupLines = [this.t("查询中...", "Querying...")];
        this.callRpc("geo_lookup", { query: q, action: action }).then(function (res) {
          if (!res || !res.ok) { self.lookupLines = [(res && res.error) || "Failed"]; return; }
          var out = [];
          if (action === "match") {
            out.push(self.t("查询目标：", "Target: ") + res.query + (res.lists && res.lists.length ? (" · Geo: " + res.lists.join(", ")) : ""));
            if (res.nft_index_missing) out.push(self.t("NFT 规则索引不可用，请启动或重载 XRoute 后重新查询 IP。", "NFT rule index unavailable. Start or reload XRoute to refresh IP matches."));
            if (res.matches && res.matches.length)
              out.push(self.t("匹配规则：", "Matched rules: ") + res.matches.map(function (r) {
                var tgt = (r.action === "dnat" || r.outbound === "nft-dnat")
                  ? ("DNAT -> " + (r.dnat_target || "?"))
                  : ((r.action === "nft_reject" || r.outbound === "nft-reject") ? "reject" : r.outbound);
                return self.ruleLbl(r.label) + " [" + r.engine + " -> " + tgt + "]";
              }).join(" ; "));
            else if (!res.nft_index_missing)
              out.push(self.t("未命中显式规则（走兜底规则）", "No explicit rule matched (falls through to final rule)"));
          } else if (res.is_ip) {
            out.push(self.t("输入已是 IP 地址：", "Input is already an IP: ") + res.query);
          } else if (action === "direct_dns" && res.dns) {
            out.push(self.t("直连 DNS 解析", "Direct DNS") + " (" + res.dns.direct_server + "): " + ((res.dns.direct_ips && res.dns.direct_ips.length) ? res.dns.direct_ips.join(", ") : self.t("无记录/超时", "no record")));
          } else if (action === "proxy_dns" && res.dns) {
            out.push(self.t("代理 DNS 解析", "Proxy DNS") + " (" + res.dns.proxy_server + "): " + ((res.dns.proxy_ips && res.dns.proxy_ips.length) ? res.dns.proxy_ips.join(", ") : self.t("无记录/超时", "no record")));
          }
          self.lookupLines = out;
        });
      },
      appendRuleMatch: function (rule, silent) {
        var raw = rule.helperValue.trim();
        if (!raw) {
          if (!silent) this.toast(this.t("请输入要添加的匹配内容", "Enter a match to add."), "err");
          return;
        }
        var type = rule.helperType;
        var prefix = type === "ip_cidr" ? "" : type + ":";
        var values = type === "regexp" ? [raw] : splitRuleTokens(raw);
        var additions = values.map(function (value) {
          if (prefix && value.slice(0, prefix.length).toLowerCase() === prefix)
            value = value.slice(prefix.length).trim();
          return value ? prefix + value : "";
        }).filter(Boolean);
        var previous = rule.contentText.trim();
        var seen = new Set(previous.split(/\r?\n/).map(function (line) { return line.trim(); }));
        var newLines = additions.filter(function (value) {
          if (seen.has(value)) return false;
          seen.add(value);
          return true;
        });
        if (newLines.length) rule.contentText = (previous ? previous + "\n" : "") + newLines.join("\n");
        else if (!silent) this.toast(this.t("没有可添加的新匹配项", "No new matches to add."), "err");
        rule.helperValue = "";
      },
      doSaveRule: function () {
        var self = this, r = this.ruleModal;
        if (!r || r.saving) return;
        if (!r.outbound) {
          this.toast(this.t("选择代理节点", "Select proxy node"), "err");
          return;
        }
        this.appendRuleMatch(r, true);
        var isXray = r.engine === "xray";
        var isDnat = !isXray && r.outbound === "nft-dnat";
        var autoLbl = r.label.trim();
        if (!autoLbl) {
          if (r.outbound === "direct-out") autoLbl = self.t("自定义直连", "Custom Direct");
          else if (r.outbound === "block-out") autoLbl = isXray ? self.t("自定义阻断", "Custom Block") : self.t("自定义丢弃", "Custom Drop");
          else if (r.outbound === "nft-reject") autoLbl = self.t("自定义拒绝", "Custom Reject");
          else if (isDnat) autoLbl = self.t("自定义地址转发", "Custom DNAT");
          else if (r.outbound === "proxy-out" || r.outbound === "auto") autoLbl = self.t("自定义代理", "Custom Proxy");
          else autoLbl = self.t("专属代理规则", "Dedicated Node Rule");
        }

        var dnatTarget = "";
        if (isDnat) {
          var address = r.dnatAddress.trim().replace(/^\[([0-9a-f:]+)\]$/i, "$1");
          var port = r.dnatPort.trim();
          if (!r.dnatSelf && (!isRuleIp(address) || address.includes("/") || (address.includes(":") && address.includes(".")))) {
            self.toast(self.t("请输入有效的转发目标 IP 地址", "Enter a valid destination IP address."), "err");
            return;
          }
          if (port && (!/^\d{1,5}$/.test(port) || Number(port) < 1 || Number(port) > 65535)) {
            self.toast(self.t("转发目标端口必须在 1–65535 之间", "Destination port must be between 1 and 65535."), "err");
            return;
          }
          dnatTarget = r.dnatSelf ? "self" : (port && address.includes(":") ? "[" + address + "]" : address);
          if (port) dnatTarget += ":" + port;
        }

        var domains = new Set(), geosite = new Set(), geoip = new Set(), ipCidr = new Set(), invalid = [];
        r.contentText.split(/\r?\n/).forEach(function (line) {
          line = line.trim();
          if (!line || line.charAt(0) === "#") return;
          var tokens = /^regexp:/i.test(line) ? [line] : splitRuleTokens(line);
          tokens.forEach(function (token) {
            var tagged = /^(geosite|geoip|domain|full|keyword|regexp):/i.exec(token);
            var kind = tagged ? tagged[1].toLowerCase() : "";
            var value = tagged ? token.slice(tagged[0].length).trim() : token;
            if (!value) invalid.push(token);
            else if (kind === "geoip") geoip.add(value);
            else if (isXray && kind === "geosite") geosite.add(value);
            else if (!kind && isRuleIp(token)) ipCidr.add(token);
            else if (isXray && (!kind || kind === "domain" || kind === "full" || kind === "keyword" || kind === "regexp"))
              domains.add(kind ? kind + ":" + value : token);
            else invalid.push(token);
          });
        });
        if (invalid.length) {
          self.toast((isXray ? self.t("无效的匹配项", "Invalid match") : self.t("NFT 仅支持 IP、CIDR 或 GeoIP 标签", "NFT supports IP, CIDR or GeoIP tags only")) + " · " + invalid.slice(0, 3).join(", "), "err");
          return;
        }
        var ports = splitRuleTokens(r.portText).map(function (p) { return p.replace(/:/g, "-"); });
        var invalidPort = ports.find(function (p) {
          var match = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(p);
          return !match || Number(match[1]) > 65535 || (match[2] && (Number(match[2]) > 65535 || Number(match[2]) < Number(match[1])));
        });
        if (invalidPort) {
          self.toast(self.t("无效的端口或端口范围", "Invalid port or port range") + " · " + invalidPort, "err");
          return;
        }
        var protocols = isXray ? r.protocols.slice() : [];
        if (!(domains.size || geosite.size || geoip.size || ipCidr.size || ports.length || r.network || protocols.length || r.hasRuleFile)) {
          self.toast(self.t("请至少填写一项匹配条件、端口或协议", "Enter at least one match, port or protocol."), "err");
          return;
        }
        r.saving = true;
        this.callRpc("save_rule", {
          id: r.id, label: autoLbl, enabled: r.enabled, engine: r.engine,
          outbound: r.outbound, dnat_target: dnatTarget,
          dns_server: isXray && r.useDnsOpt ? r.dns_server : "auto",
          dns_fallback: isXray && r.useDnsOpt ? r.dns_fallback : "0",
          dns_geoip_match: r.dns_geoip_match === "0" ? "0" : "1",
          dns_expected_geoip: isXray && r.useDnsOpt ? splitRuleTokens(r.expGeoText) : [],
          domains: Array.from(domains),
          geosite: Array.from(geosite),
          geoip: Array.from(geoip),
          ip_cidr: Array.from(ipCidr),
          port: ports,
          network: r.network,
          protocol: protocols
        }).then(function (res) {
          r.saving = false;
          if (res && res.ok === false) { self.toast(res.error || self.t("保存失败", "Save failed"), "err"); return; }
          if (self.ruleModal === r) self.ruleModal = null;
          self.toast(self.t("分流规则已保存", "Routing rule saved") + self.applyModeHint(res && res.apply_mode));
          self.loadAll();
        }).catch(function () {
          r.saving = false;
          self.toast(self.t("保存失败", "Save failed"), "err");
        });
      },
      doSaveControl: function () {
        var self = this;
        this.callRpc("save_control", this.ctrlForm).then(function (r) {
          if (r && r.ok === false) { self.toast(r.error || self.t("保存失败", "Save failed")); return; }
          self.toast(self.t("接口与默认策略已保存", "Access control saved"));
          self.loadAll();
        }).catch(function () { self.toast(self.t("保存失败", "Save failed")); });
      },
      doSaveLan: function () {
        var self = this;
        if (this.lanModal.mode === "outbound" && !this.lanModal.outbound) {
          this.toast(this.t("选择代理节点", "Select proxy node"), "err");
          return;
        }
        this.callRpc("save_lan_host", this.lanModal).then(function (r) {
          if (r && r.ok === false) { self.toast(r.error || self.t("保存失败", "Save failed")); return; }
          self.lanModal = null;
          self.toast(self.t("设备规则已保存并重载", "Device rule saved"));
          self.loadAll();
        }).catch(function () { self.toast(self.t("保存失败", "Save failed")); });
      },
      doBindDhcp: function (lh) {
        var self = this, leases = (this.state && this.state.dhcp_leases) || [], found = null;
        leases.forEach(function (d) {
          if (d.mac.toLowerCase() === lh.target.toLowerCase() || d.ip === lh.target) found = d;
        });
        if (!found) { this.toast(self.t("未在 DHCP 租约中找到该设备", "Device not found in DHCP leases")); return; }
        this.callRpc("bind_dhcp_lease", { mac: found.mac, ip: found.ip, name: lh.label || found.name || found.mac.replace(/:/g, "") }).then(function (r) {
          self.toast(r && r.result ? self.t("已绑定静态租约 " + found.ip, "Static lease bound: " + found.ip) : self.t("绑定失败", "Bind failed"));
        });
      },
      scrollLogsBottom: function () {
        var self = this;
        this.$nextTick(function () {
          var el = self.$refs && self.$refs.logPre;
          if (el) el.scrollTop = el.scrollHeight;
        });
      },
      loadLogs: function () {
        var self = this;
        if (this._loadingLogs) return;
        this._loadingLogs = true;
        var reqSource = this.logSource;
        if (reqSource === "unmatched") {
          this.callRpc("dns_unmatched_list", {}).then(function (r) {
            if (reqSource !== self.logSource) return;
            self.unmatchedFallback = (r && r.fallback_server) ? r.fallback_server : "";
            self.unmatchedCounts = (r && r.counts) ? r.counts : { fallback: 0, proxy: 0, direct: 0, all: 0 };
            self.unmatchedItems = (r && Array.isArray(r.items)) ? r.items : [];
          }).catch(function () {}).finally(function () { self._loadingLogs = false; });
          return;
        }
        this.callRpc("get_logs", { type: reqSource }).then(function (r) {
          if (reqSource !== self.logSource) return;
          self.logText = (r && r.content) ? r.content : "";
          if (self.logAutoScroll) self.scrollLogsBottom();
        }).catch(function () {}).finally(function () { self._loadingLogs = false; });
      },
      applyHotRule: function (domain, action) {
        var self = this;
        this.$set(this.unmatchedBusy, domain, true);
        this.callRpc("hot_rule_add", { domain: domain, action: action }).then(function (r) {
          if (r && r.result) {
            for (var i = 0; i < self.unmatchedItems.length; i++) {
              if (self.unmatchedItems[i].domain === domain) {
                self.$set(self.unmatchedItems[i], "assigned", action);
                break;
              }
            }
            var lbl = action === "direct" ? self.t("直连", "Direct") : (action === "proxy" ? self.t("代理", "Proxy") : self.t("阻断", "Block"));
            var mode = (r && r.apply_mode) || (r && r.hot ? "hot" : "full");
            self.toast(domain + " → " + lbl + self.applyModeHint(mode));
          }
        }).catch(function () {}).finally(function () {
          self.$set(self.unmatchedBusy, domain, false);
        });
      }
    },
    render: function (h) {
      var self = this;
      if (this.loading && !this.state) {
        return h("div", { class: "xrgl-wrap" }, [
          h("gl-title", { props: { title: "XRoute (Xray-Core)" } }),
          h("gl-card", [h("div", { style: { padding: "24px", textAlign: "center" } }, this.t("正在加载配置...", "Loading..."))])
        ]);
      }

      var st = this.state || {}, rt = st.runtime || {}, md = st.mode || {}, cfg = st.config || {}, ft = st.features || {};
      var isForcedGlobal = !!md.forced_global, effMode = md.effective_mode || "proxy", isGlobal = effMode === "global";

      var policyLabels = {
        policy: self.t("策略", "Policy"), dedicated: self.t("专属代理", "Dedicated Proxy"),
        select: self.t("选择代理节点", "Select proxy node")
      };
      var outboundSelect = function (actions, value, onChange, attrs, style) {
        var toOption = function (item) { return option(h, item[0], item[1], value); };
        var nodes = self.nodeMap;
        var options = actions.map(toOption);
        var dedicated = Object.entries(nodes).map(toOption);
        if (value && !nodes[value] && !actions.some(function (item) { return item[0] === value; }))
          dedicated.push(toOption([value, value]));
        if (dedicated.length)
          options.push(h("optgroup", { attrs: { label: policyLabels.dedicated } }, dedicated));
        return h("select", {
          class: "xrgl-select", style: style,
          attrs: Object.assign({ "aria-label": policyLabels.policy }, attrs),
          domProps: { value: value },
          on: { change: function (event) { onChange(event.target.value); } }
        }, options);
      };
      var subPolicies = [
        ["direct", self.t("直连", "Direct")], ["proxy", self.t("代理", "Proxy")], ["reject", self.t("阻断", "Block")]
      ];
      var devicePolicies = [
        ["bypass", self.t("直连", "Direct"), "ok"],
        ["proxy", self.t("跟随分流规则", "Follow Routing Rules"), "muted"],
        ["global", self.t("全局代理", "Global Proxy"), "info"],
        ["reject", self.t("阻断", "Block"), "err"],
        ["outbound", policyLabels.dedicated, "purple"]
      ];
      var routingPolicies = function (engine) {
        return [
          ["direct-out", self.t("直连", "Direct"), "ok"],
          ["proxy-out", self.t("主代理", "Main Proxy"), "info"]
        ].concat(engine === "nft" ? [
          ["block-out", self.t("丢弃", "Drop"), "err"],
          ["nft-reject", self.t("拒绝", "Reject"), "warn"],
          ["nft-dnat", self.t("地址转发 (DNAT)", "Address Forwarding (DNAT)"), "purple"]
        ] : [
          ["block-out", self.t("阻断", "Block"), "err"],
          ["auto", self.t("自动", "Auto"), "muted"]
        ]);
      };
      var sw = function (checked, onToggle, disabled, label) {
        return h("button", {
          class: "xrgl-switch" + (checked ? " on" : ""),
          attrs: { type: "button", disabled: !!disabled, role: "switch", "aria-checked": String(!!checked), "aria-label": label || self.t("启用", "Enable") },
          on: { click: function () { if (!disabled) onToggle(!checked); } }
        });
      };

      var parseTags = function (str) {
        return String(str || "").split(/[\r\n,]+/).map(function (s) { return s.trim(); }).filter(Boolean);
      };
      var toggleTagVal = function (str, tag) {
        var arr = parseTags(str), i = arr.indexOf(tag);
        if (i >= 0) arr.splice(i, 1); else arr.push(tag);
        return arr.join(",");
      };
      var geoTagsInfo = (st.geodata_tags && typeof st.geodata_tags === "object") ? st.geodata_tags : { geoip_tags: [], geosite_tags: [], unsupported: [] };
      var renderGeoWarnBanner = function () {
        var unsup = Array.isArray(geoTagsInfo.unsupported) ? geoTagsInfo.unsupported : [];
        if (!unsup.length || isGlobal) return null;
        var list = unsup.slice(0, 8).map(function (u) { return self.ruleLbl(u.rule_label || u.label) + " (" + u.kind + ":" + u.tag + ")"; });
        if (unsup.length > 8) list.push("+" + (unsup.length - 8));
        return h("div", { class: "xrgl-alert", style: { marginBottom: "12px", display: "flex", alignItems: "center", justifyContent: "space-between", gap: "10px", flexWrap: "wrap" } }, [
          h("span", { style: { flex: 1, minWidth: "200px" } }, [
            h("strong", self.t("检测到当前 GeoData 不支持的标签：", "Unsupported GeoData tags detected: ")),
            h("span", list.join("、") + self.t("。请在「分流与 DNS → ③ 基础分流设置」切换 GeoData 源或编辑对应规则。", ". Switch GeoData source in Routing -> Basic Routing Settings or edit the affected rules."))
          ]),
          h("button", {
            class: "xrgl-btn sm primary",
            style: { flexShrink: 0 },
            attrs: { disabled: self.cleaningGeoTags },
            on: { click: self.doCleanUnsupportedGeoTags }
          }, self.cleaningGeoTags ? "..." : self.t("一键清理失效标签", "Remove Unsupported Tags"))
        ]);
      };

      var renderGeoPickerObj = function (targetObj, fieldKey, placeholder, kind, rulePicker) {
        var effKind = kind || "geosite";
        var parsedTags = (effKind === "geoip")
          ? (Array.isArray(geoTagsInfo.geoip_tags) ? geoTagsInfo.geoip_tags : [])
          : (Array.isArray(geoTagsInfo.geosite_tags) ? geoTagsInfo.geosite_tags : []);
        var tagSet = {};
        if (!rulePicker) parsedTags.forEach(function (t) { tagSet[String(t).toLowerCase()] = true; });
        var hasParsed = parsedTags.length > 0;
        var isSupported = function (tag) {
          if (!hasParsed) return true;
          var s = String(tag || "").trim().toLowerCase();
          if (!s) return true;
          var base = s.indexOf("@") >= 0 ? s.split("@")[0] : s;
          return (effKind === "geoip" && base === "private") || !!tagSet[base];
        };

        var curStr = targetObj[fieldKey] || "", selected = parseTags(curStr);
        var tagName = rulePicker ? function (tag) { return tag.replace(/^(?:geoip|geosite):\s*/i, "").toLowerCase(); } : function (tag) { return tag; };
        var selectedTags = new Set(selected.map(tagName));
        var query = rulePicker ? targetObj.geoPickerQuery : self.geoTagFilter[effKind];
        var filterQ = String(query || "").trim().toLowerCase();
        var matchedTags = hasParsed ? (filterQ ? parsedTags.filter(function (t) { return t.indexOf(filterQ) >= 0; }) : parsedTags) : [];
        var shownTags = rulePicker ? matchedTags : matchedTags.slice(0, 160);
        var searchLabel = self.t("搜索已解析标签...", "Search parsed tags...");
        var parsedBox = hasParsed || rulePicker ? h("div", { style: { display: "flex", flexDirection: "column", gap: "5px" } }, [
          h("div", { class: "xrgl-row", style: { justifyContent: "space-between", gap: "6px" } }, [
            h("span", { style: { fontSize: "11.5px", color: "var(--text-weak, #64748b)" } },
              filterQ
                ? self.t("匹配 " + matchedTags.length + " / " + parsedTags.length + " 个标签", matchedTags.length + " / " + parsedTags.length + " tags")
                : self.t("本地 .dat 共解析 " + parsedTags.length + " 个标签", parsedTags.length + " tags in local .dat")),
            h("input", {
              ref: rulePicker ? "ruleGeoSearch" : undefined,
              class: "xrgl-input",
              style: { width: "190px", maxWidth: "100%", height: "26px", fontSize: "12px", padding: "1px 8px" },
              attrs: { type: "search", placeholder: searchLabel, "aria-label": searchLabel },
              domProps: { value: query || "" },
              on: { input: function (e) {
                if (rulePicker) targetObj.geoPickerQuery = e.target.value;
                else self.$set(self.geoTagFilter, effKind, e.target.value);
              } }
            })
          ]),
          h("div", {
            key: filterQ,
            class: "xrgl-pick-pills",
            style: {
              maxHeight: rulePicker ? "min(320px, 48vh)" : "152px", overflowY: "auto", overscrollBehavior: "contain", alignContent: "flex-start",
              boxSizing: "border-box", padding: "6px", border: "1px solid var(--border, #d2d2d6)",
              borderRadius: "4px", background: "var(--background-card, #fff)"
            }
          }, shownTags.length ? shownTags.map(function (tag) {
            var on = selectedTags.has(tagName(tag));
            return h("button", {
              key: tag,
              class: "xrgl-pick-pill" + (on ? " on" : ""),
              attrs: { type: "button", "aria-pressed": String(on) },
              on: { click: function () {
                if (!rulePicker) {
                  targetObj[fieldKey] = toggleTagVal(targetObj[fieldKey], tag);
                  return;
                }
                var values = parseTags(targetObj[fieldKey]);
                targetObj[fieldKey] = (on ? values.filter(function (value) {
                  return tagName(value) !== tagName(tag);
                }) : values.concat(tag)).join(", ");
              } }
            }, (on ? "✓ " : "") + tag);
          }) : [h("span", { style: { fontSize: "11.5px", opacity: 0.65 } },
            hasParsed ? self.t("无匹配标签", "No matching tags") : self.t("暂无已解析标签", "No tags parsed"))])
        ]) : null;

        if (rulePicker) return parsedBox;

        return h("div", { class: "xrgl-form-ctl", style: { flexDirection: "column", alignItems: "stretch", gap: "6px" } }, [
          selected.length ? h("div", { class: "xrgl-row", style: { gap: "4px" } }, selected.map(function (tag) {
            var ok = isSupported(tag);
            return h("span", {
              class: "xrgl-tag",
              style: ok ? {} : { background: "rgba(229,62,62,0.12)", color: "var(--error, #dc2626)", border: "1px solid rgba(229,62,62,0.4)" },
              attrs: { title: ok ? "" : self.t("当前已安装的 GeoData 文件不包含此标签", "Not supported by currently installed GeoData") }
            }, [
              h("span", (ok ? "" : "⚠ ") + tag),
              h("span", { class: "xrgl-tag-x", on: { click: function () { targetObj[fieldKey] = toggleTagVal(targetObj[fieldKey], tag); } } }, "×")
            ]);
          })) : null,
          !hasParsed ? h("input", {
            class: "xrgl-input",
            attrs: { placeholder: placeholder },
            domProps: { value: curStr },
            on: { input: function (e) { targetObj[fieldKey] = e.target.value; } }
          }) : null,
          parsedBox
        ]);
      };

      /* Card 1 (Left): Unified Proxy Control Center (pixel-aligned 2x2 grid) */
      var activeLbl = this.nodeMap[cfg.main_node] || this.t("无", "None");
      var isBalActive = !!(cfg.balancer_strategy && cfg.balancer_strategy !== "disabled");
      var balDirty = ((this.basicForm.balancer_strategy || "disabled") !== (cfg.balancer_strategy || "disabled"));
      if (cfg.proxy_nodes && cfg.proxy_nodes.length > 1 && cfg.balancer_strategy && cfg.balancer_strategy !== "disabled") {
        activeLbl += " (+" + (cfg.proxy_nodes.length - 1) + ")";
      }
      var procTip = (rt.pid > 0 ? ("PID: " + rt.pid) : "") + (rt.user ? (" · User: " + rt.user) : "");
      var fmtVer = function (v) {
        if (!v) return self.t("未找到", "missing");
        var s = String(v);
        return /^\d{8}/.test(s) ? (s.slice(0, 4) + "-" + s.slice(4, 6) + "-" + s.slice(6, 8)) : s;
      };
      var modeDirty = ((this.selMode === "global") !== isGlobal);
      var regionDirty = (!isGlobal && this.selMode !== "global" && this.selRegion !== (cfg.routing_preset || "china"));
      var missingTags = this.selMode === "global" && !isForcedGlobal ? [] :
        missingRegionTags(this.selRegion, st.geodata_tags);
      var presetOnly = (!modeDirty || this.selRegion !== cfg.routing_preset) && this.selMode !== "global" && !missingTags.length;
      if (presetOnly) missingTags = missingRegionTags(this.selRegion, st.geodata_tags, true);
      var applyModeOrRegion = function () {
        if (missingTags.length && self.selMode !== "global") return;
        if (modeDirty && (self.selMode === "global" || self.selRegion === cfg.routing_preset)) {
          self.doSwitchMode();
        } else if (!isForcedGlobal && self.selMode !== "global") {
          self.openPresetConfirm();
        }
      };

      var rowBoxStyle = {
        display: "flex", alignItems: "center", gap: "8px",
        padding: "6px 10px", borderRadius: "8px", minWidth: 0,
        background: "rgba(128,128,128,0.045)",
        border: "1px solid var(--border-color, rgba(128,128,128,0.14))"
      };

      var leftCard = h("div", { class: "xrgl-card", style: { gap: "8px", padding: "10px 12px" } }, [
        h("div", { class: "xrgl-card-head", style: { marginBottom: "0", paddingBottom: "7px", minHeight: "34px", boxSizing: "border-box" } }, [
          h("div", { class: "xrgl-row", style: { gap: "7px", minWidth: 0 } }, [
            h("span", { style: { display: "inline-flex", alignItems: "center", gap: "5px", fontSize: "12.5px", fontWeight: 600, color: rt.running ? "var(--success, #009688)" : "var(--error, #dc2626)", whiteSpace: "nowrap" }, attrs: { title: procTip } }, [
              h("span", { class: "xrgl-dot" + (rt.running ? " live" : "") }),
              rt.running ? this.t("运行中", "Running") : this.t("未运行", "Stopped")
            ]),
            h("span", { style: { fontSize: "11.5px", color: "var(--text-weak, #64748b)", whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }, attrs: { title: procTip } }, [
              ft.version ? ("v" + ft.version) : "",
              rt.pid > 0 ? (" · " + (rt.rss_mb || 0) + " MB") : "",
              rt.dns_guard_state ? " · DNS-Guard " + rt.dns_guard_state : ""
            ].join(""))
          ]),
          h("div", { class: "xrgl-row", style: { gap: "5px", flexShrink: 0 } }, [
            h("button", {
              class: "xrgl-btn sm " + (cfg.enabled === "1" ? "danger" : "success"),
              attrs: { disabled: this.busyAction },
              on: { click: function () { self.doService(cfg.enabled === "1" ? "stop" : "start"); } }
            }, cfg.enabled === "1" ? this.t("停止", "Stop") : this.t("启动", "Start")),
            h("button", { class: "xrgl-btn sm", attrs: { disabled: this.busyAction }, on: { click: function () { self.doService("reload"); } } }, this.t("重载", "Reload")),
            ft.xr_has_conntrack ? h("button", { class: "xrgl-btn ghost sm", attrs: { title: this.t("清空连接跟踪表", "Flush Conntrack") }, on: { click: function () { self.callRpc("conntrack_flush").then(function (r) { if (r && (r.result === false || r.ok === false)) self.toast(r.error || self.t("清空连接跟踪表失败", "Failed to flush conntrack")); else self.toast(self.t("已清空连接跟踪表", "Conntrack flushed")); }).catch(function () { self.toast(self.t("清空连接跟踪表失败", "Failed to flush conntrack")); }); } } }, this.t("清 CT", "CT")) : null
          ])
        ]),
        (ft.mem_total_mb && ft.mem_total_mb <= 128) ? h("div", { style: { fontSize: "11px", color: "var(--warning, #bf8700)" } }, this.t("低内存 (" + ft.mem_total_mb + "MB)：建议配置 GOMEMLIMIT", "Low RAM: set GOMEMLIMIT")) : null,

        /* Top Row (matches Right Card GeoIP/GeoSite row): Mode + Region + Apply */
        h("div", { style: Object.assign({}, rowBoxStyle, { justifyContent: "space-between", minHeight: "36px", boxSizing: "border-box" }) }, [
          h("div", { style: { display: "inline-flex", flexShrink: 0, height: "28px", boxSizing: "border-box", gap: "2px", padding: "2px", borderRadius: "6px", background: "rgba(128,128,128,0.12)" } }, [
            h("button", {
              class: "xrgl-btn sm",
              style: this.selMode !== "global"
                ? { height: "24px", lineHeight: "20px", background: "var(--card-bg, #fff)", color: "var(--primary, #5272f7)", borderColor: "transparent", boxShadow: "0 1px 2px rgba(0,0,0,0.08)", fontWeight: 600, padding: "0 10px", fontSize: "12px" }
                : { height: "24px", lineHeight: "20px", background: "transparent", borderColor: "transparent", color: "var(--text-weak, #64748b)", padding: "0 10px", fontSize: "12px" },
              attrs: { disabled: isForcedGlobal },
              on: { click: function () { if (!isForcedGlobal) self.selMode = "proxy"; } }
            }, this.t("分流代理", "Proxy")),
            h("button", {
              class: "xrgl-btn sm",
              style: this.selMode === "global"
                ? { height: "24px", lineHeight: "20px", background: "var(--card-bg, #fff)", color: "var(--primary, #5272f7)", borderColor: "transparent", boxShadow: "0 1px 2px rgba(0,0,0,0.08)", fontWeight: 600, padding: "0 10px", fontSize: "12px" }
                : { height: "24px", lineHeight: "20px", background: "transparent", borderColor: "transparent", color: "var(--text-weak, #64748b)", padding: "0 10px", fontSize: "12px" },
              on: { click: function () { self.selMode = "global"; } }
            }, this.t("全局", "Global"))
          ]),
          h("div", { class: "xrgl-row", style: { gap: "6px", flexWrap: "nowrap", flexShrink: 0 } }, [
            h("span", { style: { fontSize: "12px", color: "var(--text-weak, #64748b)", whiteSpace: "nowrap", width: "50px", textAlign: "right" } }, this.t("地区设置", "Region")),
            isForcedGlobal
              ? h("span", { style: { width: "148px", fontSize: "12px", color: "var(--warning, #bf8700)", whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" } }, this.t("需更新规则库", "Update GeoData"))
              : (this.selMode === "global"
                ? h("span", { style: { width: "148px", fontSize: "12px", color: "var(--text-weak, #64748b)", whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" } }, modeDirty ? this.t("点应用切全局", "Click Apply") : this.t("全局模式", "Global Mode"))
                : h("select", { class: "xrgl-select", style: { width: "148px", height: "28px", boxSizing: "border-box", padding: "0 8px", fontSize: "12px", background: "var(--card-bg, #fff)" }, domProps: { value: this.selRegion }, on: { change: function (e) { self.selRegion = e.target.value; } } },
                  REGIONS.map(function (r) { return h("option", { attrs: { value: r[0] } }, r[1]); }))),
            h("button", {
              class: "xrgl-btn sm" + ((modeDirty || regionDirty) ? " primary" : ""),
              style: { flexShrink: 0, width: "52px", height: "28px", boxSizing: "border-box", padding: "0", justifyContent: "center", fontSize: "12px", background: (modeDirty || regionDirty) ? "" : "var(--card-bg, #fff)" },
              attrs: { disabled: (isForcedGlobal && !modeDirty) || (missingTags.length > 0 && self.selMode !== "global") },
              on: { click: applyModeOrRegion }
            }, this.t("应用", "Apply"))
          ])
        ]),

        missingTags.length ? h("div", {
          attrs: { role: "alert" }, style: { fontSize: "12px", color: "var(--warning, #b45309)", overflowWrap: "anywhere" }
        }, self.t((presetOnly ? "加载预设将缺少 " : "缺少 ") + missingTags.join("、") + "，请在「基础分流设置」切换 GeoData 数据源。",
          (presetOnly ? "Loading this preset requires " : "Missing ") + missingTags.join(", ") + ". Switch GeoData source in Basic Routing Settings.")) : null,

        /* Bottom Row (matches Right Card Latency/Exit row): Active Node + Balancer + Save */
        h("div", { style: Object.assign({}, rowBoxStyle, { justifyContent: "space-between", flex: 1, minHeight: "44px", boxSizing: "border-box" }) }, [
          h(cfg.main_node ? "button" : "div", {
            class: "xrgl-row xrgl-dashboard-node",
            style: { flex: 1, minWidth: 0, gap: "7px", flexWrap: "nowrap", cursor: cfg.main_node ? "pointer" : "default" },
            attrs: { type: cfg.main_node ? "button" : null, title: activeLbl + (cfg.main_node ? this.t("（点击定位）", " (click to locate)") : "") },
            on: {
              click: function () {
                if (!cfg.main_node || !st.nodes) return;
                for (var i = 0; i < st.nodes.length; i++) {
                  if (st.nodes[i].id === cfg.main_node) {
                    self.activeSubTab = st.nodes[i].grouphash ? ("sub_" + st.nodes[i].grouphash) : "node";
                    self.nodeSearch = "";
                    break;
                  }
                }
              }
            }
          }, [
            h("span", { style: { fontSize: "12px", fontWeight: 600, whiteSpace: "nowrap", flexShrink: 0 } }, this.t("当前节点", "Active Node")),
            nodeLabel(h, activeLbl)
          ]),
          h("div", { class: "xrgl-row", style: { gap: "6px", flexWrap: "nowrap", flexShrink: 0 } }, [
            h("span", { style: { fontSize: "12px", color: "var(--text-weak, #64748b)", whiteSpace: "nowrap", width: "50px", textAlign: "right" } }, this.t("负载均衡", "Balancer")),
            h("select", {
              class: "xrgl-select",
              style: { width: "148px", height: "28px", boxSizing: "border-box", padding: "0 8px", fontSize: "12px", background: "var(--card-bg, #fff)" },
              domProps: { value: this.basicForm.balancer_strategy },
              on: { change: function (e) { self.basicForm.balancer_strategy = e.target.value; } }
            }, [
              h("option", { attrs: { value: "disabled" } }, this.t("禁用（主节点）", "Disabled")),
              h("option", { attrs: { value: "leastPing" } }, this.t("最低延迟", "Least Ping")),
              h("option", { attrs: { value: "roundRobin" } }, this.t("轮询", "Round Robin")),
              h("option", { attrs: { value: "random" } }, this.t("随机", "Random"))
            ]),
            h("button", {
              class: "xrgl-btn sm" + (balDirty ? " primary" : ""),
              style: { flexShrink: 0, width: "52px", height: "28px", boxSizing: "border-box", padding: "0", justifyContent: "center", fontSize: "12px", background: balDirty ? "" : "var(--card-bg, #fff)" },
              on: { click: this.doSaveBasic }
            }, this.t("应用", "Apply"))
          ])
        ])
      ]);

      /* Card 2 (Right): GeoData + Connectivity & Exit IP (matched header & row heights) */
      var latColor = function (cls) {
        if (cls === "ok") return "var(--success, #009688)";
        if (cls === "warn") return "var(--warning, #b7791f)";
        if (cls === "err") return "var(--error, #dc2626)";
        return "var(--text-weak, #64748b)";
      };
      var rightCard = h("div", { class: "xrgl-card", style: { gap: "8px", padding: "10px 12px" } }, [
        h("div", { class: "xrgl-geo-grid", attrs: { "aria-live": "polite" } }, this.softwareRows.map(function (row) {
          return h("div", { class: "xrgl-geo-tile", style: { padding: "4px 9px", flexWrap: "wrap" } }, [
            h("div", { style: { fontSize: "12px", lineHeight: "1.45" } }, [
              h("strong", row.name),
              h("div", row.version + (row.latest ? " → " + row.latest : ""))
            ]),
            h("button", { class: "xrgl-btn sm" + (row.latest ? " primary" : ""), attrs: { disabled: row.disabled },
              on: { click: function () { self._updateSoftware(row.id); } } }, row.label)
          ]);
        })),
        h("div", { class: "xrgl-geo-grid" }, [
          h("div", { class: "xrgl-geo-tile", style: { padding: "4px 9px" }, attrs: { title: ((st.geoip && st.geoip.version) || "") + ((st.geoip && st.geoip.source) ? (" (" + st.geoip.source + ")") : "") } }, [
            h("div", { class: "xrgl-row", style: { gap: "5px", minWidth: 0, flexWrap: "nowrap" } }, [
              h("span", { style: { fontSize: "11.5px", color: "var(--text-weak, #64748b)" } }, "GeoIP"),
              h("span", { style: { fontSize: "12px", fontWeight: 600, color: (st.geoip && st.geoip.version) ? "var(--success, #009688)" : "var(--error, #dc2626)", fontVariantNumeric: "tabular-nums" } }, fmtVer(st.geoip && st.geoip.version)),
              (st.geoip && st.geoip.source) ? h("span", { style: { fontSize: "10.5px", color: (st.geoip.source !== this.selGeoIpSource) ? "var(--warning, #b7791f)" : "var(--text-weak, #64748b)" } }, "[" + geoSourceShort(st.geoip.source) + "]") : null
            ]),
            h("button", { class: "xrgl-btn sm", style: { padding: "2px 7px", fontSize: "11.5px" }, attrs: { disabled: !!this.updatingRes.geoip }, on: { click: function () { self.doUpdateRes("geoip"); } } }, this.updatingRes.geoip ? "..." : this.t("更新", "Update"))
          ]),
          h("div", { class: "xrgl-geo-tile", style: { padding: "4px 9px" }, attrs: { title: ((st.geosite && st.geosite.version) || "") + ((st.geosite && st.geosite.source) ? (" (" + st.geosite.source + ")") : "") } }, [
            h("div", { class: "xrgl-row", style: { gap: "5px", minWidth: 0, flexWrap: "nowrap" } }, [
              h("span", { style: { fontSize: "11.5px", color: "var(--text-weak, #64748b)" } }, "GeoSite"),
              h("span", { style: { fontSize: "12px", fontWeight: 600, color: (st.geosite && st.geosite.version) ? "var(--success, #009688)" : "var(--error, #dc2626)", fontVariantNumeric: "tabular-nums" } }, fmtVer(st.geosite && st.geosite.version)),
              (st.geosite && st.geosite.source) ? h("span", { style: { fontSize: "10.5px", color: (st.geosite.source !== this.selGeoSiteSource) ? "var(--warning, #b7791f)" : "var(--text-weak, #64748b)" } }, "[" + geoSourceShort(st.geosite.source) + "]") : null
            ]),
            h("button", { class: "xrgl-btn sm", style: { padding: "2px 7px", fontSize: "11.5px" }, attrs: { disabled: !!this.updatingRes.geosite }, on: { click: function () { self.doUpdateRes("geosite"); } } }, this.updatingRes.geosite ? "..." : this.t("更新", "Update"))
          ])
        ]),
        h("div", { class: "xrgl-lat-grid", style: { marginTop: "auto" } }, [
          h("div", { class: "xrgl-lat-tile clickable", style: { padding: "5px 9px" }, attrs: { title: this.t("点击测试百度连通性", "Click to test Baidu latency") }, on: { click: function () { self.testSingleLatency("baidu"); } } }, [
            h("span", { class: "xrgl-lat-lbl" }, this.t("百度 (直连)", "BaiDu")),
            h("span", { class: "xrgl-lat-val", style: { color: latColor(this.latBaidu.cls) } }, this.latBaidu.txt === "-" ? this.t("点击测试", "Test") : this.latBaidu.txt)
          ]),
          h("div", { class: "xrgl-lat-tile clickable", style: { padding: "5px 9px" }, attrs: { title: this.t("点击测试 Google 连通性", "Click to test Google latency") }, on: { click: function () { self.testSingleLatency("google"); } } }, [
            h("span", { class: "xrgl-lat-lbl" }, this.t("Google (代理)", "Google")),
            h("span", { class: "xrgl-lat-val", style: { color: latColor(this.latGoogle.cls) } }, this.latGoogle.txt === "-" ? this.t("点击测试", "Test") : this.latGoogle.txt)
          ]),
          h("div", { class: "xrgl-lat-tile clickable", style: { padding: "5px 9px" }, attrs: { title: this.exitIp.tip || this.t("点击刷新代理出口 IP", "Click to refresh Exit IP") }, on: { click: this.refreshExitIp } }, [
            h("span", { class: "xrgl-lat-lbl" }, this.t("代理出口", "Exit IP")),
            h("span", { class: "xrgl-lat-val", style: { color: latColor(this.exitIp.cls) } }, this.exitIp.txt === "-" ? this.t("点击获取", "Check") : this.exitIp.txt)
          ])
        ])
      ]);

      /* Full-width Balancer Pool Bar (only shown when load balancing is enabled; click × auto-saves!) */
      var poolBar = isBalActive ? h("div", { class: "xrgl-card", style: { padding: "8px 14px", marginBottom: "12px", flexDirection: "row", alignItems: "center", gap: "10px", flexWrap: "wrap" } }, [
        h("span", { style: { fontSize: "12px", fontWeight: 600, color: "var(--primary, #5272f7)", whiteSpace: "nowrap" } }, this.t("负载均衡池 (" + this.basicForm.proxy_nodes.length + ")", "Balancer Pool (" + this.basicForm.proxy_nodes.length + ")")),
        h("div", { class: "xrgl-row", style: { flex: 1, gap: "5px", maxHeight: "68px", overflowY: "auto" } },
          this.basicForm.proxy_nodes.length ? this.basicForm.proxy_nodes.map(function (nid, idx) {
            var canRemove = self.basicForm.proxy_nodes.length > 1;
            return h("span", { class: "xrgl-tag" }, [
              h("span", { style: { overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" } }, (idx === 0 ? "★ " : "") + (self.nodeMap[nid] || nid)),
              canRemove ? h("span", { class: "xrgl-tag-x", attrs: { title: self.t("移出负载均衡池", "Remove from pool") }, on: { click: function () { self.basicForm.proxy_nodes.splice(idx, 1); self.doSaveBasic(); } } }, "×") : null
            ]);
          }) : [h("span", { style: { fontSize: "12px", opacity: 0.65 } }, this.t("请在下方节点列表点击「添加并切换」加入节点", "Click 'Add & Switch' on nodes below"))])
      ]) : null;

      /* Nodes & Subscriptions Sub-tabs */
      var curSubMeta = null;
      this.subTabs.forEach(function (t) { if (self.activeSubTab === "sub_" + t.hash) curSubMeta = t; });
      var manualNodeCnt = (st.nodes || []).filter(function (n) { return !n.grouphash; }).length;

      var subTabsBar = h("div", { class: "xrgl-subtabs" },
        this.subTabs.map(function (t) {
          var key = "sub_" + t.hash;
          var cnt = (st.nodes || []).filter(function (n) { return n.grouphash === t.hash; }).length;
          return h("div", { class: "xrgl-subtab" + (self.activeSubTab === key ? " active" : ""), on: { click: function () { self.activeSubTab = key; } } }, t.title + " (" + cnt + ")");
        }).concat([
          h("div", { class: "xrgl-subtab" + (this.activeSubTab === "node" ? " active" : ""), on: { click: function () { self.activeSubTab = "node"; } } }, this.t("自建节点", "Manual") + (manualNodeCnt ? (" (" + manualNodeCnt + ")") : "")),
          h("div", { class: "xrgl-subtab" + (this.activeSubTab === "settings" ? " active" : ""), on: { click: function () { self.activeSubTab = "settings"; } } }, this.t("订阅设置", "Subscriptions"))
        ])
      );

      var hours = [];
      for (var hr = 0; hr < 24; hr++) hours.push(h("option", { attrs: { value: String(hr) } }, hr + ":00"));

      var subPanel = this.activeSubTab === "settings"
        ? h("div", { class: "xrgl-card" }, [
          h("div", { class: "xrgl-form-row" }, [
            h("span", { class: "xrgl-form-lbl" }, this.t("自动更新", "Auto Update")),
            h("div", { class: "xrgl-form-ctl" }, [
              sw(this.subForm.auto_update === "1", function (v) { self.subForm.auto_update = v ? "1" : "0"; }),
              this.subForm.auto_update === "1" ? h("select", { class: "xrgl-select", style: { width: "100px" }, domProps: { value: this.subForm.auto_update_time }, on: { change: function (e) { self.subForm.auto_update_time = e.target.value; } } }, hours) : null,
              h("span", { style: { fontSize: "12px", opacity: 0.72 } }, this.t("同时自动更新节点订阅与 GeoData", "Auto update subscriptions & GeoData"))
            ])
          ]),
          h("div", { class: "xrgl-form-row" }, [
            h("span", { class: "xrgl-form-lbl" }, this.t("通过代理更新", "Update via Proxy")),
            h("div", { class: "xrgl-form-ctl" }, [
              sw(this.subForm.update_via_proxy === "1", function (v) { self.subForm.update_via_proxy = v ? "1" : "0"; })
            ])
          ]),
          h("div", { class: "xrgl-form-row top" }, [
            h("span", { class: "xrgl-form-lbl" }, this.t("订阅链接", "Subscription URLs")),
            h("div", { class: "xrgl-form-ctl" }, [
              h("textarea", { class: "xrgl-textarea", attrs: { rows: 3, placeholder: "https://example.com/sub#MySub" }, domProps: { value: this.subForm.urlsText }, on: { input: function (e) { self.subForm.urlsText = e.target.value; } } })
            ])
          ]),
          h("div", { class: "xrgl-form-row" }, [
            h("span", { class: "xrgl-form-lbl" }, this.t("节点过滤", "Filter Nodes")),
            h("div", { class: "xrgl-form-ctl" }, [
              h("select", { class: "xrgl-select", style: { width: "140px" }, domProps: { value: this.subForm.filter_nodes }, on: { change: function (e) { self.subForm.filter_nodes = e.target.value; } } }, [
                h("option", { attrs: { value: "disabled" } }, this.t("禁用", "Disable")),
                h("option", { attrs: { value: "blacklist" } }, this.t("黑名单", "Blacklist")),
                h("option", { attrs: { value: "whitelist" } }, this.t("白名单", "Whitelist"))
              ]),
              this.subForm.filter_nodes !== "disabled" ? h("input", { class: "xrgl-input", style: { flex: 1 }, attrs: { placeholder: this.t("正则关键词，逗号分隔", "Regex keywords, comma-separated") }, domProps: { value: this.subForm.keywordsText.replace(/\n/g, ",") }, on: { input: function (e) { self.subForm.keywordsText = e.target.value.replace(/,/g, "\n"); } } }) : null
            ])
          ]),
          h("div", { class: "xrgl-form-row" }, [
            h("span", { class: "xrgl-form-lbl" }, "User-Agent"),
            h("div", { class: "xrgl-form-ctl" }, [
              h("input", { class: "xrgl-input", style: { flex: 1 }, attrs: { placeholder: "Wget/1.21 (XRoute, like v2rayN)" }, domProps: { value: this.subForm.user_agent }, on: { input: function (e) { self.subForm.user_agent = e.target.value; } } }),
              h("select", { class: "xrgl-select", style: { width: "150px" }, domProps: { value: this.subForm.packet_encoding }, on: { change: function (e) { self.subForm.packet_encoding = e.target.value; } } }, [
                h("option", { attrs: { value: "xudp" } }, "Xudp (Xray)"),
                h("option", { attrs: { value: "" } }, this.t("无", "none"))
              ])
            ])
          ]),
          h("div", { class: "xrgl-row", style: { marginTop: "6px" } }, [
            h("button", { class: "xrgl-btn primary", on: { click: this.doSaveSub } }, this.t("保存当前设置", "Save Settings")),
            h("button", { class: "xrgl-btn success", on: { click: this.doUpdateSubs } }, this.t("更新订阅节点", "Update Subscriptions")),
            this.subTabs.length ? h("button", { class: "xrgl-btn", on: { click: this.openAllSubQrs } }, this.t("订阅链接二维码", "Subscription QR Codes")) : null,
            h("button", { class: "xrgl-btn danger", on: { click: function () { self.callRpc("remove_sub_nodes").then(function (r) { if (r && r.ok === false) { self.toast(r.error || self.t("清空失败", "Remove failed")); return; } self.toast(self.t("已清空订阅节点", "Subscription nodes removed")); self.loadAll(); }).catch(function () { self.toast(self.t("清空失败", "Remove failed")); }); } } }, this.t("清空订阅节点", "Remove Sub Nodes"))
          ])
        ])
        : h("div", [
          h("div", { class: "xrgl-toolbar" }, [
            h("div", { class: "xrgl-row", style: { flex: 1 } }, [
              h("input", { class: "xrgl-input", style: { maxWidth: "260px" }, attrs: { type: "search", placeholder: this.t("按名称或地址筛选节点...", "Filter nodes...") }, domProps: { value: this.nodeSearch }, on: { input: function (e) { self.nodeSearch = e.target.value; } } }),
              h("span", { style: { fontSize: "12px", opacity: 0.75 } }, this.visibleNodes.length + " / " + this.allTabNodes.length)
            ]),
            h("div", { class: "xrgl-row" }, [
              curSubMeta ? h("button", { class: "xrgl-btn sm", on: { click: function () { self.openQr(curSubMeta.title, curSubMeta.url); } } }, this.t("订阅二维码", "Sub QR")) : null,
              this.activeSubTab === "node" ? h("button", { class: "xrgl-btn sm", on: { click: function () { self.openNodeModal(null); } } }, "+ " + this.t("添加节点", "Add Node")) : null,
              this.activeSubTab === "node" ? h("button", { class: "xrgl-btn sm", on: { click: function () { self.importModal = true; } } }, this.t("导入分享链接", "Import Links")) : null
            ])
          ]),
          h("div", { class: "xrgl-table-wrap" }, [
            h("table", { class: "xrgl-table", style: { tableLayout: "fixed" } }, [
              h("thead", [h("tr", [
                h("th", { style: { width: "24%" } }, this.t("名称", "Label")),
                h("th", { style: { width: "92px" } }, this.t("状态", "Active")),
                h("th", { style: { width: "62px" } }, this.t("类型", "Type")),
                h("th", this.t("地址", "Address")),
                h("th", { style: { width: "60px" } }, this.t("端口", "Port")),
                h("th", { style: { width: this.activeSubTab === "node" ? "180px" : "124px" } }, this.t("操作", "Actions"))
              ])]),
              h("tbody", this.visibleNodes.length ? this.visibleNodes.map(function (n) {
                var isCur = cfg.main_node === n.id;
                var isBalOn = !!(cfg.balancer_strategy && cfg.balancer_strategy !== "disabled");
                var actBtnStyle = { padding: "0 7px", marginRight: "4px", fontSize: "12px" };
                return h("tr", { class: isCur ? "active-row" : "" }, [
                  h("td", [h("div", { class: "xrgl-node-name", style: { maxWidth: "100%" }, attrs: { title: n.label } }, n.label)]),
                  h("td", { style: { whiteSpace: "nowrap" } }, [
                    n.subscription_missing === "1"
                      ? h("span", { class: "xrgl-badge", style: { color: "#c46b15" } }, (isCur ? self.t("\u5f53\u524d / ", "Current / ") : "") + self.t("\u8ba2\u9605\u5df2\u79fb\u9664", "Removed from subscription"))
                      : isCur
                      ? h("span", { class: "xrgl-badge ok" }, "● " + self.t("当前", "Current"))
                      : h("button", { class: "xrgl-btn sm primary", style: { padding: "0 8px" }, on: { click: function () { self.doActivateNode(n.id); } } }, isBalOn ? self.t("添加并切换", "Add & Switch") : self.t("切换", "Switch"))
                  ]),
                  h("td", [h("span", {
                    class: "xrgl-proto",
                    style: n.type === "chain" ? { background: "rgba(139,92,246,0.14)", color: "#7c3aed", borderColor: "rgba(139,92,246,0.32)" } : {}
                  }, n.type === "shadowsocks" ? "SS" : (n.type === "hysteria2" ? "HY2" : (n.type === "chain" ? "CHAIN" : (n.type || "NODE"))))]),
                  h("td", [h("div", {
                    class: "xrgl-addr",
                    style: { maxWidth: "100%" },
                    attrs: { title: n.type === "chain" ? ((self.nodeMap[n.dialer_proxy] || n.dialer_proxy || "?") + " → " + (self.nodeMap[n.chain_exit_node] || n.chain_exit_node || "?")) : n.address }
                  }, n.type === "chain" ? ((self.nodeMap[n.dialer_proxy] || n.dialer_proxy || "?") + " → " + (self.nodeMap[n.chain_exit_node] || n.chain_exit_node || "?")) : n.address)]),
                  h("td", { style: { fontVariantNumeric: "tabular-nums" } }, n.type === "chain" ? "-" : n.port),
                  h("td", { style: { whiteSpace: "nowrap" } }, [
                    n.type !== "chain" ? h("button", { class: "xrgl-btn ghost sm", style: actBtnStyle, on: { click: function () { var link = buildShareLink(n); if (!link) self.toast(self.t("该节点类型暂不支持二维码", "QR not supported")); else self.openQr(n.label, link); } } }, self.t("二维码", "QR")) : null,
                    h("button", { class: "xrgl-btn ghost sm", style: self.activeSubTab === "node" ? actBtnStyle : { padding: "0 7px", marginRight: 0, fontSize: "12px" }, on: { click: function () { self.openNodeModal(n); } } }, self.t("编辑", "Edit")),
                    self.activeSubTab === "node" ? h("button", { class: "xrgl-btn ghost danger sm", style: { padding: "0 7px", marginRight: 0, fontSize: "12px" }, on: { click: function () { self.callRpc("delete_node", { id: n.id }).then(function (r) { if (r && r.ok === false) { self.toast(r.error || self.t("删除失败", "Delete failed")); return; } self.toast(r && r.hot ? self.t("节点已热删除（无重启）", "Node hot-removed") : self.t("节点已删除", "Node deleted")); self.loadAll(); }).catch(function () { self.toast(self.t("删除失败", "Delete failed")); }); } } }, self.t("删除", "Del")) : null
                  ])
                ]);
              }) : [h("tr", [h("td", { attrs: { colspan: 6 }, class: "xrgl-empty" }, this.t("暂无节点", "No nodes"))])])
            ])
          ])
        ]);

      var homeView = h("div", [
        renderGeoWarnBanner(),
        h("div", { class: "xrgl-grid2", style: { marginBottom: isBalActive ? "10px" : "12px" } }, [leftCard, rightCard]),
        poolBar,
        subTabsBar,
        subPanel
      ]);

      /* Routing & DNS Tab — 3 semantic groups inside one clean card */
      var mkDnsTile = function (title, valKey, placeholder, presetOpts) {
        return h("div", {
          style: {
            padding: "9px 11px",
            borderRadius: "8px",
            background: "var(--card-bg, #fff)",
            border: "1px solid var(--border-color, rgba(128,128,128,0.16))",
            display: "flex",
            flexDirection: "column",
            gap: "6px",
            minWidth: 0
          }
        }, [
          h("div", { class: "xrgl-row", style: { justifyContent: "space-between", gap: "6px", flexWrap: "nowrap" } }, [
            h("span", { style: { fontSize: "12px", fontWeight: 600, color: "var(--text-regular, inherit)", whiteSpace: "nowrap" } }, title),
            h("select", {
              style: {
                fontSize: "11.5px", color: "var(--primary, #5272f7)", background: "transparent",
                border: "none", outline: "none", cursor: "pointer", padding: "0 2px", textAlign: "right", maxWidth: "100px"
              },
              domProps: { value: "__" },
              on: { change: function (e) { if (e.target.value !== "__") self.dnsForm[valKey] = e.target.value; e.target.value = "__"; } }
            }, [h("option", { attrs: { value: "__" } }, self.t("快速预设", "Preset"))].concat(
              presetOpts.map(function (o) { return h("option", { attrs: { value: o[0] } }, o[1]); })
            ))
          ]),
          h("input", {
            class: "xrgl-input",
            style: { fontSize: "12.5px", padding: "5px 8px" },
            attrs: { placeholder: placeholder },
            domProps: { value: self.dnsForm[valKey] },
            on: { input: function (e) { self.dnsForm[valKey] = e.target.value; } }
          })
        ]);
      };
      var mkToggleCell = function (checked, label, tip, onChange) {
        return h("label", {
          style: { display: "inline-flex", alignItems: "center", gap: "7px", cursor: "pointer", fontSize: "12.5px", userSelect: "none", whiteSpace: "nowrap" },
          attrs: { title: tip || "" }
        }, [
          sw(checked, onChange),
          h("span", label)
        ]);
      };
      var grpBoxStyle = {
        display: "flex", flexDirection: "column", gap: "10px",
        padding: "11px 14px", borderRadius: "8px",
        background: "rgba(128,128,128,0.038)",
        border: "1px solid var(--border-color, rgba(128,128,128,0.13))"
      };
      var grpTitleStyle = { fontSize: "12px", fontWeight: 600, color: "var(--text-weak, #64748b)", letterSpacing: "0.2px" };

      var routingView = h("div", [
        isGlobal ? h("div", { class: "xrgl-alert" }, this.t("当前为全局模式：所有非局域网流量均使用内置全局配置，请在首页切换为代理模式以编辑分流规则。", "Global Mode is active: switch to Proxy Mode on Home to edit routing rules.")) : null,
        renderGeoWarnBanner(),
        !isGlobal ? h("div", { class: "xrgl-card", style: { marginBottom: "14px", padding: "12px 16px" } }, [
          h("div", { class: "xrgl-row" }, [
            h("strong", { style: { fontSize: "13px", whiteSpace: "nowrap" } }, this.t("分流与 IP 查询：", "Routing & IP Lookup:")),
            h("input", {
              class: "xrgl-input", style: { flex: 1, minWidth: "180px", maxWidth: "340px" },
              attrs: { placeholder: "https://www.google.com/ or 114.114.114.114" },
              domProps: { value: this.lookupInput },
              on: { input: function (e) { self.lookupInput = e.target.value; }, keydown: function (e) { if (e.key === "Enter") self.doLookup("match"); } }
            }),
            h("button", { class: "xrgl-btn primary sm", on: { click: function () { self.doLookup("match"); } } }, this.t("匹配规则", "Match Rules")),
            h("button", { class: "xrgl-btn sm", on: { click: function () { self.doLookup("direct_dns"); } } }, this.t("直连 DNS 查询 IP", "Direct DNS Lookup")),
            h("button", { class: "xrgl-btn sm", on: { click: function () { self.doLookup("proxy_dns"); } } }, this.t("代理 DNS 查询 IP", "Proxy DNS Lookup"))
          ]),
          this.lookupLines.length ? h("div", { style: { fontSize: "12.5px", lineHeight: 1.65 } }, this.lookupLines.map(function (l) { return h("div", l); })) : null
        ]) : null,
        h("div", { class: "xrgl-card", style: { marginBottom: "14px", gap: "12px", padding: "14px 16px" } }, [
          h("div", { class: "xrgl-card-head", style: { marginBottom: "0", paddingBottom: "10px" } }, [
            h("span", this.t("DNS 与网络设置", "DNS & Network Settings")),
            h("button", { class: "xrgl-btn primary sm", attrs: { disabled: isGlobal }, on: { click: this.doSaveDnsAdv } }, this.t("保存并应用", "Save & Apply"))
          ]),

          /* Group 1: DNS Resolution */
          h("div", { style: grpBoxStyle }, [
            h("div", { class: "xrgl-row", style: { justifyContent: "space-between", gap: "12px", flexWrap: "wrap" } }, [
              h("span", { style: grpTitleStyle }, this.t("DNS 解析", "DNS Resolution")),
              h("div", { class: "xrgl-row", style: { gap: "16px", flexWrap: "wrap" } }, [
                mkToggleCell(this.dnsForm.dns_redirect === "1", this.t("DNS 劫持", "DNS Redirect"), this.t("将局域网 DNS 请求统一交由 Xray 分流解析", "Redirect LAN DNS queries to Xray"), function (v) { self.dnsForm.dns_redirect = v ? "1" : "0"; }),
                mkToggleCell(this.dnsForm.proxy_dns_ipv4_only === "1", this.t("代理 DNS 仅解析 IPv4", "Proxy DNS IPv4 Only"), this.t("代理域名只返回 A 记录，避免境外节点无 IPv6 导致超时", "Return IPv4 only for proxy domains"), function (v) { self.dnsForm.proxy_dns_ipv4_only = v ? "1" : "0"; })
              ])
            ]),
            h("div", { class: "xrgl-grid-3c", style: { gridTemplateColumns: "repeat(3, minmax(0, 1fr))" } }, [
              mkDnsTile(this.t("直连 DNS (ECS)", "Direct DNS (ECS)"), "direct_dns", this.t("留空自动使用 WAN DNS", "Empty = Auto WAN"), [
                ["", this.t("自动 WAN DNS", "Auto WAN DNS")],
                ["223.5.5.5", "Aliyun 223.5.5.5"],
                ["https://223.5.5.5/dns-query", "Aliyun DoH"],
                ["119.29.29.29", "DNSPod 119.29.29.29"],
                ["https://1.12.12.12/dns-query", "DNSPod DoH"]
              ]),
              mkDnsTile(this.t("代理 DNS (无ECS)", "Proxy DNS (No ECS)"), "proxy_dns", "https://1.1.1.1/dns-query", [
                ["https://1.1.1.1/dns-query", "Cloudflare DoH"],
                ["https://8.8.8.8/dns-query", "Google DoH"],
                ["https://9.9.9.9/dns-query", "Quad9 DoH"],
                ["https://94.140.14.14/dns-query", "AdGuard DoH"]
              ]),
              mkDnsTile(this.t("兜底 DNS (ECS)", "Fallback DNS (ECS)"), "fallback_dns", "https://8.8.8.8/dns-query", [
                ["https://8.8.8.8/dns-query", this.t("Google DoH (白名单)", "Google DoH (Whitelist)")],
                ["https://9.9.9.11/dns-query", this.t("Quad9 ECS (白名单)", "Quad9 ECS (Whitelist)")],
                ["223.5.5.5", this.t("阿里 DNS (黑名单)", "Aliyun (Blacklist)")],
                ["", this.t("WAN DNS (黑名单)", "WAN DNS (Blacklist)")]
              ])
            ]),
            h("div", { class: "xrgl-row", style: { gap: "10px", flexWrap: "wrap", alignItems: "center" } }, [
              h("span", { style: { fontSize: "12px", color: "var(--text-weak, #64748b)", whiteSpace: "nowrap" } }, this.t("客户端子网 (ECS)", "Client Subnet (ECS)")),
              h("input", { class: "xrgl-input", style: { width: "260px", maxWidth: "100%", background: "var(--card-bg, #fff)", fontSize: "12.5px", padding: "5px 8px" }, attrs: { placeholder: this.t("留空自动获取 WAN IPv4；填 off 关闭", "Empty = Auto WAN IPv4; 'off' = Disable") }, domProps: { value: this.dnsForm.client_subnet }, on: { input: function (e) { self.dnsForm.client_subnet = e.target.value; } } }),
              h("span", { style: { flex: 1, textAlign: "center", fontSize: "11.5px", color: "var(--text-weak, #64748b)" } }, this.t("向直连/兜底 DNS 上报客户端 IP 段，便于返回就近 CDN 节点", "Send client IP subnet to Direct/Fallback DNS for optimal CDN routing"))
            ])
          ]),

          /* Group 1.5: Static Hosts (right above FakeDNS) */
          h("div", { style: grpBoxStyle }, [
            h("div", { class: "xrgl-row", style: { justifyContent: "space-between", gap: "10px", flexWrap: "wrap" } }, [
              h("div", { class: "xrgl-row", style: { gap: "10px" } }, [
                h("span", { style: grpTitleStyle }, this.t("静态 Hosts", "Static Hosts")),
                sw(this.dnsForm.static_hosts_enabled === "1", function (v) { self.dnsForm.static_hosts_enabled = v ? "1" : "0"; })
              ]),
              h("span", { style: { flex: 1, textAlign: "center", fontSize: "11.5px", color: "var(--text-weak, #64748b)" } }, this.t("每行一条：域名 IP（如 nas.home 192.168.8.10）", "One per line: domain ip (e.g. nas.home 192.168.8.10)"))
            ]),
            this.dnsForm.static_hosts_enabled === "1" ? h("textarea", {
              class: "xrgl-textarea",
              style: { background: "var(--card-bg, #fff)", fontFamily: "Consolas, Monaco, monospace", fontSize: "12.5px" },
              attrs: { rows: 3, placeholder: "nas.home 192.168.8.10" },
              domProps: { value: this.dnsForm.staticHostsText },
              on: { input: function (e) { self.dnsForm.staticHostsText = e.target.value; } }
            }) : null
          ]),

          /* Group 2: FakeDNS Acceleration (switch + detail all in one self-contained box) */
          h("div", {
            style: {
              display: "flex", flexDirection: "column", gap: "10px",
              padding: "11px 14px", borderRadius: "8px",
              background: this.dnsForm.fakedns_enabled === "1" ? "rgba(82,114,247,0.045)" : "rgba(128,128,128,0.038)",
              border: this.dnsForm.fakedns_enabled === "1" ? "1px solid rgba(82,114,247,0.22)" : "1px solid var(--border-color, rgba(128,128,128,0.13))"
            }
          }, [
            h("div", { class: "xrgl-row", style: { justifyContent: "space-between", gap: "10px", flexWrap: "wrap" } }, [
              h("div", { class: "xrgl-row", style: { gap: "10px" } }, [
                h("span", { style: { fontSize: "12px", fontWeight: 600, color: this.dnsForm.fakedns_enabled === "1" ? "var(--primary, #5272f7)" : "var(--text-weak, #64748b)" } }, this.t("FakeDNS 加速", "FakeDNS")),
                sw(this.dnsForm.fakedns_enabled === "1", function (v) { self.dnsForm.fakedns_enabled = v ? "1" : "0"; })
              ]),
              h("span", { style: { flex: 1, textAlign: "center", fontSize: "11.5px", color: "var(--text-weak, #64748b)" } }, this.t("命中下方范围的境外域名立即返回虚拟 IP，降低 DNS 延迟", "Instantly return virtual IPs for matched proxy domains"))
            ]),
            this.dnsForm.fakedns_enabled === "1" ? h("div", { class: "xrgl-grid-3c", style: { gridTemplateColumns: "repeat(3, minmax(0, 1fr))" } }, [
              h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                h("span", { class: "xrgl-field-lbl" }, "IPv4 Pool"),
                h("input", { class: "xrgl-input", style: { background: "var(--card-bg, #fff)" }, attrs: { placeholder: "198.18.0.0/15" }, domProps: { value: this.dnsForm.fakedns_pool_v4 }, on: { input: function (e) { self.dnsForm.fakedns_pool_v4 = e.target.value; } } })
              ]),
              h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                h("span", { class: "xrgl-field-lbl" }, "IPv6 Pool"),
                h("input", { class: "xrgl-input", style: { background: "var(--card-bg, #fff)" }, attrs: { placeholder: "fc00::/18" }, domProps: { value: this.dnsForm.fakedns_pool_v6 }, on: { input: function (e) { self.dnsForm.fakedns_pool_v6 = e.target.value; } } })
              ]),
              h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                h("span", { class: "xrgl-field-lbl" }, this.t("映射池大小 (Pool Size)", "Pool Size")),
                h("input", { class: "xrgl-input", style: { background: "var(--card-bg, #fff)" }, attrs: { placeholder: "65535" }, domProps: { value: this.dnsForm.fakedns_pool_size }, on: { input: function (e) { self.dnsForm.fakedns_pool_size = e.target.value; } } })
              ])
            ]) : null,
            this.dnsForm.fakedns_enabled === "1" ? h("div", { class: "xrgl-grid-geo", style: { marginBottom: 0 } }, [
              h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                h("span", { class: "xrgl-field-lbl" }, "FakeDNS GeoSite"),
                renderGeoPickerObj(this.dnsForm, "fakednsGeoText", this.t("例如 geolocation-!cn, gfw", "e.g. geolocation-!cn"), "geosite")
              ]),
              h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                h("span", { class: "xrgl-field-lbl" }, this.t("FakeDNS 自定义域名（可选）", "FakeDNS Custom Domains (Optional)")),
                h("textarea", { class: "xrgl-textarea", style: { flex: 1, minHeight: "72px", background: "var(--card-bg, #fff)", fontFamily: "Consolas, Monaco, monospace", fontSize: "12.5px" }, attrs: { rows: 3, placeholder: "example.com\nfull:a.example.com" }, domProps: { value: this.dnsForm.fakednsDomainsText }, on: { input: function (e) { self.dnsForm.fakednsDomainsText = e.target.value; } } })
              ])
            ]) : null
          ]),

          /* Group 3: Transparent Proxy & Network */
          h("div", { style: grpBoxStyle }, [
            h("span", { style: grpTitleStyle }, this.t("透明代理与网络", "Transparent Proxy & Network")),
            h("div", { class: "xrgl-row", style: { gap: "18px", flexWrap: "wrap", alignItems: "center" } }, [
              h("div", { class: "xrgl-row", style: { gap: "8px", flexWrap: "nowrap" } }, [
                h("span", { style: { fontSize: "12.5px", color: "var(--text-weak, #64748b)", whiteSpace: "nowrap" } }, this.t("代理协议", "Protocol")),
                h("select", { class: "xrgl-select", style: { width: "175px", background: "var(--card-bg, #fff)", padding: "4px 8px", fontSize: "12.5px" }, domProps: { value: this.dnsForm.proxy_protocol }, on: { change: function (e) { self.dnsForm.proxy_protocol = e.target.value; } } }, [
                  h("option", { attrs: { value: "tcp_udp" } }, this.t("TCP + UDP（默认）", "TCP + UDP (Default)")),
                  h("option", { attrs: { value: "tcp" } }, this.t("仅 TCP（UDP 直连）", "TCP Only (UDP Direct)"))
                ])
              ]),
              mkToggleCell(this.dnsForm.proxy_router_output === "1", this.t("代理路由器本机流量", "Proxy Router Output"), this.t("接管路由器自身发出的出站流量 (OUTPUT)", "Proxy traffic originated by the router itself"), function (v) { self.dnsForm.proxy_router_output = v ? "1" : "0"; }),
              mkToggleCell(this.dnsForm.auto_flush_ct === "1", this.t("重载自动清空 CT", "Auto Flush CT"), this.t("重载服务时自动清理旧连接跟踪表", "Flush conntrack table on reload"), function (v) { self.dnsForm.auto_flush_ct = v ? "1" : "0"; })
            ])
          ])
        ]),
        (function () {
          var allRules = st.rules || [];
          var rsData = (st.rule_subs_data && typeof st.rule_subs_data === "object") ? st.rule_subs_data : {};
          var subStats = rsData.stats || {};
          var subCompiled = rsData.compiled || null;
          var rq = (self.ruleSearch || "").trim().toLowerCase();
          var GEODATA_IDS = { rule_xray_ads: 1, rule_xray_proxy_dom: 1, rule_xray_direct_dom: 1, rule_nft_proxy_ip: 1, rule_nft_direct_ip: 1 };
          var classifyRule = function (r) {
            if (!/^rule_(nft|xray)_/.test(r.id)) return "custom";
            if (GEODATA_IDS[r.id]) return "geodata";
            return "system";
          };
          var matchSearch = function (r) {
            if (!rq) return true;
            var hay = (self.ruleLbl(r.label) + " " + r.label + " " + r.geosite.join(" ") + " " + r.domains.join(" ") + " " + r.geoip.join(" ") + " " + r.ip_cidr.join(" ") + " " + r.port.join(" ")).toLowerCase();
            return hay.indexOf(rq) >= 0;
          };
          var customRules = [], basicRules = [];
          allRules.forEach(function (r) {
            if (!matchSearch(r)) return;
            if (classifyRule(r) === 'custom') customRules.push(r);
            else basicRules.push(r);
          });
          var basicOrder = 'rule_nft_lan rule_nft_block_dot rule_nft_proxy_dns_ip rule_nft_vpn_direct rule_nft_direct_ip rule_nft_quic rule_nft_proxy_ip rule_xray_block_doh rule_xray_block_canary rule_xray_ads rule_xray_proxy_dom rule_xray_direct_dom rule_xray_bt rule_xray_final'.split(' ');
          basicRules.sort(function (a, b) { return basicOrder.indexOf(a.id) - basicOrder.indexOf(b.id); });
          var filteredSubs = (self.ruleSubDraft || []).filter(function (s) {
            if (!rq) return true;
            var hay = (self.ruleLbl(s.label) + " " + s.label + " " + s.policy + " " + (s.url || []).join(" ")).toLowerCase();
            return hay.indexOf(rq) >= 0;
          });
          var subAllCnt = (self.ruleSubDraft || []).length;
          var subOnCnt = (self.ruleSubDraft || []).filter(function (s) { return s.enabled === "1"; }).length;
          var compiledDom = (subCompiled && subCompiled.geosite) ? (subCompiled.geosite.total || 0) : 0;
          var compiledIp = (subCompiled && subCompiled.nft) ? (subCompiled.nft.total || 0) : 0;
          var openRule = function (rule, mode) {
            var r = rule || {};
            var engine = r.engine || "xray";
            var outbound = r.outbound || "proxy-out";
            if (r.action === "nft_reject") outbound = "nft-reject";
            else if (r.action === "dnat") outbound = "nft-dnat";
            else if (r.action === "reject") outbound = "block-out";
            else if (outbound === "preset_main" || outbound === "preset_out_proxy") outbound = "proxy-out";
            if (engine === "nft" && outbound === "auto") outbound = "proxy-out";
            if (engine === "xray" && outbound === "nft-reject") outbound = "block-out";
            if (engine === "xray" && outbound === "nft-dnat") outbound = "proxy-out";
            var dnat = parseRuleDnat(r.dnat_target || "");
            var lines = [];
            if (engine === "xray") {
              lines = (r.geosite || []).map(function (tag) { return "geosite:" + tag; }).concat(r.domains || []);
            }
            lines = lines.concat((r.geoip || []).map(function (tag) { return "geoip:" + tag; }), r.ip_cidr || []);
            var helperType = engine === "nft"
              ? (outbound !== "nft-dnat" && (mode === "geodata" || ((r.geoip || []).length && !(r.ip_cidr || []).length)) ? "geoip" : "ip_cidr")
              : (mode === "geodata" || ((r.geosite || []).length && !(r.domains || []).length) ? "geosite" : "domain");
            self.ruleModal = {
              mode: mode,
              id: r.id || "", label: r.label || "", enabled: r.enabled || "1", engine: engine,
              outbound: outbound, dnatSelf: dnat.self, dnatAddress: dnat.address, dnatPort: dnat.port,
              portText: (r.port || []).join(", "),
              network: (r.network === "tcp" || r.network === "udp") ? r.network : "",
              protocols: (r.protocol || []).map(function (value) { return value.trim().toLowerCase(); }).filter(Boolean),
              contentText: lines.join("\n"), helperType: helperType, helperValue: "",
              geoPickerOpen: false, geoPickerQuery: "",
              useDnsOpt: !!((r.dns_server && r.dns_server !== "auto") || r.dns_fallback === "1" || (r.dns_expected_geoip || []).length),
              dns_server: r.dns_server || "auto", dns_fallback: r.dns_fallback || "0",
              dns_geoip_match: r.dns_geoip_match || "1",
              expGeoText: (r.dns_expected_geoip || []).join(","),
              hasRuleFile: !!((engine === "xray" && r.rule_list_path) || (r.rule_list_url || []).length),
              saving: false
            };
          };
          var renderRuleRow = function (r, mode, rowIdx, rowTotal) {
            var isPreset = /^rule_(nft|xray)_/.test(r.id);
            var isGeoRow = (mode === "geodata");
            var effEn = isGeoRow ? (self.geoRuleDraft && self.geoRuleDraft[r.id] !== undefined ? self.geoRuleDraft[r.id] : r.enabled) : r.enabled;
            var allConds = [].concat(r.geosite.map(function (x) { return "geosite:" + x; }), r.domains, r.geoip.map(function (x) { return "geoip:" + x; }), r.ip_cidr, r.port.map(function (x) { return "port:" + x; }), r.protocol.map(function (x) { return "proto:" + x; }));
            var sum = allConds.slice(0, 4).join(", ") + (allConds.length > 4 ? (" (+" + (allConds.length - 4) + ")") : "");
            var isNftDnat = (r.action === "dnat" || r.outbound === "nft-dnat");
            var isNftRej = (r.action === "nft_reject" || r.outbound === "nft-reject");
            var isDrop = (r.action === "reject" || r.outbound === "block-out");
            var action = isNftDnat ? "nft-dnat" : isNftRej ? "nft-reject" : isDrop ? "block-out" :
              (r.outbound === "preset_main" || r.outbound === "preset_out_proxy" ? "proxy-out" : r.outbound);
            var policy = routingPolicies(r.engine).find(function (item) { return item[0] === action; });
            var details = isNftDnat
              ? (String(r.dnat_target || "").replace(/^self\b/i, self.t("源设备 (self)", "Sender (self)")) || "–")
              : (policy ? "" : nodeLabel(h, self.nodeMap[action] || action));
            var engBadge = h("span", { class: "xrgl-proto", style: r.engine === "nft" ? { background: "rgba(191,135,0,0.14)", color: "#9a6700", borderColor: "rgba(191,135,0,0.35)" } : {} }, r.engine === "nft" ? "NFT" : "XRAY");
            var geoBusy = self.geoSaving || !!self.updatingRes.geoip || !!self.updatingRes.geosite;
            return h("tr", { class: effEn !== "1" ? "disabled-row" : "" }, [
              h("td", { style: { fontWeight: 500, whiteSpace: mode === "custom" ? "nowrap" : "normal" } }, [
                engBadge,
                " ",
                h("span", self.ruleLbl(r.label))
              ]),
              h("td", { class: "xrgl-col-enable" }, [sw(effEn === "1", function (v) {
                if (isGeoRow) {
                  self.$set(self.geoRuleDraft, r.id, v ? "1" : "0");
                  self.geoDirty = true;
                  return;
                }
                self.callRpc("toggle_rule", { id: r.id, enabled: v ? "1" : "0" }).then(function (res) {
                  if (res && res.ok === false) { self.toast(res.error || self.t("操作失败", "Action failed")); return; }
                  self.toast(self.t(v ? "规则已启用" : "规则已停用", v ? "Rule enabled" : "Rule disabled") + self.applyModeHint(res && res.apply_mode));
                  self.loadAll();
                }).catch(function () { self.toast(self.t("操作失败", "Action failed")); });
              }, isGlobal || (isGeoRow && geoBusy), self.t("启用", "Enable") + " · " + self.ruleLbl(r.label))]),
              h("td", [h("div", { class: "xrgl-addr", style: { maxWidth: mode === "custom" ? "340px" : "100%" }, attrs: { title: allConds.join(", ") || "-" } }, sum || "-")]),
              h("td", [h("div", { class: "xrgl-policy-cell" }, [
                h("span", { class: "xrgl-badge " + (policy ? policy[2] : "purple") }, policy ? policy[1] : policyLabels.dedicated),
                details ? h("span", { class: "xrgl-policy-detail" }, [details]) : null
              ])]),
              h("td", { class: "xrgl-col-actions" }, [
                (!isPreset && mode === "custom" && rowTotal > 1) ? h("button", { class: "xrgl-btn ghost sm", style: { padding: "0 6px" }, attrs: { disabled: isGlobal || rowIdx === 0, title: self.t("上移", "Move up") }, on: { click: function () { self.doMoveRule(r.id, "up"); } } }, "↑") : null,
                (!isPreset && mode === "custom" && rowTotal > 1) ? h("button", { class: "xrgl-btn ghost sm", style: { padding: "0 6px" }, attrs: { disabled: isGlobal || rowIdx >= rowTotal - 1, title: self.t("下移", "Move down") }, on: { click: function () { self.doMoveRule(r.id, "down"); } } }, "↓") : null,
                h("button", { class: "xrgl-btn ghost sm", attrs: { disabled: isGlobal }, on: { click: function () { openRule(r, mode); } } }, self.t("编辑", "Edit")),
                !isPreset ? h("button", { class: "xrgl-btn ghost danger sm", attrs: { disabled: isGlobal }, on: { click: function () { self.callRpc("delete_rule", { id: r.id }).then(function (res) { if (res && res.ok === false) self.toast(res.error || self.t("删除失败", "Delete failed")); else { self.toast(self.t("规则已删除", "Rule deleted") + self.applyModeHint(res && res.apply_mode)); self.loadAll(); } }).catch(function () { self.toast(self.t("删除失败", "Delete failed")); }); } } }, self.t("删除", "Del")) : null
              ].filter(Boolean))
            ]);
          };
          var renderRuleTable = function (rows, mode, emptyTxt) {
            var basic = mode === null;
            return h("div", { class: "xrgl-table-wrap full" + (basic ? " xrgl-basic-wrap" : "") }, [
              h("table", { class: "xrgl-table" + (basic ? " xrgl-basic" : "") }, [
                h("thead", [h("tr", [
                  h("th", self.t("规则", "Rule")),
                  h("th", { class: "xrgl-col-enable" }, self.t("启用", "Enable")),
                  h("th", self.t("匹配规则", "Match Rules")),
                  h("th", { style: basic ? {} : { width: "180px" } }, policyLabels.policy),
                  h("th", { class: "xrgl-col-actions", style: basic ? {} : { width: "160px" } }, self.t("操作", "Actions"))
                ])]),
                h("tbody", rows.length ? rows.map(function (r, idx) { return renderRuleRow(r, mode || classifyRule(r), idx, rows.length); }) : [
                  h("tr", [h("td", { attrs: { colspan: 5 }, class: "xrgl-empty" }, emptyTxt)])
                ])
              ])
            ]);
          };
          var renderRuleSubTable = function (subs) {
            return h("div", { class: "xrgl-table-wrap full" }, [
              h("table", { class: "xrgl-table" }, [
                h("thead", [h("tr", [
                  h("th", self.t("订阅规则名称", "Subscription Rule")),
                  h("th", { class: "xrgl-col-enable" }, self.t("启用", "Enable")),
                  h("th", { style: { width: "172px" } }, self.t("策略", "Policy")),
                  h("th", { class: "xrgl-col-actions", style: { width: "196px" } }, self.t("操作", "Actions"))
                ])]),
                h("tbody", subs.length ? subs.map(function (s) {
                  var sst = subStats[s.id];
                  var meta = "";
                  if (sst && sst.cached) {
                    var mp = [];
                    if (sst.domains) mp.push(sst.domains + self.t(" 域名", " dom"));
                    if (sst.ips) mp.push(sst.ips + " IP");
                    if (mp.length) meta = " · " + mp.join(" / ");
                  } else if (s.enabled === "1") {
                    meta = " · " + self.t("待拉取", "pending");
                  }
                  return h("tr", { class: s.enabled !== "1" ? "disabled-row" : "" }, [
                    h("td", { attrs: { title: (s.url || []).join("\n") } }, [
                      h("span", { style: { fontWeight: 500 } }, self.ruleLbl(s.label)),
                      meta ? h("span", { style: { fontSize: "11.5px", color: "var(--text-weak, #64748b)" } }, meta) : null
                    ]),
                    h("td", { class: "xrgl-col-enable" }, [sw(s.enabled === "1", function (v) {
                      s.enabled = v ? "1" : "0";
                      self.ruleSubDirty = true;
                    }, isGlobal || self.updatingRuleSubs, self.t("启用", "Enable") + " · " + self.ruleLbl(s.label))]),
                    h("td", [
                      outboundSelect(subPolicies, s.policy, function (value) {
                        s.policy = value;
                        self.ruleSubDirty = true;
                      }, { disabled: isGlobal || self.updatingRuleSubs, "aria-label": policyLabels.policy + " · " + self.ruleLbl(s.label) },
                      { height: "28px", fontSize: "12px", padding: "0 8px", width: "156px" })
                    ]),
                    h("td", { class: "xrgl-col-actions" }, [
                      h("button", {
                        class: "xrgl-btn ghost sm",
                        attrs: { disabled: !s.id || isGlobal },
                        on: { click: function () { self.openSubPreview(s); } }
                      }, self.t("预览", "Preview")),
                      h("button", {
                        class: "xrgl-btn ghost sm",
                        attrs: { disabled: isGlobal || self.updatingRuleSubs },
                        on: { click: function () { self.openSubEdit(s); } }
                      }, self.t("编辑", "Edit")),
                      h("button", {
                        class: "xrgl-btn ghost danger sm",
                        attrs: { disabled: isGlobal || self.updatingRuleSubs },
                        on: {
                          click: function () {
                            if (s.id) self.ruleSubDeletedIds.push(s.id);
                            self.ruleSubDraft = self.ruleSubDraft.filter(function (x) { return x !== s; });
                            self.ruleSubDirty = true;
                          }
                        }
                      }, self.t("删除", "Del"))
                    ])
                  ]);
                }) : [
                  h("tr", [h("td", { attrs: { colspan: 4 }, class: "xrgl-empty" }, self.t("当前搜索无匹配的订阅规则", "No matching subscription rules"))])
                ])
              ])
            ]);
          };
          var subSecHeadStyle = {
            display: "flex", alignItems: "center", justifyContent: "space-between", gap: "8px", flexWrap: "wrap",
            padding: "8px 12px", borderRadius: "8px",
            background: "rgba(128,128,128,0.045)",
            border: "1px solid var(--border-color, rgba(128,128,128,0.13))"
          };
          return h("div", { class: "xrgl-card", style: { gap: "12px", padding: "14px 16px" } }, [
            /* Unified Rules Card Header + Search */
            h("div", { class: "xrgl-card-head", style: { marginBottom: "0", paddingBottom: "10px", flexWrap: "wrap", gap: "10px" } }, [
              h("div", { class: "xrgl-row", style: { gap: "10px", flexWrap: "wrap" } }, [
                h("span", self.t("分流规则", "Routing Rules")),
                h("span", { style: { fontSize: "11.5px", fontWeight: 400, color: "var(--text-weak, #64748b)" } }, self.t("先匹配 NFT，进入 Xray 后再按其规则匹配", "NFT runs first, then Xray for intercepted traffic"))
              ]),
              h("div", { class: "xrgl-row", style: { gap: "8px", flexWrap: "wrap" } }, [
                h("input", {
                  class: "xrgl-input",
                  style: { width: "220px", fontSize: "12.5px", padding: "5px 9px" },
                  attrs: { type: "search", placeholder: self.t("搜索规则、域名、GeoSite...", "Search rules, domains...") },
                  domProps: { value: self.ruleSearch },
                  on: { input: function (e) { self.ruleSearch = e.target.value; } }
                }),
                h("button", {
                  class: "xrgl-btn primary sm",
                  style: { flexShrink: 0 },
                  attrs: { disabled: isGlobal },
                  on: { click: function () { openRule(null, "custom"); } }
                }, "+ " + self.t("新增自定义规则", "Add Custom Rule"))
              ])
            ]),

            /* Section 1: My Custom Rules */
            h("div", { style: { display: "flex", flexDirection: "column", gap: "8px" } }, [
              h("div", { style: subSecHeadStyle }, [
                h("div", { class: "xrgl-row", style: { gap: "8px" } }, [
                  h("span", { style: { fontSize: "12.5px", fontWeight: 600 } }, self.t("① 我的自定义分流", "1. Custom Rules")),
                  h("span", { class: "xrgl-badge purple" }, self.t("最高优先级 · 切地区不丢失", "Top Priority · Persistent"))
                ])
              ]),
              renderRuleTable(customRules, "custom", self.t("暂无自定义规则，点击右上角新增或在「DNS 日志」中一键添加", "No custom rules yet. Click Add or quick-assign from DNS Logs."))
            ]),

            /* Section 2: Subscription Rules (Compiled 3-Bucket GeoData .dat + Kernel NFT) */
            h("div", { style: { display: "flex", flexDirection: "column", gap: "8px" } }, [
              h("div", { style: subSecHeadStyle }, [
                h("div", { class: "xrgl-row", style: { gap: "8px", flexWrap: "wrap" } }, [
                  h("span", { style: { fontSize: "12.5px", fontWeight: 600 } }, self.t("② 订阅规则", "2. Subscription Rules")),
                  h("span", { class: "xrgl-badge ok" },
                    self.t("GeoData + NFT · 已启用 " + subOnCnt + " / " + subAllCnt, "GeoData + NFT · " + subOnCnt + " / " + subAllCnt + " active") +
                    ((compiledDom || compiledIp) ? self.t(" · 已编译 " + compiledDom + " 域名 / " + compiledIp + " IP", " · " + compiledDom + " dom / " + compiledIp + " ip") : ""))
                ]),
                h("div", { class: "xrgl-row", style: { gap: "6px" } }, [
                  h("button", {
                    class: "xrgl-btn sm",
                    attrs: { disabled: isGlobal || self.updatingRuleSubs },
                    on: { click: function () { self.openSubEdit(null); } }
                  }, "+ " + self.t("添加", "Add")),
                  h("button", {
                    class: "xrgl-btn sm",
                    attrs: { disabled: isGlobal || self.updatingRuleSubs },
                    on: { click: function () { self.doSaveRuleSubs(true); } }
                  }, self.updatingRuleSubs ? "..." : self.t("更新全部", "Update All")),
                  h("button", {
                    class: "xrgl-btn sm " + (self.ruleSubDirty ? "success" : "primary"),
                    attrs: { disabled: isGlobal || self.updatingRuleSubs || !self.ruleSubDirty },
                    on: { click: function () { self.doSaveRuleSubs(false); } }
                  }, self.updatingRuleSubs ? self.t("编译中...", "Compiling...") : self.t("保存并应用", "Save & Apply"))
                ])
              ]),
              renderRuleSubTable(filteredSubs)
            ]),

            /* Section 3: Basic routing */
            h("div", { style: { display: "flex", flexDirection: "column", gap: "8px" } }, [
              h("div", { style: subSecHeadStyle }, [
                h("div", { class: "xrgl-row", style: { gap: "8px" } }, [
                  h("span", { style: { fontSize: "12.5px", fontWeight: 600 } }, self.t("③ 基础分流设置", "3. Basic Routing Settings")),
                  h("span", { class: "xrgl-badge info" }, self.t("GeoData · 网络保护 · 兜底", "GeoData · Protection · Fallback"))
                ]),
                h("div", { class: "xrgl-row", style: { gap: "8px", flexWrap: "wrap" } }, [
                  h("label", { class: "xrgl-row", style: { gap: "5px", margin: 0, fontSize: "12px", flexWrap: "nowrap" } }, [
                    h("span", { style: { color: "var(--text-weak, #64748b)", whiteSpace: "nowrap" } }, "GeoIP:"),
                    h("select", {
                      class: "xrgl-select",
                      style: { width: "auto", maxWidth: "215px", height: "27px", padding: "0 7px", fontSize: "12px" },
                      attrs: { disabled: isGlobal || self.geoSaving || !!self.updatingRes.geoip },
                      domProps: { value: self.geoDraftIpSource },
                      on: {
                        change: function (e) {
                          var val = e.target.value;
                          e.target.value = self.geoDraftIpSource;
                          self.onGeoSourceSelectChange("geoip", val);
                        }
                      }
                    }, GEO_SOURCES_META.geoip.map(function (s) {
                      return h("option", { attrs: { value: s.id } }, self.isZh ? s.label : s.labelEn);
                    })),
                    self.updatingRes.geoip ? h("span", { style: { fontSize: "11.5px", color: "var(--primary, #5272f7)" } }, self.t("下载中...", "Updating...")) : null
                  ]),
                  h("label", { class: "xrgl-row", style: { gap: "5px", margin: 0, fontSize: "12px", flexWrap: "nowrap" } }, [
                    h("span", { style: { color: "var(--text-weak, #64748b)", whiteSpace: "nowrap" } }, "GeoSite:"),
                    h("select", {
                      class: "xrgl-select",
                      style: { width: "auto", maxWidth: "215px", height: "27px", padding: "0 7px", fontSize: "12px" },
                      attrs: { disabled: isGlobal || self.geoSaving || !!self.updatingRes.geosite },
                      domProps: { value: self.geoDraftSiteSource },
                      on: {
                        change: function (e) {
                          var val = e.target.value;
                          e.target.value = self.geoDraftSiteSource;
                          self.onGeoSourceSelectChange("geosite", val);
                        }
                      }
                    }, GEO_SOURCES_META.geosite.map(function (s) {
                      return h("option", { attrs: { value: s.id } }, self.isZh ? s.label : s.labelEn);
                    })),
                    self.updatingRes.geosite ? h("span", { style: { fontSize: "11.5px", color: "var(--primary, #5272f7)" } }, self.t("下载中...", "Updating...")) : null
                  ]),
                  h("button", {
                    class: "xrgl-btn sm " + (self.geoDirty ? "success" : "primary"),
                    attrs: { disabled: isGlobal || self.geoSaving || !!self.updatingRes.geoip || !!self.updatingRes.geosite || !self.geoDirty },
                    on: { click: self.commitGeoSection }
                  }, (self.geoSaving || self.updatingRes.geoip || self.updatingRes.geosite) ? self.t("应用中...", "Applying...") : self.t("保存并应用", "Save & Apply"))
                ])
              ]),
              renderRuleTable(basicRules, null, self.t("无匹配的基础规则", "No matching basic rules"))
            ])
          ]);
        })()
      ]);

      /* Access Control Tab */
      var accessView = h("div", [
        h("div", { class: "xrgl-card", style: { marginBottom: "14px" } }, [
          h("div", { class: "xrgl-card-head" }, [
            h("span", this.t("接口与默认策略", "Interfaces & Default Policy")),
            h("button", { class: "xrgl-btn primary sm", on: { click: this.doSaveControl } }, this.t("保存", "Save"))
          ]),
          h("div", { class: "xrgl-form-row" }, [
            h("span", { class: "xrgl-form-lbl" }, this.t("默认局域网策略", "Default LAN Policy")),
            h("div", { class: "xrgl-form-ctl" }, [
              h("select", { class: "xrgl-select", style: { maxWidth: "320px" }, domProps: { value: this.ctrlForm.lan_proxy_mode }, on: { change: function (e) { self.ctrlForm.lan_proxy_mode = e.target.value; } } }, [
                h("option", { attrs: { value: "disabled" } }, this.t("代理所有设备（下方作为例外）", "Proxy all devices (apply exceptions below)")),
                h("option", { attrs: { value: "listed_only" } }, this.t("仅代理下方列表中的设备", "Proxy only listed devices")),
                h("option", { attrs: { value: "except_listed" } }, this.t("代理除下方列表外的所有设备", "Proxy all except listed"))
              ])
            ])
          ]),
          h("div", { class: "xrgl-form-row" }, [
            h("span", { class: "xrgl-form-lbl" }, this.t("监听局域网接口", "Listen Interfaces")),
            h("div", { class: "xrgl-form-ctl", style: { flexDirection: "column", alignItems: "flex-start", gap: "6px" } }, [
              h("div", { class: "xrgl-pick-pills" }, (st.net_devices || []).map(function (d) {
                var on = (self.ctrlForm.listen_interfaces || []).indexOf(d) >= 0;
                return h("span", {
                  class: "xrgl-pick-pill" + (on ? " on" : ""),
                  on: {
                    click: function () {
                      var arr = (self.ctrlForm.listen_interfaces || []).slice();
                      var idx = arr.indexOf(d);
                      if (idx >= 0) arr.splice(idx, 1); else arr.push(d);
                      self.ctrlForm.listen_interfaces = arr;
                    }
                  }
                }, (on ? "✓ " : "+ ") + d);
              })),
              h("span", { class: "xrgl-hint" }, this.t("留空则监听全部局域网接口；例如仅选 br-lan 可排除访客 Wi-Fi。", "Leave empty for all LAN interfaces; e.g. select br-lan only to exclude Guest Wi-Fi."))
            ])
          ]),
          h("div", { class: "xrgl-form-row", style: { marginBottom: 0 } }, [
            h("span", { class: "xrgl-form-lbl" }, this.t("绑定出口接口", "Bind WAN Interface")),
            h("div", { class: "xrgl-form-ctl" }, [
              h("select", { class: "xrgl-select", style: { maxWidth: "240px" }, domProps: { value: this.ctrlForm.bind_interface }, on: { change: function (e) { self.ctrlForm.bind_interface = e.target.value; } } },
                [h("option", { attrs: { value: "" } }, this.t("自动（留空）", "Auto (empty)"))].concat((st.net_devices || []).map(function (d) { return h("option", { attrs: { value: d } }, d); })))
            ])
          ])
        ]),
        h("div", { class: "xrgl-card" }, [
          h("div", { class: "xrgl-card-head" }, [
            h("span", this.t("局域网设备控制", "LAN Device Control")),
            h("button", {
              class: "xrgl-btn primary sm",
              on: { click: function () { self.lanModal = { id: "", label: "", enabled: "1", target: "", mode: "bypass", outbound: "", outbound_global: "0" }; } }
            }, "+ " + this.t("添加设备规则", "Add Device"))
          ]),
          h("div", { class: "xrgl-table-wrap full" }, [
            h("table", { class: "xrgl-table" }, [
              h("thead", [h("tr", [
                h("th", this.t("设备名称", "Device")),
                h("th", { class: "xrgl-col-enable" }, this.t("启用", "Enable")),
                h("th", "MAC / IP"),
                h("th", this.t("策略", "Policy")),
                h("th", this.t("静态租约", "DHCP")),
                h("th", { class: "xrgl-col-actions" }, this.t("操作", "Actions"))
              ])]),
              h("tbody", (st.lan_hosts && st.lan_hosts.length) ? st.lan_hosts.map(function (lh) {
                var pi = devicePolicies.find(function (item) { return item[0] === lh.mode; }) || [lh.mode, lh.mode, "muted"];
                var outbound = ["preset_main", "preset_out_proxy"].includes(lh.outbound) ? "proxy-out" : lh.outbound;
                var dedicatedNode = outbound === "proxy-out" ? self.t("主代理", "Main Proxy") : (self.nodeMap[outbound] || outbound);
                return h("tr", { class: lh.enabled !== "1" ? "disabled-row" : "" }, [
                  h("td", { style: { fontWeight: 500 } }, lh.label || self.t("未命名设备", "Unnamed")),
                  h("td", { class: "xrgl-col-enable" }, [sw(lh.enabled === "1", function (v) { self.callRpc("toggle_lan_host", { id: lh.id, enabled: v ? "1" : "0" }).then(function (res) { if (res && res.ok === false) self.toast(res.error || self.t("操作失败", "Action failed")); else self.loadAll(); }).catch(function () { self.toast(self.t("操作失败", "Action failed")); }); }, false, self.t("启用", "Enable") + " · " + (lh.label || lh.target))]),
                  h("td", { style: { fontFamily: "Consolas, Monaco, monospace", fontSize: "12px" } }, lh.target),
                  h("td", [
                    h("div", { class: "xrgl-policy-cell" }, [
                      h("span", { class: "xrgl-badge " + pi[2] }, pi[1]),
                      lh.mode === "outbound" && dedicatedNode ? nodeLabel(h, dedicatedNode) : null,
                      lh.mode === "outbound" && lh.outbound_global === "1" ? h("span", { class: "xrgl-badge info" }, self.t("全局代理", "Global Proxy")) : null
                    ])
                  ]),
                  h("td", [h("button", { class: "xrgl-btn ghost sm", on: { click: function () { self.doBindDhcp(lh); } } }, self.t("绑定 DHCP", "Bind DHCP"))]),
                  h("td", { class: "xrgl-col-actions" }, [
                    h("button", { class: "xrgl-btn ghost sm", on: { click: function () { self.lanModal = Object.assign({}, lh, { outbound: outbound }); } } }, self.t("编辑", "Edit")),
                    h("button", { class: "xrgl-btn ghost danger sm", on: { click: function () { self.callRpc("delete_lan_host", { id: lh.id }).then(function (res) { if (res && res.ok === false) self.toast(res.error || self.t("删除失败", "Delete failed")); else { self.toast(self.t("设备规则已删除", "Device rule deleted")); self.loadAll(); } }).catch(function () { self.toast(self.t("删除失败", "Delete failed")); }); } } }, self.t("删除", "Del"))
                  ])
                ]);
              }) : [h("tr", [h("td", { attrs: { colspan: 6 }, class: "xrgl-empty" }, this.t("暂无局域网设备规则，点击右上角「+ 添加设备规则」创建", "No LAN device rules yet"))])])
            ])
          ])
        ])
      ]);

      /* Logs Tab */
      var isXrayLog = (this.logSource === "xray-c");
      var isHpLog = (this.logSource === "xroute");
      var isDnsLog = (this.logSource === "unmatched");
      var rawLogLines = this.logText ? this.logText.split(/\r?\n/).filter(function (l) { return l.length > 0; }) : [];
      var qLog = (this.logQuery || "").trim().toLowerCase();
      var filteredLogLines = rawLogLines.filter(function (line) {
        var low = line.toLowerCase();
        if (qLog && low.indexOf(qLog) < 0) return false;
        return true;
      });
      var renderLogLine = function (line) {
        var low = line.toLowerCase();
        var cls = "xrgl-log-line" + (low.indexOf("[error]") >= 0 || low.indexOf("error]") >= 0 || low.indexOf("failed") >= 0 ? " err" : (low.indexOf("[warning]") >= 0 || low.indexOf("warn") >= 0 ? " warn" : (low.indexOf("[info]") >= 0 ? " info" : "")));
        if (!qLog) return h("div", { class: cls }, line);
        var parts = [], idx = 0, pos;
        while ((pos = low.indexOf(qLog, idx)) >= 0) {
          if (pos > idx) parts.push(line.slice(idx, pos));
          parts.push(h("mark", { class: "xrgl-log-hl" }, line.slice(pos, pos + qLog.length)));
          idx = pos + qLog.length;
        }
        if (idx < line.length) parts.push(line.slice(idx));
        return h("div", { class: cls }, parts);
      };
      var uCat = this.unmatchedCat || "fallback";
      if (uCat !== "fallback" && uCat !== "proxy" && uCat !== "direct") uCat = "fallback";
      var filteredUnmatched = (this.unmatchedItems || []).filter(function (it) {
        if ((it.category || "fallback") !== uCat) return false;
        if (!qLog) return true;
        if ((it.domain || "").toLowerCase().indexOf(qLog) >= 0) return true;
        var ips = it.ips || [];
        for (var i = 0; i < ips.length; i++) {
          if (String(ips[i]).toLowerCase().indexOf(qLog) >= 0) return true;
        }
        return false;
      });
      var logsView = h("div", [
        h("div", { class: "xrgl-card" }, [
          /* Top 3 primary log tabs */
          h("div", { style: { display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: "10px", marginBottom: "12px", paddingBottom: "10px", borderBottom: "1px solid rgba(128,128,128,0.16)" } }, [
            h("div", { style: { display: "inline-flex", gap: "4px", padding: "3px", borderRadius: "8px", background: "rgba(128,128,128,0.09)" } }, [
              ["xray-c", this.t("Xray 日志", "Xray Log")],
              ["xroute", this.t("XRoute 日志", "XRoute Log")],
              ["unmatched", this.t("DNS 日志", "DNS Log")]
            ].map(function (it) {
              var on = self.logSource === it[0];
              return h("button", {
                class: "xrgl-btn sm" + (on ? " primary" : ""),
                style: { border: "none", borderRadius: "6px", padding: "5px 14px", fontWeight: on ? 600 : 500, background: on ? "" : "transparent", boxShadow: on ? "0 1px 3px rgba(0,0,0,0.12)" : "none" },
                on: { click: function () { if (self.logSource !== it[0]) { self.logSource = it[0]; self.logQuery = ""; self.loadLogs(); } } }
              }, it[1]);
            })),
            h("div", { class: "xrgl-row", style: { gap: "6px" } }, [
              !isDnsLog ? h("label", { style: { display: "inline-flex", alignItems: "center", gap: "6px", fontSize: "12.5px", opacity: 0.85, marginRight: "4px" } }, [
                h("span", this.t("自动滚底", "Auto-scroll")),
                sw(this.logAutoScroll, function (v) { self.logAutoScroll = v; if (v) self.scrollLogsBottom(); })
              ]) : null,
              h("button", { class: "xrgl-btn sm", on: { click: this.loadLogs } }, this.t("刷新", "Refresh")),
              !isDnsLog ? h("button", { class: "xrgl-btn sm", on: { click: function () { self.copyText(filteredLogLines.join("\n")); } } }, this.t("复制", "Copy")) : null,
              h("button", { class: "xrgl-btn danger sm", on: { click: function () { self.callRpc("clean_log", { type: isDnsLog ? "xray-dns" : self.logSource }).then(function () { self.loadLogs(); }); } } }, this.t("清空", "Clear"))
            ])
          ]),
          /* Toolbar row: DNS sub-tabs (when DNS Log) + search + count */
          h("div", { style: { display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: "8px", marginBottom: "10px" } }, [
            isDnsLog
              ? h("div", { style: { display: "inline-flex", gap: "6px", flexWrap: "wrap" } }, [
                  ["fallback", this.t("兜底 DNS", "Fallback DNS"), (this.unmatchedCounts && this.unmatchedCounts.fallback) || 0],
                  ["proxy", this.t("代理 DNS", "Proxy DNS"), (this.unmatchedCounts && this.unmatchedCounts.proxy) || 0],
                  ["direct", this.t("直连 DNS", "Direct DNS"), (this.unmatchedCounts && this.unmatchedCounts.direct) || 0]
                ].map(function (it) {
                  var on = uCat === it[0];
                  return h("span", {
                    class: "xrgl-pick-pill" + (on ? " on" : ""),
                    style: { padding: "4px 12px", fontSize: "12.5px" },
                    on: { click: function () { self.unmatchedCat = it[0]; } }
                  }, it[1] + " · " + it[2]);
                }))
              : h("span", { class: "xrgl-badge muted" }, filteredLogLines.length + this.t(" 条记录", " entries")),
            h("div", { class: "xrgl-row", style: { gap: "8px", flex: isDnsLog ? "0 1 280px" : "1 1 260px", justifyContent: "flex-end" } }, [
              h("input", {
                class: "xrgl-input",
                style: { width: "100%", maxWidth: "280px" },
                attrs: { type: "search", placeholder: isDnsLog ? this.t("筛选域名或 IP...", "Filter domain or IP...") : this.t("搜索日志关键词...", "Search logs...") },
                domProps: { value: this.logQuery },
                on: { input: function (e) { self.logQuery = e.target.value; if (!isDnsLog && self.logAutoScroll) self.scrollLogsBottom(); } }
              })
            ])
          ]),
          /* Content area */
          isDnsLog
            ? h("div", { style: { maxHeight: "520px", overflow: "auto", border: "1px solid rgba(128,128,128,0.16)", borderRadius: "10px" } }, [
                filteredUnmatched.length
                  ? h("table", { class: "xrgl-table", style: { width: "100%", borderCollapse: "collapse", fontSize: "13px", lineHeight: "1.45" } }, [
                      h("thead", [h("tr", { style: { background: "rgba(128,128,128,0.05)", borderBottom: "1px solid rgba(128,128,128,0.14)" } }, [
                        h("th", { style: { textAlign: "left", padding: "10px 12px", fontWeight: 600, fontSize: "12px", opacity: 0.75 } }, this.t("域名（DNS 日志历史）", "Domain (retained DNS log)")),
                        h("th", { style: { textAlign: "left", padding: "10px 12px", fontWeight: 600, fontSize: "12px", opacity: 0.75 } }, this.t("解析 IP", "Resolved IPs")),
                        h("th", { style: { textAlign: "center", padding: "10px 10px", width: "80px", fontWeight: 600, fontSize: "12px", opacity: 0.75 } }, this.t("时间", "Time")),
                        h("th", { style: { textAlign: "right", padding: "10px 12px", width: "188px", fontWeight: 600, fontSize: "12px", opacity: 0.75 } }, this.t("快捷分流", "Quick Route"))
                      ])]),
                      h("tbody", filteredUnmatched.map(function (it) {
                        var busy = !!self.unmatchedBusy[it.domain];
                        var ips = Array.isArray(it.ips) ? it.ips : [];
                        var shownIps = ips.slice(0, 3);
                        var moreIps = ips.length - shownIps.length;
                        var monoFont = "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace";
                        var mkBtn = function (act, lbl) {
                          var active = (it.assigned === act);
                          return h("button", {
                            class: "xrgl-btn sm xrgl-traffic-btn xrgl-traffic-" + act + (active ? " active" : ""),
                            attrs: { type: "button", disabled: busy, "aria-pressed": String(active), "aria-label": lbl + " · " + it.domain },
                            on: { click: function () { self.applyHotRule(it.domain, act); } }
                          }, lbl);
                        };
                        return h("tr", { key: uCat + "|" + it.domain, style: { borderTop: "1px solid rgba(128,128,128,0.1)" } }, [
                          h("td", { style: { padding: "9px 12px", wordBreak: "break-word", fontWeight: 500, fontSize: "13px" } }, [
                            h("span", it.domain),
                            it.count > 1 ? h("span", { style: { display: "inline-block", marginLeft: "6px", padding: "0 6px", borderRadius: "999px", background: "rgba(128,128,128,0.13)", fontSize: "11px", fontWeight: 500, opacity: 0.8 } }, "×" + it.count) : null
                          ]),
                          h("td", { style: { padding: "9px 12px" }, attrs: { title: ips.join(", ") } }, [
                            shownIps.length
                              ? h("div", { style: { display: "flex", flexWrap: "wrap", gap: "4px", alignItems: "center" } },
                                  shownIps.map(function (ip) {
                                    return h("span", {
                                      style: { display: "inline-block", padding: "1px 7px", borderRadius: "5px", background: "rgba(128,128,128,0.1)", fontFamily: monoFont, fontSize: "11.5px", letterSpacing: "-0.01em" }
                                    }, ip);
                                  }).concat(moreIps > 0 ? [h("span", { style: { fontSize: "11.5px", opacity: 0.65, paddingLeft: "2px" } }, "+" + moreIps)] : [])
                                )
                              : h("span", { style: { opacity: 0.45 } }, "-")
                          ]),
                          h("td", { style: { whiteSpace: "nowrap", textAlign: "center", fontFamily: monoFont, fontVariantNumeric: "tabular-nums", fontSize: "12px", opacity: 0.68, padding: "9px 10px" } }, it.last_time || "-"),
                          h("td", { style: { textAlign: "right", padding: "9px 12px" } }, [
                            h("div", { class: "xrgl-traffic-actions" }, [
                              mkBtn("direct", self.t("直连", "Direct")),
                              mkBtn("proxy", self.t("代理", "Proxy")),
                              mkBtn("block", self.t("阻断", "Block"))
                            ])
                          ])
                        ]);
                      }))
                    ])
                  : h("div", { style: { padding: "32px 16px", textAlign: "center", opacity: 0.65, fontSize: "13px" } },
                      this.t("已保留的 DNS 日志中无此类查询。", "No matching queries in the retained DNS log."))
              ])
            : h("div", { class: "xrgl-pre", ref: "logPre" },
                filteredLogLines.length
                  ? filteredLogLines.map(renderLogLine)
                  : [h("div", { style: { opacity: 0.65 } }, this.t("日志为空。", "Log is empty."))]
              )
        ])
      ]);

      /* Modals */
      var presetModalEl = this.presetModal ? h("div", { class: "xrgl-modal-mask", on: { click: function (e) { if (e.target === e.currentTarget && !self.presetModal.busy) self.presetModal = null; } } }, [
        h("div", { class: "xrgl-modal", style: { width: "480px" } }, [
          h("div", { class: "xrgl-modal-head" }, [
            h("span", this.t("加载地区预设：", "Load Preset: ") + this.presetModal.title),
            h("button", { class: "xrgl-btn sm", attrs: { disabled: this.presetModal.busy }, on: { click: function () { self.presetModal = null; } } }, "×")
          ]),
          h("div", { class: "xrgl-modal-body" }, [
            h("p", { style: { marginTop: 0 } }, this.t("将自动填充该地区的分流规则与三层 DNS 配置，你的节点、订阅和局域网访问控制设置均会保留。", "Populates Routing Rules & 3-tier DNS for this region while preserving your Nodes, Subscriptions, and Access Control.")),
            h("div", { class: "xrgl-form-row" }, [
              h("span", { class: "xrgl-form-lbl" }, this.t("主代理节点", "Primary Node")),
              h("div", { class: "xrgl-form-ctl" }, [
                h("select", { class: "xrgl-select", domProps: { value: this.presetModal.node }, on: { change: function (e) { self.presetModal.node = e.target.value; } } },
                  [h("option", { attrs: { value: "-" } }, this.t("保持当前节点", "Keep current node"))].concat((st.nodes || []).map(function (n) { return h("option", { attrs: { value: n.id, disabled: n.subscription_missing === "1" } }, self.nodeMap[n.id]); })))
              ])
            ])
          ]),
          h("div", { class: "xrgl-modal-foot" }, [
            h("button", { class: "xrgl-btn", attrs: { disabled: this.presetModal.busy }, on: { click: function () { self.presetModal = null; } } }, this.t("取消", "Cancel")),
            h("button", { class: "xrgl-btn", attrs: { disabled: this.presetModal.busy }, on: { click: function () { self.doApplyPreset(false); } } }, this.t("仅加载参数", "Load Only")),
            h("button", { class: "xrgl-btn primary", attrs: { disabled: this.presetModal.busy }, on: { click: function () { self.doApplyPreset(true); } } }, this.t("加载并立即应用", "Load & Apply"))
          ])
        ])
      ]) : null;

      var qrModalEl = this.qrModal ? h("div", { class: "xrgl-modal-mask", on: { click: function (e) { if (e.target === e.currentTarget) self.qrModal = null; } } }, [
        h("div", { class: "xrgl-modal", style: { width: "480px" } }, [
          h("div", { class: "xrgl-modal-head" }, [h("span", this.t("二维码 · ", "QR · ") + this.qrModal.title), h("button", { class: "xrgl-btn sm", on: { click: function () { self.qrModal = null; } } }, "×")]),
          h("div", { class: "xrgl-modal-body", style: { textAlign: "center" } }, [
            this.qrModal.svg ? h("div", { style: { display: "inline-block", padding: "8px", background: "#fff", borderRadius: "8px", marginBottom: "10px" }, domProps: { innerHTML: this.qrModal.svg } }) : null,
            h("textarea", { class: "xrgl-textarea", attrs: { rows: 3, readonly: true }, domProps: { value: this.qrModal.link } })
          ]),
          h("div", { class: "xrgl-modal-foot" }, [
            h("button", { class: "xrgl-btn primary", on: { click: function () { self.copyText(self.qrModal.link); } } }, this.t("复制链接", "Copy Link")),
            h("button", { class: "xrgl-btn", on: { click: function () { self.qrModal = null; } } }, this.t("关闭", "Close"))
          ])
        ])
      ]) : null;

      var subQrModalEl = this.subQrModal ? h("div", { class: "xrgl-modal-mask", on: { click: function (e) { if (e.target === e.currentTarget) self.subQrModal = null; } } }, [
        h("div", { class: "xrgl-modal" }, [
          h("div", { class: "xrgl-modal-head" }, [h("span", this.t("订阅链接二维码", "Subscription QR Codes")), h("button", { class: "xrgl-btn sm", on: { click: function () { self.subQrModal = null; } } }, "×")]),
          h("div", { class: "xrgl-modal-body" }, [
            h("div", { class: "xrgl-qr-grid" }, this.subQrModal.map(function (it) {
              return h("div", { class: "xrgl-qr-card" }, [
                h("strong", { style: { fontSize: "12.5px", textAlign: "center", wordBreak: "break-all" } }, it.title),
                it.svg ? h("div", { style: { padding: "6px", background: "#fff", borderRadius: "6px" }, domProps: { innerHTML: it.svg } }) : null,
                h("button", { class: "xrgl-btn primary sm", on: { click: function () { self.copyText(it.url); } } }, self.t("复制链接", "Copy Link"))
              ]);
            }))
          ]),
          h("div", { class: "xrgl-modal-foot" }, [h("button", { class: "xrgl-btn", on: { click: function () { self.subQrModal = null; } } }, this.t("关闭", "Close"))])
        ])
      ]) : null;

      var importModalEl = this.importModal ? h("div", { class: "xrgl-modal-mask", on: { click: function (e) { if (e.target === e.currentTarget) self.importModal = false; } } }, [
        h("div", { class: "xrgl-modal" }, [
          h("div", { class: "xrgl-modal-head" }, [
            h("span", this.t("导入分享链接", "Import Share Links")),
            h("button", { class: "xrgl-btn sm", on: { click: function () { self.importModal = false; } } }, "×")
          ]),
          h("div", { class: "xrgl-modal-body" }, [
            h("p", { style: { marginTop: 0, fontSize: "12.5px", opacity: 0.8 } }, this.t("每行一条，支持 vless://、vmess://、trojan://、ss://、hysteria2://、socks5://、http(s)://", "One per line: vless://, vmess://, trojan://, ss://, hysteria2://, socks5://, http(s)://")),
            h("textarea", { class: "xrgl-textarea", attrs: { rows: 7, placeholder: "vless://..." }, domProps: { value: this.importText }, on: { input: function (e) { self.importText = e.target.value; } } })
          ]),
          h("div", { class: "xrgl-modal-foot" }, [
            h("button", { class: "xrgl-btn", on: { click: function () { self.importModal = false; } } }, this.t("取消", "Cancel")),
            h("button", { class: "xrgl-btn primary", on: { click: this.doImportLinks } }, this.t("导入", "Import"))
          ])
        ])
      ]) : null;

      var nm = this.nodeModal;
      var nodeModalEl = nm ? h("div", { class: "xrgl-modal-mask", on: { click: function (e) { if (e.target === e.currentTarget) self.nodeModal = null; } } }, [
        h("div", { class: "xrgl-modal", style: { width: "740px" } }, [
          h("div", { class: "xrgl-modal-head" }, [
            h("div", { class: "xrgl-row", style: { gap: "10px" } }, [
              h("span", nm.id ? this.t("编辑节点", "Edit Node") : this.t("添加节点", "Add Node")),
              h("span", { class: "xrgl-proto" }, (nm.type || "node").toUpperCase())
            ]),
            h("button", { class: "xrgl-btn sm", on: { click: function () { self.nodeModal = null; } } }, "×")
          ]),
          h("div", { class: "xrgl-modal-body" }, [
            h("div", { class: "xrgl-sec" }, [
              h("div", { class: "xrgl-sec-title" }, [h("span", this.t("基础连接", "Connection"))]),
              h("div", { class: "xrgl-grid-2c", style: { marginBottom: "10px" } }, [
                h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                  h("span", { class: "xrgl-field-lbl" }, this.t("节点名称", "Label")),
                  h("input", { class: "xrgl-input", attrs: { placeholder: nm.type === "chain" ? this.t("留空自动生成：入口 → 出口", "Auto: Entry → Exit") : this.t("自定义备注名称", "Node label") }, domProps: { value: nm.label }, on: { input: function (e) { nm.label = e.target.value; } } })
                ]),
                h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                  h("span", { class: "xrgl-field-lbl" }, this.t("协议类型", "Protocol")),
                  h("select", {
                    class: "xrgl-select",
                    domProps: { value: nm.type },
                    on: {
                      change: function (e) {
                        nm.type = e.target.value;
                        if (nm.type === "socks" || nm.type === "shadowsocks" || nm.type === "wireguard" || nm.type === "chain") nm.tls = "0";
                        else if (nm.type === "hysteria2" || nm.type === "trojan") nm.tls = "1";
                      }
                    }
                  }, [
                    ["vless", "VLESS"], ["vmess", "VMESS"], ["trojan", "TROJAN"], ["shadowsocks", "SHADOWSOCKS"],
                    ["hysteria2", "HYSTERIA2"], ["wireguard", "WIREGUARD"], ["socks", "SOCKS"], ["http", "HTTP"],
                    ["chain", this.t("链式组合 (节点套节点)", "CHAIN (Node-over-Node)")]
                  ].map(function (p) { return h("option", { attrs: { value: p[0] } }, p[1]); }))
                ])
              ]),
              nm.type === "chain" ? h("div", {
                style: {
                  display: "flex", flexDirection: "column", gap: "10px",
                  padding: "12px 14px", borderRadius: "8px",
                  background: "rgba(139,92,246,0.05)",
                  border: "1px solid rgba(139,92,246,0.22)"
                }
              }, [
                h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                  h("span", { class: "xrgl-field-lbl" }, this.t("前置入口节点（第一跳）", "Entry Node (Hop 1)")),
                  h("select", {
                    class: "xrgl-select",
                    style: { background: "var(--card-bg, #fff)" },
                    domProps: { value: nm.dialer_proxy },
                    on: { change: function (e) { nm.dialer_proxy = e.target.value; if (nm.chain_exit_node === nm.dialer_proxy) nm.chain_exit_node = ""; } }
                  }, [h("option", { attrs: { value: "" } }, this.t("请选择前置节点...", "Select entry node..."))].concat(
                    (st.nodes || []).filter(function (x) { return x.id !== nm.id; }).map(function (x) {
                      return h("option", { attrs: { value: x.id, disabled: x.subscription_missing === "1" } }, self.nodeMap[x.id]);
                    })
                  ))
                ]),
                h("div", { style: { textAlign: "center", fontSize: "12px", color: "#7c3aed", fontWeight: 600 } }, this.t("↓ 流量经前置节点转发至 ↓", "↓ Traffic relayed through Entry to ↓")),
                h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                  h("span", { class: "xrgl-field-lbl" }, this.t("落地出口节点（最终出口）", "Exit Node (Final Hop)")),
                  h("select", {
                    class: "xrgl-select",
                    style: { background: "var(--card-bg, #fff)" },
                    domProps: { value: nm.chain_exit_node },
                    on: { change: function (e) { nm.chain_exit_node = e.target.value; } }
                  }, [h("option", { attrs: { value: "" } }, this.t("请选择出口节点...", "Select exit node..."))].concat(
                    (st.nodes || []).filter(function (x) { return x.id !== nm.id && x.id !== nm.dialer_proxy && x.type !== "chain"; }).map(function (x) {
                      return h("option", { attrs: { value: x.id, disabled: x.subscription_missing === "1" } }, self.nodeMap[x.id]);
                    })
                  ))
                ]),
                h("div", { style: { fontSize: "11.5px", color: "var(--text-weak, #64748b)", lineHeight: 1.55 } }, this.t(
                  "不修改原订阅节点，更新订阅不丢失；如需使用自建 WireGuard / 本地 Tor SOCKS5 等自定义协议，先在「自建节点」中新建该节点，再在此处选择组合即可。",
                  "Does not modify original subscription nodes. To chain custom protocols (e.g. WireGuard / local Tor SOCKS5), create them in Custom Nodes first, then combine here."
                ))
              ]) : h("div", { class: "xrgl-grid-geo", style: { marginBottom: 0 } }, [
                h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                  h("span", { class: "xrgl-field-lbl" }, this.t("服务器地址", "Server Address")),
                  h("input", { class: "xrgl-input", attrs: { placeholder: "example.com / IP" }, domProps: { value: nm.address }, on: { input: function (e) { nm.address = e.target.value; } } })
                ]),
                h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                  h("span", { class: "xrgl-field-lbl" }, this.t("端口", "Port")),
                  h("input", { class: "xrgl-input", attrs: { placeholder: "443" }, domProps: { value: nm.port }, on: { input: function (e) { nm.port = e.target.value; } } })
                ])
              ])
            ]),
            nm.type !== "chain" ? h("div", { class: "xrgl-sec" }, [
              h("div", { class: "xrgl-sec-title" }, [h("span", this.t("认证与协议参数", "Authentication & Protocol"))]),
              (nm.type === "vless" || nm.type === "vmess") ? h("div", { class: "xrgl-field" }, [
                h("span", { class: "xrgl-field-lbl" }, "UUID"),
                h("div", { class: "xrgl-row", style: { flexWrap: "nowrap" } }, [
                  h("input", { class: "xrgl-input", style: { flex: 1 }, domProps: { value: nm.uuid }, on: { input: function (e) { nm.uuid = e.target.value; } } }),
                  h("button", { class: "xrgl-btn sm", on: { click: function () { self.callRpc("xray_generator", { type: "uuid" }).then(function (r) { if (r && r.result && r.result.uuid) nm.uuid = r.result.uuid; }); } } }, this.t("随机生成", "Gen"))
                ])
              ]) : null,
              (nm.type === "vless" || nm.type === "vmess") ? h("div", { class: "xrgl-grid-2c", style: { marginBottom: 0 } }, [
                nm.type === "vless" ? h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                  h("span", { class: "xrgl-field-lbl" }, "VLESS Flow"),
                  h("select", { class: "xrgl-select", domProps: { value: nm.vless_flow }, on: { change: function (e) { nm.vless_flow = e.target.value; } } }, [
                    h("option", { attrs: { value: "" } }, this.t("无", "None")),
                    h("option", { attrs: { value: "xtls-rprx-vision" } }, "xtls-rprx-vision"),
                    h("option", { attrs: { value: "xtls-rprx-vision-udp443" } }, "xtls-rprx-vision-udp443")
                  ])
                ]) : h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                  h("span", { class: "xrgl-field-lbl" }, this.t("VMess 加密方式", "VMess Security")),
                  h("select", { class: "xrgl-select", domProps: { value: nm.vmess_encrypt }, on: { change: function (e) { nm.vmess_encrypt = e.target.value; } } }, ["auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"].map(function (m) { return h("option", { attrs: { value: m } }, m); }))
                ]),
                h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                  h("span", { class: "xrgl-field-lbl" }, this.t("数据包编码", "Packet Encoding")),
                  h("select", { class: "xrgl-select", domProps: { value: nm.packet_encoding }, on: { change: function (e) { nm.packet_encoding = e.target.value; } } }, [
                    h("option", { attrs: { value: "xudp" } }, "Xudp (Xray-core)"),
                    h("option", { attrs: { value: "" } }, this.t("无", "None"))
                  ])
                ])
              ]) : null,
              (nm.type === "trojan" || nm.type === "shadowsocks" || nm.type === "hysteria2" || nm.type === "http" || nm.type === "socks") ? h("div", { class: (nm.type === "trojan" || nm.type === "hysteria2") ? "xrgl-field" : "xrgl-grid-2c", style: { marginBottom: (nm.type === "hysteria2" || nm.type === "shadowsocks") ? "10px" : 0 } }, [
                (nm.type === "http" || nm.type === "socks") ? h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                  h("span", { class: "xrgl-field-lbl" }, this.t("用户名 (可选)", "Username")),
                  h("input", { class: "xrgl-input", domProps: { value: nm.username }, on: { input: function (e) { nm.username = e.target.value; } } })
                ]) : null,
                nm.type === "shadowsocks" ? h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                  h("span", { class: "xrgl-field-lbl" }, this.t("加密方式", "Cipher")),
                  h("select", { class: "xrgl-select", domProps: { value: nm.shadowsocks_encrypt_method }, on: { change: function (e) { nm.shadowsocks_encrypt_method = e.target.value; } } }, [
                    "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305", "none"
                  ].map(function (m) { return h("option", { attrs: { value: m } }, m); }))
                ]) : null,
                h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                  h("span", { class: "xrgl-field-lbl" }, this.t("密码", "Password")),
                  h("div", { class: "xrgl-row", style: { flexWrap: "nowrap" } }, [
                    h("input", { class: "xrgl-input", style: { flex: 1 }, attrs: { type: nm._showPwd ? "text" : "password", placeholder: this.t("节点密码", "Password") }, domProps: { value: nm.password }, on: { input: function (e) { nm.password = e.target.value; } } }),
                    h("button", { class: "xrgl-btn sm", attrs: { type: "button" }, on: { click: function () { nm._showPwd = !nm._showPwd; } } }, nm._showPwd ? this.t("隐藏", "Hide") : this.t("显示", "Show"))
                  ])
                ])
              ]) : null,
              nm.type === "shadowsocks" ? h("div", { class: "xrgl-row", style: { gap: "10px" } }, [
                h("label", { style: { display: "inline-flex", alignItems: "center", gap: "6px", cursor: "pointer" } }, [
                  sw(nm.udp_over_tcp === "1", function (v) { nm.udp_over_tcp = v ? "1" : "0"; if (v) nm.multiplex = "0"; }),
                  h("span", this.t("UDP over TCP (SUoT)", "UDP over TCP (SUoT)"))
                ]),
                nm.udp_over_tcp === "1" ? h("select", { class: "xrgl-select", style: { width: "90px" }, domProps: { value: nm.udp_over_tcp_version || "2" }, on: { change: function (e) { nm.udp_over_tcp_version = e.target.value; } } }, [
                  h("option", { attrs: { value: "2" } }, "v2"),
                  h("option", { attrs: { value: "1" } }, "v1")
                ]) : null
              ]) : null,
              nm.type === "hysteria2" ? h("div", [
                h("div", { class: "xrgl-grid-3c", style: { marginBottom: "10px" } }, [
                  h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                    h("span", { class: "xrgl-field-lbl" }, this.t("混淆类型", "Obfs Type")),
                    h("select", { class: "xrgl-select", domProps: { value: nm.hysteria_obfs_type }, on: { change: function (e) { nm.hysteria_obfs_type = e.target.value; } } }, [
                      h("option", { attrs: { value: "" } }, this.t("禁用", "Disable")),
                      h("option", { attrs: { value: "salamander" } }, "Salamander")
                    ])
                  ]),
                  h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                    h("span", { class: "xrgl-field-lbl" }, this.t("混淆密码", "Obfs Password")),
                    h("input", { class: "xrgl-input", attrs: { disabled: !nm.hysteria_obfs_type }, domProps: { value: nm.hysteria_obfs_password }, on: { input: function (e) { nm.hysteria_obfs_password = e.target.value; } } })
                  ]),
                  h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                    h("span", { class: "xrgl-field-lbl" }, this.t("跳跃端口", "Hopping Ports")),
                    h("input", { class: "xrgl-input", attrs: { placeholder: "20000-30000" }, domProps: { value: nm.hysteria_hopping_text }, on: { input: function (e) { nm.hysteria_hopping_text = e.target.value; } } })
                  ])
                ]),
                h("div", { class: "xrgl-grid-3c", style: { marginBottom: 0 } }, [
                  h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                    h("span", { class: "xrgl-field-lbl" }, this.t("端口跳跃间隔 (秒)", "Hop Interval (s)")),
                    h("input", { class: "xrgl-input", attrs: { placeholder: "30" }, domProps: { value: nm.hysteria_hop_interval }, on: { input: function (e) { nm.hysteria_hop_interval = e.target.value; } } })
                  ]),
                  h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                    h("span", { class: "xrgl-field-lbl" }, this.t("最大下载 (Mbps)", "Down Mbps")),
                    h("input", { class: "xrgl-input", attrs: { placeholder: this.t("留空自动", "Auto") }, domProps: { value: nm.hysteria_down_mbps }, on: { input: function (e) { nm.hysteria_down_mbps = e.target.value; } } })
                  ]),
                  h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                    h("span", { class: "xrgl-field-lbl" }, this.t("最大上传 (Mbps)", "Up Mbps")),
                    h("input", { class: "xrgl-input", attrs: { placeholder: this.t("留空自动", "Auto") }, domProps: { value: nm.hysteria_up_mbps }, on: { input: function (e) { nm.hysteria_up_mbps = e.target.value; } } })
                  ])
                ])
              ]) : null,
              nm.type === "wireguard" ? h("div", [
                h("div", { class: "xrgl-grid-geo" }, [
                  h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                    h("span", { class: "xrgl-field-lbl" }, this.t("本地地址 (CIDR)", "Local Address")),
                    h("input", { class: "xrgl-input", attrs: { placeholder: "10.0.0.2/32,fd00::2/128" }, domProps: { value: nm.wireguard_local_text }, on: { input: function (e) { nm.wireguard_local_text = e.target.value; } } })
                  ]),
                  h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                    h("span", { class: "xrgl-field-lbl" }, "MTU"),
                    h("input", { class: "xrgl-input", attrs: { placeholder: "1420" }, domProps: { value: nm.wireguard_mtu }, on: { input: function (e) { nm.wireguard_mtu = e.target.value; } } })
                  ])
                ]),
                h("div", { class: "xrgl-grid-2c", style: { marginBottom: "10px" } }, [
                  h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                    h("span", { class: "xrgl-field-lbl" }, "Private Key"),
                    h("input", { class: "xrgl-input", domProps: { value: nm.wireguard_private_key }, on: { input: function (e) { nm.wireguard_private_key = e.target.value; } } })
                  ]),
                  h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                    h("span", { class: "xrgl-field-lbl" }, "Peer Public Key"),
                    h("input", { class: "xrgl-input", domProps: { value: nm.wireguard_peer_public_key }, on: { input: function (e) { nm.wireguard_peer_public_key = e.target.value; } } })
                  ])
                ]),
                h("div", { class: "xrgl-grid-3c", style: { marginBottom: 0 } }, [
                  h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                    h("span", { class: "xrgl-field-lbl" }, "Pre-Shared Key"),
                    h("input", { class: "xrgl-input", attrs: { placeholder: this.t("可选", "Optional") }, domProps: { value: nm.wireguard_pre_shared_key }, on: { input: function (e) { nm.wireguard_pre_shared_key = e.target.value; } } })
                  ]),
                  h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                    h("span", { class: "xrgl-field-lbl" }, "Reserved"),
                    h("input", { class: "xrgl-input", attrs: { placeholder: "0,0,0" }, domProps: { value: nm.wireguard_reserved_text }, on: { input: function (e) { nm.wireguard_reserved_text = e.target.value; } } })
                  ]),
                  h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                    h("span", { class: "xrgl-field-lbl" }, "Keepalive (s)"),
                    h("input", { class: "xrgl-input", attrs: { placeholder: "25" }, domProps: { value: nm.wireguard_persistent_keepalive_interval }, on: { input: function (e) { nm.wireguard_persistent_keepalive_interval = e.target.value; } } })
                  ])
                ])
              ]) : null
            ]) : null,
            (nm.type === "vless" || nm.type === "vmess" || nm.type === "trojan" || nm.type === "hysteria2" || nm.type === "http") ? h("div", { class: "xrgl-sec" }, [
              h("div", { class: "xrgl-sec-title" }, [
                h("span", this.t("传输层与安全 (TLS / Reality)", "Transport & Security")),
                h("div", { class: "xrgl-row", style: { gap: "6px", fontWeight: 500, textTransform: "none", letterSpacing: 0, color: "var(--text-regular, inherit)" } }, [
                  h("span", { style: { fontSize: "12px" } }, "TLS"),
                  sw(nm.type === "hysteria2" || nm.tls === "1", function (v) { nm.tls = v ? "1" : "0"; }, nm.type === "hysteria2")
                ])
              ]),
              (nm.type === "vless" || nm.type === "vmess" || nm.type === "trojan") ? h("div", { style: { marginBottom: nm.tls === "1" ? "10px" : 0 } }, [
                h("div", { class: "xrgl-grid-3c", style: { marginBottom: (nm.transport === "ws" || nm.transport === "xhttp") ? "10px" : 0 } }, [
                  h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                    h("span", { class: "xrgl-field-lbl" }, this.t("传输层协议", "Transport")),
                    h("select", { class: "xrgl-select", domProps: { value: nm.transport }, on: { change: function (e) { nm.transport = e.target.value; } } }, [
                      h("option", { attrs: { value: "" } }, "RAW (TCP)"),
                      h("option", { attrs: { value: "ws" } }, "WebSocket"),
                      h("option", { attrs: { value: "grpc" } }, "gRPC"),
                      h("option", { attrs: { value: "httpupgrade" } }, "HTTPUpgrade"),
                      h("option", { attrs: { value: "xhttp" } }, "XHTTP")
                    ])
                  ]),
                  nm.transport === "ws" ? h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [h("span", { class: "xrgl-field-lbl" }, "WS Host"), h("input", { class: "xrgl-input", domProps: { value: nm.ws_host }, on: { input: function (e) { nm.ws_host = e.target.value; } } })]) : null,
                  nm.transport === "ws" ? h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [h("span", { class: "xrgl-field-lbl" }, "WS Path"), h("input", { class: "xrgl-input", attrs: { placeholder: "/ws" }, domProps: { value: nm.ws_path }, on: { input: function (e) { nm.ws_path = e.target.value; } } })]) : null,
                  nm.transport === "grpc" ? h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [h("span", { class: "xrgl-field-lbl" }, "Service Name"), h("input", { class: "xrgl-input", domProps: { value: nm.grpc_servicename }, on: { input: function (e) { nm.grpc_servicename = e.target.value; } } })]) : null,
                  nm.transport === "httpupgrade" ? h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [h("span", { class: "xrgl-field-lbl" }, "Host"), h("input", { class: "xrgl-input", domProps: { value: nm.httpupgrade_host }, on: { input: function (e) { nm.httpupgrade_host = e.target.value; } } })]) : null,
                  nm.transport === "httpupgrade" ? h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [h("span", { class: "xrgl-field-lbl" }, "Path"), h("input", { class: "xrgl-input", domProps: { value: nm.http_path }, on: { input: function (e) { nm.http_path = e.target.value; } } })]) : null,
                  nm.transport === "xhttp" ? h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                    h("span", { class: "xrgl-field-lbl" }, "XHTTP Mode"),
                    h("select", { class: "xrgl-select", domProps: { value: nm.xhttp_mode || "auto" }, on: { change: function (e) { nm.xhttp_mode = e.target.value; } } }, ["auto", "packet-up", "stream-up", "stream-one"].map(function (m) { return h("option", { attrs: { value: m } }, m); }))
                  ]) : null,
                  nm.transport === "xhttp" ? h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [h("span", { class: "xrgl-field-lbl" }, "XHTTP Host"), h("input", { class: "xrgl-input", domProps: { value: nm.xhttp_host }, on: { input: function (e) { nm.xhttp_host = e.target.value; } } })]) : null
                ]),
                nm.transport === "ws" ? h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                  h("span", { class: "xrgl-field-lbl" }, "Early Data (?ed=)"),
                  h("input", { class: "xrgl-input", style: { maxWidth: "200px" }, attrs: { placeholder: "2048" }, domProps: { value: nm.websocket_early_data }, on: { input: function (e) { nm.websocket_early_data = e.target.value; } } })
                ]) : null,
                nm.transport === "xhttp" ? h("div", { class: "xrgl-grid-2c", style: { marginBottom: 0 } }, [
                  h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [h("span", { class: "xrgl-field-lbl" }, "XHTTP Path"), h("input", { class: "xrgl-input", attrs: { placeholder: "/" }, domProps: { value: nm.xhttp_path }, on: { input: function (e) { nm.xhttp_path = e.target.value; } } })]),
                  h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [h("span", { class: "xrgl-field-lbl" }, "XHTTP Extra JSON"), h("input", { class: "xrgl-input", attrs: { placeholder: this.t("可选 JSON", "Optional JSON") }, domProps: { value: nm.xhttp_extra }, on: { input: function (e) { nm.xhttp_extra = e.target.value; } } })])
                ]) : null
              ]) : null,
              (nm.type === "hysteria2" || nm.tls === "1") ? h("div", [
                h("div", { class: nm.type === "hysteria2" ? "xrgl-grid-2c" : "xrgl-grid-3c", style: { marginBottom: "10px" } }, [
                  h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                    h("span", { class: "xrgl-field-lbl" }, "SNI"),
                    h("input", { class: "xrgl-input", attrs: { placeholder: "example.com" }, domProps: { value: nm.tls_sni }, on: { input: function (e) { nm.tls_sni = e.target.value; } } })
                  ]),
                  h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                    h("span", { class: "xrgl-field-lbl" }, "ALPN"),
                    h("input", { class: "xrgl-input", attrs: { placeholder: "h2,http/1.1" }, domProps: { value: nm.tls_alpn_text }, on: { input: function (e) { nm.tls_alpn_text = e.target.value; } } })
                  ]),
                  nm.type !== "hysteria2" ? h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                    h("span", { class: "xrgl-field-lbl" }, "uTLS " + this.t("指纹", "Fingerprint")),
                    h("select", { class: "xrgl-select", domProps: { value: nm.tls_utls }, on: { change: function (e) { nm.tls_utls = e.target.value; } } }, ["", "chrome", "firefox", "safari", "ios", "android", "edge", "random", "randomized"].map(function (fp) { return h("option", { attrs: { value: fp } }, fp || this.t("禁用", "Off")); }.bind(this)))
                  ]) : null
                ]),
                nm.tls_reality !== "1" ? h("div", { class: "xrgl-grid-2c", style: { marginBottom: (nm.type === "vless") ? "10px" : 0 } }, [
                  h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                    h("span", { class: "xrgl-field-lbl" }, this.t("固定证书 SHA256 (自签证书)", "Pinned Cert SHA256")),
                    h("input", { class: "xrgl-input", attrs: { placeholder: this.t("可选，替代 allowInsecure", "Optional") }, domProps: { value: nm.tls_cert_sha256 }, on: { input: function (e) { nm.tls_cert_sha256 = e.target.value; } } })
                  ]),
                  h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                    h("span", { class: "xrgl-field-lbl" }, this.t("证书校验域名", "Verify Cert By Name")),
                    h("input", { class: "xrgl-input", attrs: { placeholder: this.t("可选", "Optional") }, domProps: { value: nm.tls_verify_name }, on: { input: function (e) { nm.tls_verify_name = e.target.value; } } })
                  ])
                ]) : null
              ]) : null,
              (nm.type === "vless" && nm.tls === "1") ? h("div", [
                h("div", { class: "xrgl-row", style: { marginBottom: nm.tls_reality === "1" ? "8px" : 0 } }, [
                  h("span", { class: "xrgl-field-lbl" }, "REALITY"),
                  sw(nm.tls_reality === "1", function (v) { nm.tls_reality = v ? "1" : "0"; })
                ]),
                nm.tls_reality === "1" ? h("div", { class: "xrgl-grid-geo", style: { marginBottom: 0 } }, [
                  h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [h("span", { class: "xrgl-field-lbl" }, "Public Key (pbk)"), h("input", { class: "xrgl-input", domProps: { value: nm.tls_reality_public_key }, on: { input: function (e) { nm.tls_reality_public_key = e.target.value; } } })]),
                  h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [h("span", { class: "xrgl-field-lbl" }, "Short ID (sid)"), h("input", { class: "xrgl-input", domProps: { value: nm.tls_reality_short_id }, on: { input: function (e) { nm.tls_reality_short_id = e.target.value; } } })])
                ]) : null
              ]) : null
            ]) : null,
            nm.type !== "chain" ? h("div", { class: "xrgl-sec" }, [
              h("div", { class: "xrgl-sec-title" }, [
                h("span", this.t("高级选项", "Advanced"))
              ]),
              h("div", { class: "xrgl-field" }, [
                h("span", { class: "xrgl-field-lbl" }, this.t("前置链式代理", "Dialer Proxy (Chain)")),
                h("select", { class: "xrgl-select", domProps: { value: nm.dialer_proxy }, on: { change: function (e) { nm.dialer_proxy = e.target.value; if (nm.dialer_proxy) nm.tls_fragment = "0"; } } },
                  [h("option", { attrs: { value: "" } }, this.t("无（直连 WAN）", "None (Direct)"))].concat((st.nodes || []).filter(function (x) { return x.id !== nm.id; }).map(function (x) { return h("option", { attrs: { value: x.id, disabled: x.subscription_missing === "1" } }, self.nodeMap[x.id]); })))
              ]),
              h("div", { class: "xrgl-row", style: { gap: "18px", marginBottom: (nm.tls_fragment === "1" && !nm.dialer_proxy) || nm.multiplex === "1" ? "10px" : 0 } }, [
                !nm.dialer_proxy ? h("label", { style: { display: "inline-flex", alignItems: "center", gap: "6px", cursor: "pointer" } }, [
                  sw(nm.tls_fragment === "1", function (v) { nm.tls_fragment = v ? "1" : "0"; }),
                  h("span", this.t("TLS 分片 (防 DPI)", "TLS Fragment"))
                ]) : null,
                ((nm.type === "vless" && !nm.vless_flow) || nm.type === "vmess" || nm.type === "trojan" || (nm.type === "shadowsocks" && nm.udp_over_tcp !== "1")) ? h("label", { style: { display: "inline-flex", alignItems: "center", gap: "6px", cursor: "pointer" } }, [
                  sw(nm.multiplex === "1", function (v) { nm.multiplex = v ? "1" : "0"; }),
                  h("span", this.t("多路复用 (Mux)", "Multiplex"))
                ]) : null,
                h("label", { style: { display: "inline-flex", alignItems: "center", gap: "6px", cursor: "pointer" } }, [
                  sw(nm.tcp_fast_open === "1", function (v) { nm.tcp_fast_open = v ? "1" : "0"; }),
                  h("span", "TCP Fast Open")
                ]),
                h("label", { style: { display: "inline-flex", alignItems: "center", gap: "6px", cursor: "pointer" } }, [
                  sw(nm.tcp_multi_path === "1", function (v) { nm.tcp_multi_path = v ? "1" : "0"; }),
                  h("span", "MPTCP")
                ])
              ]),
              nm.multiplex === "1" ? h("div", { class: "xrgl-field", style: { marginBottom: (nm.tls_fragment === "1" && !nm.dialer_proxy) ? "10px" : 0 } }, [
                h("span", { class: "xrgl-field-lbl" }, this.t("Mux 并发连接数", "Mux Concurrency")),
                h("input", { class: "xrgl-input", style: { maxWidth: "160px" }, attrs: { placeholder: "8" }, domProps: { value: nm.multiplex_max_streams }, on: { input: function (e) { nm.multiplex_max_streams = e.target.value; } } })
              ]) : null,
              (nm.tls_fragment === "1" && !nm.dialer_proxy) ? h("div", { class: "xrgl-grid-3c", style: { marginBottom: 0 } }, [
                h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                  h("span", { class: "xrgl-field-lbl" }, this.t("分片包范围", "Fragment Packets")),
                  h("input", { class: "xrgl-input", attrs: { placeholder: "tlshello" }, domProps: { value: nm.tls_fragment_packets }, on: { input: function (e) { nm.tls_fragment_packets = e.target.value; } } })
                ]),
                h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                  h("span", { class: "xrgl-field-lbl" }, this.t("分片长度", "Length")),
                  h("input", { class: "xrgl-input", attrs: { placeholder: "100-200" }, domProps: { value: nm.tls_fragment_length }, on: { input: function (e) { nm.tls_fragment_length = e.target.value; } } })
                ]),
                h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                  h("span", { class: "xrgl-field-lbl" }, this.t("分片间隔 (ms)", "Interval (ms)")),
                  h("input", { class: "xrgl-input", attrs: { placeholder: "10-20" }, domProps: { value: nm.tls_fragment_interval }, on: { input: function (e) { nm.tls_fragment_interval = e.target.value; } } })
                ])
              ]) : null
            ]) : null
          ]),
          h("div", { class: "xrgl-modal-foot" }, [
            h("button", { class: "xrgl-btn", on: { click: function () { self.nodeModal = null; } } }, this.t("取消", "Cancel")),
            h("button", { class: "xrgl-btn primary", on: { click: this.doSaveNode } }, this.t("保存", "Save"))
          ])
        ])
      ]) : null;

      var ruleKindBadge = function (kind) {
        if (kind === "full") return { badge: "FULL", cls: "" };
        if (kind === "domain") return { badge: "DOMAIN", cls: "" };
        if (kind === "keyword") return { badge: "KEYWORD", cls: "" };
        if (kind === "regexp") return { badge: "REGEXP", cls: "" };
        if (kind === "geosite") return { badge: "GEOSITE", cls: "geo" };
        if (kind === "geoip") return { badge: "GEOIP", cls: "geo" };
        if (kind === "ip_cidr") return { badge: "IP-CIDR", cls: "ip" };
        if (kind === "port") return { badge: "PORT", cls: "l4" };
        if (kind === "protocol") return { badge: "PROTOCOL", cls: "l4" };
        if (kind === "network") return { badge: "NETWORK", cls: "l4" };
        return { badge: String(kind || "").toUpperCase(), cls: "" };
      };
      var parsePreviewTok = function (raw) {
        var s = String(raw || "").trim();
        var low = s.toLowerCase();
        if (low.indexOf("full:") === 0) return { kind: "full", value: s.slice(5).trim() };
        if (low.indexOf("domain:") === 0) return { kind: "domain", value: s.slice(7).trim() };
        if (low.indexOf("keyword:") === 0) return { kind: "keyword", value: s.slice(8).trim() };
        if (low.indexOf("regexp:") === 0) return { kind: "regexp", value: s.slice(7).trim() };
        if (low.indexOf("geosite:") === 0) return { kind: "geosite", value: s.slice(8).trim() };
        return { kind: "domain", value: s };
      };

      var subPreviewModalEl = this.subPreviewModal ? (function () {
        var sp = self.subPreviewModal;
        var pd = sp.data || null;
        var domArr = (pd && Array.isArray(pd.domains_list)) ? pd.domains_list : [];
        var ipArr = (pd && Array.isArray(pd.ips_list)) ? pd.ips_list : [];
        var curArr = sp.tab === "ips" ? ipArr : domArr;
        var q = (sp.query || "").trim().toLowerCase();
        var shown = q ? curArr.filter(function (l) { return l.toLowerCase().indexOf(q) >= 0; }) : curArr;
        var lim = sp.limit || 200;
        var slice = shown.slice(0, lim);
        var previewPolicy = subPolicies.find(function (item) { return item[0] === (sp.policy || "proxy"); });
        var polTxt = previewPolicy ? previewPolicy[1] : (self.nodeMap[sp.policy] || sp.policy);
        return h("div", { class: "xrgl-modal-mask", on: { click: function (e) { if (e.target === e.currentTarget) self.subPreviewModal = null; } } }, [
          h("div", { class: "xrgl-modal", style: { width: "780px" } }, [
            h("div", { class: "xrgl-modal-head" }, [
              h("div", { class: "xrgl-row", style: { gap: "8px" } }, [
                h("span", self.t("订阅规则预览：", "Preview Subscription: ") + self.ruleLbl(sp.label)),
                h("span", { class: "xrgl-badge muted" }, polTxt)
              ]),
              h("button", { class: "xrgl-btn sm", on: { click: function () { self.subPreviewModal = null; } } }, "×")
            ]),
            h("div", { class: "xrgl-modal-body" }, [
              h("div", { class: "xrgl-re-engbar", style: { marginTop: 0 } }, [
                h("button", {
                  class: "xrgl-re-engtab" + (sp.tab === "domains" ? " active" : ""),
                  on: { click: function () { sp.tab = "domains"; sp.limit = 200; } }
                }, "Xray · " + self.t("域名", "Domains") + " (" + (pd ? (pd.domains || 0) : 0) + ")"),
                h("button", {
                  class: "xrgl-re-engtab" + (sp.tab === "ips" ? " active" : ""),
                  on: { click: function () { sp.tab = "ips"; sp.limit = 200; } }
                }, "NFT · " + self.t("IP / 网段", "IP / CIDR") + " (" + (pd ? (pd.ips || 0) : 0) + ")")
              ]),
              sp.loading
                ? h("div", { style: { padding: "32px", textAlign: "center", fontSize: "12.5px", opacity: 0.7 } }, self.t("读取中...", "Loading..."))
                : (pd && pd.cached
                  ? h("div", { class: "xrgl-re-pane" }, [
                      h("div", { class: "xrgl-row", style: { gap: "8px", flexWrap: "nowrap" } }, [
                        h("input", {
                          class: "xrgl-input",
                          style: { flex: 1, height: "30px", fontSize: "12.5px" },
                          attrs: { type: "search", placeholder: self.t("过滤条件...", "Filter rules...") },
                          domProps: { value: sp.query || "" },
                          on: { input: function (e) { sp.query = e.target.value; sp.limit = 200; } }
                        }),
                        h("button", {
                          class: "xrgl-btn sm",
                          attrs: { disabled: !!sp.fetching },
                          on: { click: self.fetchSubPreview }
                        }, sp.fetching ? "..." : self.t("刷新规则", "Refresh"))
                      ]),
                      h("div", { class: "xrgl-re-list", style: { height: "360px" } },
                        slice.length
                          ? slice.map(function (raw, idx) {
                              var item = (sp.tab === "ips") ? { kind: "ip_cidr", value: String(raw || "").trim() } : parsePreviewTok(raw);
                              var km = ruleKindBadge(item.kind);
                              return h("div", { key: sp.tab + "|" + idx + "|" + item.value, class: "xrgl-re-card" }, [
                                h("div", { class: "xrgl-re-card-main" }, [
                                  h("div", { class: "xrgl-re-val" }, item.value),
                                  h("div", { class: "xrgl-re-meta" }, [
                                    h("span", { class: "xrgl-re-type" + (km.cls ? (" " + km.cls) : "") }, km.badge),
                                    h("span", { class: "xrgl-re-pol" }, polTxt)
                                  ])
                                ])
                              ]);
                            }).concat(shown.length > lim ? [
                              h("button", {
                                class: "xrgl-btn sm",
                                style: { alignSelf: "center", marginTop: "4px" },
                                on: { click: function () { sp.limit = lim + 200; } }
                              }, self.t("加载更多", "Load More") + " (+200 / " + (shown.length - lim) + ")")
                            ] : [])
                          : [h("div", { style: { padding: "32px", textAlign: "center", fontSize: "12.5px", color: "var(--text-weak, #64748b)" } }, self.t("无匹配条目", "No matching entries"))]
                      ),
                      h("div", { style: { fontSize: "11.5px", color: "var(--text-weak, #64748b)", display: "flex", justifyContent: "space-between" } }, [
                        h("span", self.t("当前显示 " + slice.length + " / " + shown.length + " 条", "Showing " + slice.length + " / " + shown.length) + (pd.updated_at ? (" · " + pd.updated_at) : "")),
                        (sp.tab === "ips" ? pd.truncated_ips : pd.truncated_domains) ? h("span", self.t("仅预览前 2500 条", "Preview capped at 2500 lines")) : null
                      ])
                    ])
                  : h("div", { class: "xrgl-re-pane", style: { padding: "28px", alignItems: "center", textAlign: "center" } }, [
                      h("div", { style: { fontSize: "12.5px", color: "var(--text-weak, #64748b)" } },
                        self.t("本地暂无缓存，点击下方「拉取并预览」可立即下载并查看自动拆分后的域名与 IP（不会改变启用状态）。", "No local cache yet. Click 'Fetch & Preview' to inspect split Domains and IPs without changing enabled state.")),
                      h("button", {
                        class: "xrgl-btn primary sm",
                        attrs: { disabled: !!sp.fetching },
                        on: { click: self.fetchSubPreview }
                      }, sp.fetching ? "..." : self.t("拉取并预览", "Fetch & Preview"))
                    ]))
            ]),
            h("div", { class: "xrgl-modal-foot" }, [
              h("button", { class: "xrgl-btn", on: { click: function () { self.subPreviewModal = null; } } }, self.t("关闭", "Close"))
            ])
          ])
        ]);
      })() : null;

      var subEditModalEl = this.subEditModal ? (function () {
        var em = self.subEditModal;
        return h("div", { class: "xrgl-modal-mask", on: { click: function (e) { if (e.target === e.currentTarget) self.subEditModal = null; } } }, [
          h("div", { class: "xrgl-modal", style: { width: "640px" } }, [
            h("div", { class: "xrgl-modal-head" }, [
              h("span", em.isNew ? self.t("新增订阅规则", "Add Subscription Rule") : self.t("编辑订阅规则", "Edit Subscription Rule")),
              h("button", { class: "xrgl-btn sm", on: { click: function () { self.subEditModal = null; } } }, "×")
            ]),
            h("div", { class: "xrgl-modal-body" }, [
              h("div", { class: "xrgl-sec" }, [
                h("div", { class: "xrgl-sec-title" }, [
                  h("span", self.t("基础配置", "Basic Settings")),
                  h("div", { class: "xrgl-row", style: { gap: "6px", fontWeight: 500, textTransform: "none", letterSpacing: 0, color: "var(--text-regular, inherit)" } }, [
                    h("span", { style: { fontSize: "12px" } }, self.t("启用", "Enabled")),
                    sw(em.enabled === "1", function (v) { em.enabled = v ? "1" : "0"; })
                  ])
                ]),
                h("div", { class: "xrgl-grid-2c" }, [
                  h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                    h("span", { class: "xrgl-field-lbl" }, self.t("规则名称", "Rule Name")),
                    h("input", { class: "xrgl-input", attrs: { placeholder: self.t("例如：游戏下载 CDN 直连", "e.g. Game Download CDN") }, domProps: { value: em.label }, on: { input: function (e) { em.label = e.target.value; } } })
                  ]),
                  h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                    h("span", { class: "xrgl-field-lbl" }, policyLabels.policy),
                    outboundSelect(subPolicies, em.policy, function (value) { em.policy = value; })
                  ])
                ])
              ]),
              h("div", { class: "xrgl-sec" }, [
                h("div", { class: "xrgl-sec-title" }, [
                  h("span", self.t("规则订阅地址（自动格式转换）", "Rule Subscription URL (Auto-Convert)")),
                  h("span", { style: { fontSize: "11px", opacity: 0.65, fontWeight: 400 } }, self.t("域名 → GeoData .dat · IP → 内核 NFT", "Domains → GeoData .dat · IPs → Kernel NFT"))
                ]),
                h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                  h("input", { class: "xrgl-input", style: { fontFamily: "Consolas, Monaco, monospace", fontSize: "12px" }, attrs: { placeholder: "https://raw.githubusercontent.com/.../rules.list" }, domProps: { value: em.url }, on: { input: function (e) { em.url = e.target.value; } } }),
                  h("span", { class: "xrgl-hint" }, self.t("一条订阅规则对应一个 URL；修改完成后请点击列表右上角「保存并应用」统一编译生效。", "One URL per subscription rule; click 'Save & Apply' after editing to compile and reload."))
                ])
              ])
            ]),
            h("div", { class: "xrgl-modal-foot" }, [
              h("button", { class: "xrgl-btn", on: { click: function () { self.subEditModal = null; } } }, self.t("取消", "Cancel")),
              h("button", { class: "xrgl-btn primary", on: { click: self.doSaveSubEdit } }, self.t("确定", "Confirm"))
            ])
          ])
        ]);
      })() : null;

      var ruleModalEl = this.ruleModal ? (function () {
        var rm = self.ruleModal;
        var isXray = rm.engine === "xray";
        var isDnat = !isXray && rm.outbound === "nft-dnat";
        var title = rm.mode === "geodata"
          ? self.t("编辑地区分流规则", "Edit GeoData Rule")
          : (rm.mode === "system" ? self.t("编辑系统规则", "Edit System Rule")
            : (rm.id ? self.t("编辑分流规则", "Edit Routing Rule") : self.t("添加分流规则", "Add Routing Rule")));
        var row = function (label, children) {
          return h("div", { class: "xrgl-rule-row" }, [
            h("span", { class: "xrgl-field-lbl" }, label),
            h("div", { class: "xrgl-rule-controls" }, children)
          ]);
        };
        var pill = function (label, selected, onClick) {
          return h("button", {
            class: "xrgl-pick-pill" + (selected ? " on" : ""),
            attrs: { type: "button", "aria-pressed": String(selected) },
            on: { click: onClick }
          }, label);
        };
        var helperTypes = isXray ? [
          ["domain", self.t("子域名匹配 (domain:)", "Domain Suffix (domain:)")],
          ["full", self.t("全匹配 (full:)", "Exact Domain (full:)")],
          ["keyword", self.t("关键字匹配 (keyword:)", "Domain Keyword (keyword:)")],
          ["regexp", self.t("正则匹配 (regexp:)", "Domain Regex (regexp:)")],
          ["geosite", self.t("GeoSite 域名库", "GeoSite Database")],
          ["geoip", self.t("GeoIP 地址库", "GeoIP Database")],
          ["ip_cidr", "IP / CIDR"]
        ] : [
          ["ip_cidr", "IP / CIDR"],
          ["geoip", self.t("GeoIP 地址库", "GeoIP Database")]
        ];
        var helperPlaceholders = {
          domain: "example.com",
          full: "www.example.com",
          keyword: "example",
          regexp: "^.*\\.example\\.com$",
          geosite: self.t("搜索或输入 GeoSite 标签，如 cn、google", "Search or type GeoSite tag (e.g. cn, google)..."),
          geoip: self.t("搜索或输入 GeoIP 标签，如 cn、private", "Search or type GeoIP tag (e.g. cn, private)..."),
          ip_cidr: "192.168.0.0/16, 2001:db8::/32"
        };
        var isGeo = rm.helperType === "geoip" || rm.helperType === "geosite";
        var setHelperType = function (type) {
          rm.helperType = type;
          rm.geoPickerOpen = false;
          rm.geoPickerQuery = "";
        };
        var helperInput = h("input", {
          class: "xrgl-input",
          ref: "ruleMatchInput",
          attrs: { "aria-label": self.t("辅助输入", "Match helper"), placeholder: helperPlaceholders[rm.helperType], autocomplete: "off" },
          domProps: { value: rm.helperValue },
          on: {
            input: function (event) { rm.helperValue = event.target.value; },
            keydown: function (event) {
              if (!event.isComposing && event.key === "Enter") {
                event.preventDefault();
                self.appendRuleMatch(rm, false);
              }
            }
          }
        });

        var networkOptions = [["", "TCP+UDP"], ["tcp", "TCP"], ["udp", "UDP"]];
        var sniffOptions = [["http", "HTTP"], ["tls", "TLS"], ["quic", "QUIC"], ["bittorrent", "BitTorrent"]];
        var matchLabel = isDnat ? self.t("原目标 IP", "Original Destination IP") : self.t("匹配规则", "Match Rules");
        var close = function () { self.ruleModal = null; };

        return h("div", { class: "xrgl-modal-mask", on: { click: function (e) { if (e.target === e.currentTarget) close(); } } }, [
          h("div", { class: "xrgl-modal", style: { width: "760px" } }, [
            h("div", { class: "xrgl-modal-head" }, [
              h("span", title),
              h("button", { class: "xrgl-btn sm", attrs: { type: "button", "aria-label": self.t("关闭", "Close") }, on: { click: close } }, "×")
            ]),
            h("div", { class: "xrgl-modal-body xrgl-rule-form" }, [
              row(self.t("分流规则名称", "Rule Name"), [
                h("div", { class: "xrgl-rule-name" }, [
                  h("input", {
                    class: "xrgl-input", attrs: { "aria-label": self.t("分流规则名称", "Rule Name"), placeholder: self.t("例如：我的直连网站", "e.g. My Direct Sites") },
                    domProps: { value: rm.label }, on: { input: function (e) { rm.label = e.target.value; } }
                  }),
                  h("div", { class: "xrgl-row", style: { flexWrap: "nowrap", gap: "6px" } }, [
                    h("span", self.t("启用", "Enable")),
                    sw(rm.enabled === "1", function (on) { rm.enabled = on ? "1" : "0"; })
                  ])
                ])
              ]),
              row(self.t("分流规则类型", "Rule Engine"), [
                h("div", { class: "xrgl-re-engbar", style: { margin: 0 } }, ["xray", "nft"].map(function (engine) {
                  var active = rm.engine === engine;
                  return h("button", {
                    class: "xrgl-re-engtab" + (active ? " active" : ""),
                    attrs: { type: "button", disabled: !!rm.id && !active, "aria-pressed": String(active) },
                    on: { click: function () {
                      if (rm.id || active) return;
                      rm.engine = engine;
                      if (engine === "nft" && rm.outbound === "auto") rm.outbound = "proxy-out";
                      if (engine === "xray" && rm.outbound === "nft-reject") rm.outbound = "block-out";
                      if (engine === "xray" && rm.outbound === "nft-dnat") rm.outbound = "proxy-out";
                      setHelperType(engine === "nft" ? "ip_cidr" : "domain");
                      rm.helperValue = "";
                    } }
                  }, engine.toUpperCase());
                })),
                h("span", { class: "xrgl-rule-tip" }, self.t("IP 和端口分流推荐用 NFT，域名和网址分流推荐用 XRAY。", "Use NFT for IP and port routing, and XRAY for domain and website routing.") +
                  (rm.id ? " " + self.t("已有规则的类型已锁定。", "The engine is locked for existing rules.") : ""))
              ]),
              row(policyLabels.policy, [
                outboundSelect(routingPolicies(rm.engine), rm.outbound, function (value) {
                  rm.outbound = value;
                  if (rm.outbound === "nft-dnat" && !rm.helperValue) setHelperType("ip_cidr");
                }),
                isDnat ? h("div", { class: "xrgl-rule-dnat" }, [
                  h("div", { class: "xrgl-pick-pills" }, [
                    pill(self.t("转发到指定 IP", "Forward to an IP"), !rm.dnatSelf, function () { rm.dnatSelf = false; }),
                    pill(self.t("转回发起设备", "Forward to sender"), rm.dnatSelf, function () { rm.dnatSelf = true; })
                  ]),
                  h("div", { class: "xrgl-rule-dnat-target" }, [
                    rm.dnatSelf ? null : h("label", { class: "xrgl-rule-controls" }, [
                      h("span", { class: "xrgl-field-lbl" }, self.t("转发目标 IP", "Destination IP")),
                      h("input", {
                        class: "xrgl-input", attrs: { placeholder: "192.168.8.10 / 2001:db8::10" },
                        domProps: { value: rm.dnatAddress }, on: { input: function (e) { rm.dnatAddress = e.target.value; } }
                      })
                    ]),
                    h("label", { class: "xrgl-rule-controls" }, [
                      h("span", { class: "xrgl-field-lbl" }, self.t("转发目标端口", "Destination Port")),
                      h("input", {
                        class: "xrgl-input", attrs: { inputmode: "numeric", placeholder: self.t("留空沿用原端口", "Keep original if blank") },
                        domProps: { value: rm.dnatPort }, on: { input: function (e) { rm.dnatPort = e.target.value; } }
                      })
                    ])
                  ].filter(Boolean)),
                  h("span", { class: "xrgl-rule-tip" }, self.t("在下方填写原目标端口和 IP 条件。回环 SNAT 自动处理。", "Set the original destination port and IP conditions below. Hairpin SNAT is automatic."))
                ]) : null
              ]),
              row(isDnat ? self.t("原目标端口", "Original Destination Port") : self.t("目标端口", "Target Port"), [
                h("input", {
                  class: "xrgl-input", attrs: {
                    "aria-label": isDnat ? self.t("原目标端口", "Original Destination Port") : self.t("目标端口", "Target Port"),
                    placeholder: "443, 853, 8000-8080"
                  },
                  domProps: { value: rm.portText }, on: { input: function (e) { rm.portText = e.target.value; } }
                }),
                h("div", { class: "xrgl-pick-pills" }, ["443", "853", "3478", "51820", "22"].map(function (port) {
                  return pill(port, splitRuleTokens(rm.portText).includes(port), function () { rm.portText = toggleTagVal(rm.portText, port); });
                }))
              ]),
              row(self.t("协议", "Protocol"), [
                h("div", { class: "xrgl-pick-pills" }, networkOptions.map(function (item) {
                  return pill(item[1], rm.network === item[0], function () { rm.network = item[0]; });
                })),
                isXray ? h("div", { class: "xrgl-pick-pills", attrs: { role: "group", "aria-label": self.t("嗅探协议", "Sniffed Protocols") } }, sniffOptions.map(function (item) {
                  return pill(item[1], rm.protocols.includes(item[0]), function () {
                    var index = rm.protocols.indexOf(item[0]);
                    if (index >= 0) rm.protocols.splice(index, 1);
                    else rm.protocols.push(item[0]);
                  });
                })) : null
              ]),
              row(matchLabel, [
                h("div", { class: "xrgl-rule-helper" }, [
                  h("select", {
                    class: "xrgl-select", attrs: { "aria-label": self.t("匹配类型", "Match Type") },
                    domProps: { value: rm.helperType }, on: { change: function (e) {
                      setHelperType(e.target.value); rm.helperValue = "";
                    } }
                  }, helperTypes.map(function (item) { return option(h, item[0], item[1], rm.helperType); })),
                  isGeo ? h("div", { class: "xrgl-geo-match" }, [
                    helperInput,
                    h("button", {
                      class: "xrgl-btn xrgl-geo-match-toggle",
                      ref: "ruleGeoToggle",
                      attrs: { type: "button", "aria-haspopup": "dialog", "aria-controls": rm.geoPickerOpen ? "xrgl-rule-geo-dialog" : null },
                      on: { click: function () {
                        rm.geoPickerOpen = true;
                        self.$nextTick(function () {
                          if (self.$refs.ruleGeoDialog)
                            openGeoTagDialog(self.$refs.ruleGeoDialog, self.$refs.ruleMatchInput, self.$refs.ruleGeoSearch);
                        });
                      } }
                    }, self.t("选择标签", "Select Tags"))
                  ]) : helperInput,
                  h("button", { class: "xrgl-btn sm primary", attrs: { type: "button" }, on: { click: function () { self.appendRuleMatch(rm, false); } } }, self.t("添加", "ADD"))
                ]),
                h("textarea", {
                  class: "xrgl-textarea xrgl-rule-matches",
                  attrs: { rows: 6, "aria-label": matchLabel, placeholder: isXray ? "domain:example.com\nfull:www.example.com\ngeosite:cn" : "192.168.0.0/16\n2001:db8::/32\ngeoip:cn" },
                  domProps: { value: rm.contentText }, on: { input: function (e) { rm.contentText = e.target.value; } }
                }),
                h("span", { class: "xrgl-rule-tip" }, self.t("每行一条，可直接输入或使用上方工具添加。", "Enter one match per line, or use the helper above."))
              ]),
              rm.engine === "xray" ? h("div", { class: "xrgl-re-modbox" }, [
                h("div", { class: "xrgl-re-modhead" }, [
                  h("label", { class: "xrgl-re-chk" }, [
                    h("input", {
                      attrs: { type: "checkbox" },
                      domProps: { checked: !!rm.useDnsOpt },
                      on: { change: function (e) { rm.useDnsOpt = !!e.target.checked; } }
                    }),
                    h("span", self.t("DNS 分流与防污染（针对域名）", "DNS Routing & Anti-Pollution (For Domains)"))
                  ]),
                  h("span", { style: { fontSize: "11.5px", color: "var(--text-weak, #64748b)" } },
                    self.t("勾选后可指定该规则组使用的 DNS 及防污染回退", "Check to configure custom DNS server and anti-pollution fallback"))
                ]),
                rm.useDnsOpt ? h("div", { class: "xrgl-grid-2c", style: { paddingTop: "2px" } }, [
                  h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                    h("span", { class: "xrgl-field-lbl" }, self.t("DNS 服务器", "DNS Server")),
                    h("select", { class: "xrgl-select", domProps: { value: rm.dns_server }, on: { change: function (e) { rm.dns_server = e.target.value; } } }, [
                      h("option", { attrs: { value: "auto" } }, self.t("自动（跟随出站）", "Auto (Follow Outbound)")),
                      h("option", { attrs: { value: "preset_dns_direct" } }, self.t("直连 DNS (ECS)", "Direct DNS (with ECS)")),
                      h("option", { attrs: { value: "preset_dns_proxy" } }, self.t("代理 DNS (无 ECS)", "Proxy DNS (No ECS)")),
                      h("option", { attrs: { value: "preset_dns_fallback" } }, self.t("兜底 DNS (ECS)", "Fallback DNS (with ECS)")),
                      h("option", { attrs: { value: "default-dns" } }, self.t("运营商 WAN DNS (ECS)", "ISP WAN DNS (with ECS)")),
                      h("option", { attrs: { value: "reject" } }, self.t("拒绝解析 (NXDOMAIN)", "Reject DNS (NXDOMAIN)")),
                      h("option", { attrs: { value: "none" } }, self.t("跳过 DNS", "Skip DNS"))
                    ])
                  ]),
                  h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                    h("div", { class: "xrgl-row", style: { justifyContent: "space-between", flexWrap: "wrap", gap: "6px" } }, [
                      h("div", { class: "xrgl-row", style: { gap: "5px", flexWrap: "wrap" } }, [
                        h("span", { class: "xrgl-field-lbl" }, self.t("期望 GeoIP", "Expected GeoIP")),
                        sw(rm.dns_geoip_match !== "0", function (v) { rm.dns_geoip_match = v ? "1" : "0"; }, false, self.t("必须命中", "Must match")),
                        h("span", { style: { fontSize: "12px" } }, rm.dns_geoip_match === "0" ? self.t("不得命中", "Must not match") : self.t("必须命中", "Must match"))
                      ]),
                      h("div", { class: "xrgl-row", style: { gap: "5px" } }, [
                        h("span", { style: { fontSize: "11.5px", opacity: 0.8 } }, self.t("防污染回退", "Anti-pollution fallback")),
                        sw(rm.dns_fallback === "1", function (v) { rm.dns_fallback = v ? "1" : "0"; })
                      ])
                    ]),
                    h("input", { class: "xrgl-input", attrs: { placeholder: self.t("如 cn,ru（留空默认 cn）", "e.g. cn,ru (default cn)") }, domProps: { value: rm.expGeoText }, on: { input: function (e) { rm.expGeoText = e.target.value; } } })
                  ])
                ]) : null
              ]) : null
            ]),
            h("div", { class: "xrgl-modal-foot" }, [
              h("button", { class: "xrgl-btn", attrs: { type: "button" }, on: { click: close } }, self.t("取消", "Cancel")),
              h("button", { class: "xrgl-btn primary", attrs: { type: "button", disabled: rm.saving }, on: { click: self.doSaveRule } }, self.t("保存并应用", "Save & Apply"))
            ])
          ])
        ]);
      })() : null;

      var ruleGeoDialogEl = this.ruleModal && this.ruleModal.geoPickerOpen ? h("dialog", {
        ref: "ruleGeoDialog", class: "xrgl-geo-dialog",
        attrs: { id: "xrgl-rule-geo-dialog", "aria-labelledby": "xrgl-rule-geo-title" },
        on: {
          keydown: function (event) { if (event.key === "Escape") event.stopPropagation(); },
          close: function () {
            if (self.ruleModal) self.ruleModal.geoPickerOpen = false;
            self.$nextTick(function () {
              if (self.$refs.ruleGeoToggle) self.$refs.ruleGeoToggle.focus({ preventScroll: true });
            });
          }
        }
      }, [
        h("div", { class: "xrgl-modal-head", attrs: { id: "xrgl-rule-geo-title" } }, self.t("选择标签", "Select Tags")),
        h("div", { class: "xrgl-modal-body" }, [renderGeoPickerObj(this.ruleModal, "helperValue", "", this.ruleModal.helperType, true)]),
        h("div", { class: "xrgl-modal-foot" }, [
          h("button", { class: "xrgl-btn", attrs: { type: "button" }, on: { click: function () { self.$refs.ruleGeoDialog.close(); } } }, self.t("关闭", "Close"))
        ])
      ]) : null;

      var geoSwitchModalEl = this.geoSwitchModal ? (function () {
        var gm = self.geoSwitchModal;
        return h("div", { class: "xrgl-modal-mask", on: { click: function (e) { if (e.target === e.currentTarget) self.geoSwitchModal = null; } } }, [
          h("div", { class: "xrgl-modal", style: { width: "540px" } }, [
            h("div", { class: "xrgl-modal-head" }, [
              h("span", gm.blocked ? self.t("禁止切换 GeoData 源", "Cannot Switch GeoData Source") : self.t("确认切换 GeoData 源", "Confirm GeoData Source Switch")),
              h("button", { class: "xrgl-btn sm", on: { click: function () { self.geoSwitchModal = null; } } }, "×")
            ]),
            h("div", { class: "xrgl-modal-body" }, gm.blocked ? [
              h("div", { class: "xrgl-alert", style: { borderColor: "var(--error, #dc2626)", color: "var(--error, #dc2626)", background: "rgba(229,62,62,0.08)" } },
                self.t(
                  "当前地区（" + gm.regionName + "）强依赖 " + gm.requiredTags.map(function (t) { return gm.kind + ":" + t; }).join("、") + "，所选源「" + (gm.meta ? gm.meta.name : gm.nextSrc) + "」不包含该地区核心数据，禁止切换。",
                  "Current region (" + gm.regionName + ") strictly requires " + gm.requiredTags.map(function (t) { return gm.kind + ":" + t; }).join(", ") + ", which is not included in " + (gm.meta ? gm.meta.name : gm.nextSrc) + "."
                )),
              h("p", { style: { margin: "8px 0 0", fontSize: "13px" } }, self.t("请先在首页切换至兼容地区后，再切换此 GeoData 数据源。", "Please switch to a compatible region on the Home page first before selecting this GeoData source."))
            ] : [
              h("p", { style: { margin: "0 0 10px", fontSize: "13px" } },
                self.t(
                  "确定应用以下 GeoData 变更并立即下载更新吗？（" + gm.summaryText + "）",
                  "Apply GeoData changes (" + gm.summaryText + ") and download now?"
                )),
              gm.largeWarn ? h("div", { class: "xrgl-alert", style: { marginBottom: "10px" } },
                self.t("提示：该完整版 GeoSite 体积约 90.6 MB，请确保路由器有足够的闪存空间与内存。", "Warning: this full GeoSite file is ~90.6 MB uncompressed. Ensure sufficient flash storage and RAM.")) : null,
              gm.missingTags.length ? h("div", { class: "xrgl-alert", style: { marginBottom: "0" } }, [
                h("strong", self.t("以下非地区强依赖标签在目标源中可能缺失：", "Non-mandatory active tags missing in target source: ")),
                h("span", gm.missingTags.join("、") + self.t("。仍允许切换，切换后可按需编辑对应规则。", ". Switching is allowed, and you can edit affected rules afterward."))
              ]) : null
            ]),
            h("div", { class: "xrgl-modal-foot" }, gm.blocked ? [
              h("button", { class: "xrgl-btn primary", on: { click: function () { self.geoSwitchModal = null; } } }, self.t("知道了", "OK"))
            ] : [
              h("button", { class: "xrgl-btn", on: { click: function () { self.geoSwitchModal = null; } } }, self.t("取消", "Cancel")),
              h("button", { class: "xrgl-btn primary", on: { click: self.applyGeoSection } }, self.t("确认切换并下载", "Confirm & Download"))
            ])
          ])
        ]);
      })() : null;

      var lanModalEl = this.lanModal ? h("div", { class: "xrgl-modal-mask", on: { click: function (e) { if (e.target === e.currentTarget) self.lanModal = null; } } }, [
        h("div", { class: "xrgl-modal", style: { width: "600px" } }, [
          h("div", { class: "xrgl-modal-head" }, [
            h("span", this.lanModal.id ? this.t("编辑设备规则", "Edit LAN Device") : this.t("添加局域网设备规则", "Add LAN Device")),
            h("button", { class: "xrgl-btn sm", on: { click: function () { self.lanModal = null; } } }, "×")
          ]),
          h("div", { class: "xrgl-modal-body" }, [
            h("div", { class: "xrgl-sec" }, [
              h("div", { class: "xrgl-sec-title" }, [
                h("span", this.t("设备识别", "Device Identity")),
                h("div", { class: "xrgl-row", style: { gap: "6px", fontWeight: 500, textTransform: "none", letterSpacing: 0, color: "var(--text-regular, inherit)" } }, [
                  h("span", { style: { fontSize: "12px" } }, this.t("启用", "Enabled")),
                  sw(this.lanModal.enabled === "1", function (v) { self.lanModal.enabled = v ? "1" : "0"; })
                ])
              ]),
              h("div", { class: "xrgl-field" }, [
                h("span", { class: "xrgl-field-lbl" }, this.t("设备名称", "Device Name")),
                h("input", { class: "xrgl-input", attrs: { placeholder: this.t("例如：客厅电视 / 游戏主机", "e.g. Living Room TV / PS5") }, domProps: { value: this.lanModal.label }, on: { input: function (e) { self.lanModal.label = e.target.value; } } })
              ]),
              h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                h("span", { class: "xrgl-field-lbl" }, "MAC / IP / CIDR"),
                h("div", { class: "xrgl-row", style: { flexWrap: "nowrap" } }, [
                  h("input", { class: "xrgl-input", style: { flex: 1 }, attrs: { placeholder: "AA:BB:CC:DD:EE:FF or 192.168.8.x" }, domProps: { value: this.lanModal.target }, on: { input: function (e) { self.lanModal.target = e.target.value; } } }),
                  h("select", { class: "xrgl-select", style: { width: "175px", flexShrink: 0 }, domProps: { value: "" }, on: { change: function (e) { var v = e.target.value; if (v) { self.lanModal.target = v; if (!self.lanModal.label) { var found = (st.dhcp_leases || []).find(function (d) { return d.mac === v; }); if (found && found.name) self.lanModal.label = found.name; } } e.target.value = ""; } } },
                    [h("option", { attrs: { value: "" } }, "+ " + this.t("从在线设备选择...", "Pick online..."))].concat((st.dhcp_leases || []).map(function (d) { return h("option", { attrs: { value: d.mac } }, (d.name || d.ip) + " (" + d.mac + ")"); })))
                ])
              ])
            ]),
            h("div", { class: "xrgl-sec" }, [
              h("div", { class: "xrgl-sec-title" }, [h("span", this.t("流量策略", "Traffic Policy"))]),
              h("div", { class: "xrgl-field", style: { marginBottom: this.lanModal.mode === "outbound" ? "10px" : 0 } }, [
                h("span", { class: "xrgl-field-lbl" }, policyLabels.policy),
                h("select", { class: "xrgl-select", attrs: { "aria-label": policyLabels.policy }, domProps: { value: this.lanModal.mode },
                  on: { change: function (e) { self.lanModal.mode = e.target.value; } }
                }, devicePolicies.map(function (item) { return option(h, item[0], item[1], self.lanModal.mode); }))
              ]),
              this.lanModal.mode === "outbound" ? h("div", { class: "xrgl-field", style: { marginBottom: 0 } }, [
                h("span", { class: "xrgl-field-lbl" }, policyLabels.dedicated),
                outboundSelect([["", policyLabels.select], ["proxy-out", self.t("主代理", "Main Proxy")]],
                  this.lanModal.outbound, function (value) { self.lanModal.outbound = value; }, { "aria-label": policyLabels.dedicated }),
                h("div", { class: "xrgl-row", style: { gap: "6px" } }, [
                  sw(this.lanModal.outbound_global === "1", function (v) { self.lanModal.outbound_global = v ? "1" : "0"; }, false, this.t("全局代理", "Global Proxy")),
                  h("span", this.t("全局代理", "Global Proxy"))
                ])
              ]) : null
            ])
          ]),
          h("div", { class: "xrgl-modal-foot" }, [
            h("button", { class: "xrgl-btn", on: { click: function () { self.lanModal = null; } } }, this.t("取消", "Cancel")),
            h("button", { class: "xrgl-btn primary", on: { click: this.doSaveLan } }, this.t("保存", "Save"))
          ])
        ])
      ]) : null;

      var body = homeView;
      if (this.activeTab === "routing") body = routingView;
      else if (this.activeTab === "access") body = accessView;
      else if (this.activeTab === "logs") body = logsView;

      return h("div", { class: "xrgl-wrap" }, [
        h("gl-title", { props: { title: "XRoute (Xray-Core)" } }),
        h("gl-card", [
          h("div", { class: "xrgl-tabs" }, [
              h("div", { class: "xrgl-tabs-nav" }, [
              ["home", "routing", "access", "logs"].map(function (tab, index) {
                var labels = [self.t("首页", "Home"), self.t("分流与 DNS", "Routing Settings"), self.t("访问控制", "Access Control"), self.t("运行日志", "Runtime Logs")];
                var active = self.activeTab === tab;
                return h("button", {
                  class: "xrgl-tab" + (active ? " active" : ""),
                  attrs: { type: "button", "aria-current": active ? "page" : null },
                  on: { click: function () { self.activeTab = tab; if (tab === "logs") self.loadLogs(); if (tab === "home") self.refreshHomeLatency(); } }
                }, labels[index]);
              })
            ]),
            h("div", { class: "xrgl-row", style: { paddingBottom: "6px" } }, [
              h("span", { class: "xrgl-badge " + (rt.running ? "ok" : "err") }, [
                h("span", { class: "xrgl-dot" + (rt.running ? " live" : "") }),
                h("span", (rt.running ? this.t("运行中", "Running") : this.t("已停止", "Stopped")) + " · " + (isGlobal ? this.t("全局模式", "Global") : this.t("代理模式", "Proxy")))
              ])
            ])
          ]),
          body
        ]),
        presetModalEl,
        qrModalEl,
        subQrModalEl,
        importModalEl,
        nodeModalEl,
        subPreviewModalEl,
        subEditModalEl,
        geoSwitchModalEl,
        ruleModalEl,
        ruleGeoDialogEl,
        lanModalEl,
        this.toastMsg ? h("div", { class: "xrgl-toast " + this.toastKind }, this.toastMsg) : null
      ]);
    }
  };

  if (typeof module !== "undefined") module.exports = XRouteApp;
  return XRouteApp;
})();
