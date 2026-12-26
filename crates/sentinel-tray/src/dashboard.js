(function () {
  'use strict';

  function extractFragmentToken() {
    const rawHash = location.hash ? location.hash.slice(1) : '';
    const params = new URLSearchParams(rawHash);
    const tok = params.get('token') || '';
    if (tok) {
      sessionStorage.setItem('sentinel_token', tok);
      history.replaceState(null, '', location.pathname);
      return tok;
    }
    return sessionStorage.getItem('sentinel_token') || '';
  }

  const TOKEN = extractFragmentToken();
  const headers = {
    'X-Sentinel-Token': TOKEN,
    'Content-Type': 'application/json',
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function pill(kind, text) {
    return el('span', 'pill ' + kind, text);
  }

  function kvRow(label, valueNodeOrText) {
    const row = el('div', 'kv');
    row.append(el('span', 'k', label));
    const v = el('span', 'v');
    if (valueNodeOrText instanceof Node) {
      v.append(valueNodeOrText);
    } else {
      v.textContent = valueNodeOrText !== undefined && valueNodeOrText !== null
        ? String(valueNodeOrText)
        : '-';
    }
    row.append(v);
    return row;
  }

  function isSafeGithubUrl(url) {
    return typeof url === 'string' && url.startsWith('https://github.com/');
  }

  function showToast(msg) {
    const banner = document.getElementById('toastBanner');
    if (!msg) {
      banner.classList.remove('show');
      banner.replaceChildren();
      return;
    }
    const textSpan = el('span', '', msg);
    const dismissBtn = el('button', '', 'Dismiss');
    dismissBtn.type = 'button';
    dismissBtn.addEventListener('click', function () {
      banner.classList.remove('show');
    });
    banner.replaceChildren(textSpan, dismissBtn);
    banner.classList.add('show');
  }

  function buildUpdateRow(labelPrefix, curVer, latestVer, releaseUrl, actionName, buttonLabel) {
    const row = el('div', 'update-row');
    const info = el('span');
    info.append(document.createTextNode(labelPrefix + ' '));
    info.append(el('strong', '', curVer + ' -> ' + latestVer));
    info.append(document.createTextNode(' available'));
    if (isSafeGithubUrl(releaseUrl)) {
      info.append(document.createTextNode(' ('));
      const link = el('a', '', 'release notes');
      link.href = releaseUrl;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      info.append(link);
      info.append(document.createTextNode(')'));
    }
    const btn = el('button', 'primary', buttonLabel);
    btn.type = 'button';
    btn.dataset.action = actionName;
    row.append(info, btn);
    return row;
  }

  function fmtMbps(bps) {
    if (bps < 0) return 'FAIL';
    if (bps > 0) return (bps / 1e6).toFixed(1) + 'M';
    return '-';
  }

  function setActionDisabled(actionName, disabled) {
    const btns = document.querySelectorAll('button[data-action="' + actionName + '"]');
    for (const btn of btns) {
      btn.disabled = Boolean(disabled);
    }
  }

  function applyControls(s) {
    const c = s.controls || {};
    const auth = s.auth_label || 'Admin';
    const privTitle = document.getElementById('privTitle');
    if (privTitle) {
      privTitle.textContent = 'Privileged Controls · ' + auth;
    }
    const directBtn = document.getElementById('directBtn');
    if (directBtn) {
      directBtn.textContent = c.daemon_running
        ? 'Pause Guard & VPN (Direct Mode)'
        : 'Emergency Unlock to Direct';
    }
    setActionDisabled('best', !c.can_connect_best);
    setActionDisabled('reconnect', !c.can_reconnect);
    setActionDisabled('disconnect', !c.can_disconnect);
    setActionDisabled('test_latencies', !c.can_test_profiles);
    setActionDisabled('deep_test', !c.can_test_profiles);
    setActionDisabled('bypass', !c.can_pause_bypass);
    setActionDisabled('unlock_direct', !c.can_pause_direct);
    setActionDisabled('lock', !c.can_lock);
    setActionDisabled('mode_gui', !c.can_switch_to_gui);
    setActionDisabled('mode_headless', !c.can_switch_to_headless);
    setActionDisabled('restart_throne', !c.can_restart_throne);
    setActionDisabled('start_daemons', !c.can_start_daemons);
    setActionDisabled('stop_daemons', !c.can_stop_daemons);
  }

  async function loadState() {
    if (!TOKEN) {
      showToast('Missing session token. Open the dashboard from the Throne Sentinel menu bar.');
      return;
    }
    try {
      const r = await fetch('/api/state', { headers: headers });
      if (!r.ok) {
        if (r.status === 401) {
          showToast('Unauthorized session token. Re-open the dashboard from the menu bar.');
        }
        return;
      }
      const s = await r.json();
      document.getElementById('sentinelVer').textContent = 'v' + (s.sentinel_version || '');
      const dot = document.getElementById('healthDot');
      dot.className = 'dot ' + (s.health || '');
      applyControls(s);

      // Update banner
      const auth = s.auth_label || 'Admin';
      const ub = document.getElementById('updateBanner');
      const updateRows = [];
      if (s.throne_update && s.throne_update.update_available) {
        updateRows.push(buildUpdateRow(
          'Throne',
          s.throne_update.current_version,
          s.throne_update.latest_version,
          s.throne_update.release_url,
          'update_throne',
          'Install Throne Update · ' + auth
        ));
      }
      if (s.sentinel_update && s.sentinel_update.update_available) {
        updateRows.push(buildUpdateRow(
          'Throne Sentinel',
          'v' + s.sentinel_update.current_version,
          'v' + s.sentinel_update.latest_version,
          s.sentinel_update.release_url,
          'self_update',
          'Install Sentinel Update · ' + auth
        ));
      }
      if (updateRows.length > 0) {
        ub.replaceChildren(...updateRows);
        ub.classList.add('show');
      } else {
        ub.replaceChildren();
        ub.classList.remove('show');
      }

      // Throne card
      const tc = document.getElementById('throneCard');
      if (s.throne) {
        const t = s.throne;
        const ksClass = t.kill_switch === 'armed' ? 'ok' : 'bad';
        const modeText = t.capabilities && t.capabilities.headless ? 'Headless' : 'Desktop GUI';
        const throneRows = [
          kvRow('Version', t.version + ' (' + modeText + ')'),
          kvRow('State', pill(t.core ? 'ok' : 'bad', t.state)),
          kvRow('Profile', t.profile ? '#' + t.profile.id + ' ' + t.profile.name : 'none'),
          kvRow('TUN / Route', (t.tun ? 'TUN on' : 'TUN off') + (t.route ? ' · ' + t.route.name : '')),
          kvRow('Kill Switch', pill(ksClass, t.kill_switch)),
        ];
        if (t.degraded) {
          throneRows.push(kvRow('Degraded', pill('warn', t.degraded)));
        }
        tc.replaceChildren(...throneRows);
      } else {
        tc.replaceChildren(
          kvRow('Status', pill('bad', 'OFFLINE')),
          kvRow('Error', s.throne_error || 'connection failed')
        );
      }

      // Egress card
      const ec = document.getElementById('egressCard');
      if (s.egress) {
        const e = s.egress;
        const c = s.controls || {};
        if (e.ok) {
          ec.replaceChildren(
            kvRow('Status', pill('ok', 'HEALTHY')),
            kvRow('Public IP', el('span', 'mono', e.ip || '-')),
            kvRow('Location', (e.loc || '-') + ' / ' + (e.colo || '-')),
            kvRow('RTT', (e.latency_ms ?? '-') + ' ms')
          );
        } else if (e.offline) {
          ec.replaceChildren(
            kvRow('Status', pill('warn', 'NO NETWORK')),
            kvRow('Info', 'No default route')
          );
        } else {
          const failLabel = (c.is_direct_mode || c.is_bypassed) ? 'FAILED (DIRECT)' : 'FAILED';
          ec.replaceChildren(
            kvRow('Status', pill('warn', failLabel)),
            kvRow('Error', e.error || 'timeout')
          );
        }
      } else {
        ec.replaceChildren(kvRow('Status', 'Checking...'));
      }

      // Guard card
      const gc = document.getElementById('guardCard');
      if (s.daemon) {
        const d = s.daemon;
        const now = Math.floor(Date.now() / 1000);
        const bypassRem = d.bypass_until && d.bypass_until > now ? (d.bypass_until - now) : 0;
        const modeNode = d.paused_direct
          ? pill('warn', 'DIRECT (PAUSED)')
          : (bypassRem > 0
              ? pill('warn', 'BYPASS ' + Math.floor(bypassRem / 60) + 'm ' + (bypassRem % 60) + 's')
              : pill('ok', 'FAIL-CLOSED'));
        const nativeText = d.native_guard === true
          ? 'armed'
          : (d.native_guard === false ? 'absent' : 'unknown');
        const rows = [
          kvRow('Backend', d.backend),
          kvRow('Mode', modeNode),
          kvRow('Fallback Guard', d.fallback_active ? pill('ok', 'ARMED') : pill('warn', 'OFF')),
          kvRow('Native Guard', nativeText),
        ];
        if (d.active_interface) {
          rows.push(kvRow('Active WAN', el('span', 'mono', d.active_interface)));
        }
        if (d.coexistence_active) {
          rows.push(kvRow('Coexistence', d.coexistence_rules + ' rule(s)'));
        }
        gc.replaceChildren(...rows);
      } else if (s.daemon_installed === false) {
        gc.replaceChildren(
          kvRow('Status', pill('warn', 'NOT INSTALLED')),
          kvRow('Hint', el('span', 'mono', 'throne-sentinel install'))
        );
      } else {
        gc.replaceChildren(
          kvRow('Status', pill('warn', 'STOPPED')),
          kvRow('Hint', 'Click Start Background Services')
        );
      }

      // Profiles table
      const pb = document.getElementById('profilesBody');
      const frag = document.createDocumentFragment();
      const ctrl = s.controls || {};
      const activeId = s.throne && s.throne.profile ? s.throne.profile.id : null;
      for (const p of (s.profiles || [])) {
        const isActive = Boolean(ctrl.throne_connected && (p.running || (activeId !== null && activeId === p.id)));
        const tr = el('tr', isActive ? 'active' : '');
        tr.append(el('td', 'mono', '#' + p.id));
        tr.append(el('td', '', p.name || ''));
        tr.append(el('td', 'mono', p.type || ''));

        const ping = p.latency_ms > 0 ? p.latency_ms + 'ms' : (p.latency_ms < 0 ? 'unavail' : '-');
        tr.append(el('td', 'mono', ping));

        const speedTd = el('td', 'mono');
        const fakeGreen = p.latency_ms > 0 && (p.download_bps < 0 || p.upload_bps < 0);
        if (fakeGreen) {
          speedTd.append(pill('warn', 'TSPU stall'));
        } else if (p.download_bps > 0 || p.upload_bps > 0) {
          speedTd.append(pill('ok', fmtMbps(p.download_bps) + ' / ' + fmtMbps(p.upload_bps)));
        } else {
          speedTd.textContent = '-';
        }
        tr.append(speedTd);

        const exitText = p.ip_out ? p.ip_out + (p.country ? ' (' + p.country + ')' : '') : '-';
        tr.append(el('td', 'mono', exitText));
        tr.append(el('td', 'mono', p.address || ''));

        const actionTd = el('td', 'cell-right');
        if (isActive) {
          actionTd.append(pill('ok', 'Active'));
        } else {
          const connectBtn = el('button', '', 'Connect');
          connectBtn.type = 'button';
          connectBtn.dataset.action = 'connect';
          connectBtn.dataset.profileId = String(p.id);
          connectBtn.disabled = !ctrl.throne_up;
          actionTd.append(connectBtn);
        }
        tr.append(actionTd);
        frag.append(tr);
      }
      pb.replaceChildren(frag);

      if (s.last_action_msg) {
        showToast(s.last_action_msg);
      }
    } catch (e) {
      console.error(e);
    }
  }

  async function loadLogs() {
    if (!TOKEN) return;
    try {
      const r = await fetch('/api/logs', { headers: headers });
      if (!r.ok) return;
      const data = await r.json();
      const box = document.getElementById('logsBox');
      box.textContent = (data.lines || []).map(function (l) { return l.text; }).join('\n') || '(no logs)';
      box.scrollTop = box.scrollHeight;
    } catch (e) {
      console.error(e);
    }
  }

  let actionBusy = false;

  async function doAction(action, extra, triggerBtn) {
    if (actionBusy) return;
    actionBusy = true;
    if (triggerBtn) triggerBtn.disabled = true;
    showToast('Running ' + action + '...');
    try {
      const payload = Object.assign({ action: action }, extra || {});
      const r = await fetch('/api/action', {
        method: 'POST',
        headers: headers,
        body: JSON.stringify(payload),
      });
      const res = await r.json();
      showToast(res.message || (res.ok ? 'Done' : 'Failed'));
      await loadState();
      if (action === 'connect' || action === 'reconnect' || action === 'disconnect') {
        await loadLogs();
      }
    } catch (e) {
      showToast('Action error: ' + e);
    } finally {
      actionBusy = false;
      if (triggerBtn && triggerBtn.isConnected) {
        triggerBtn.disabled = false;
      }
      await loadState();
    }
  }

  document.addEventListener('click', function (ev) {
    const btn = ev.target instanceof Element ? ev.target.closest('button') : null;
    if (!btn || btn.disabled) return;
    if (btn.id === 'reloadLogsBtn') {
      loadLogs();
      return;
    }
    const action = btn.dataset.action;
    if (!action) return;
    const extra = {};
    if (btn.dataset.minutes) {
      extra.minutes = Number(btn.dataset.minutes);
    }
    if (btn.dataset.profileId) {
      extra.profile_id = Number(btn.dataset.profileId);
    }
    doAction(action, extra, btn);
  });

  loadState();
  loadLogs();
  setInterval(loadState, 4000);
})();
