(function () {
  const HOST = window.location.origin;
  const btnScan = document.getElementById('btn-scan');
  const btnRefresh = document.getElementById('btn-refresh');
  const tbody = document.getElementById('devices-tbody');
  const deviceCount = document.getElementById('device-count');
  const loading = document.getElementById('loading');
  const errorEl = document.getElementById('error');
  const hostIpEl = document.getElementById('host-ip');
  const gatewayEl = document.getElementById('gateway');
  const routerLink = document.getElementById('router-link');
  const fallbackMsgEl = document.getElementById('fallback-msg');

  function showLoading(show) {
    loading.classList.toggle('hidden', !show);
    if (show) errorEl.classList.add('hidden');
  }

  function showFallbackMessage(msg) {
    fallbackMsgEl.textContent = msg || '';
    fallbackMsgEl.classList.toggle('hidden', !msg);
  }

  function showError(msg) {
    errorEl.textContent = msg;
    errorEl.classList.remove('hidden');
    loading.classList.add('hidden');
  }

  function hideError() {
    errorEl.classList.add('hidden');
  }

  function setGateway(gateway) {
    gatewayEl.textContent = gateway || '--';
    if (gateway) {
      routerLink.href = 'http://' + gateway;
      routerLink.textContent = 'Mở trang quản trị router';
    } else {
      routerLink.href = '#';
      routerLink.textContent = '';
    }
  }

  async function loadInfo() {
    try {
      const res = await fetch(HOST + '/api/info');
      const data = await res.json();
      const addr = data.addresses && data.addresses[0];
      hostIpEl.textContent = addr ? addr.address : window.location.hostname;
    } catch (_) {
      hostIpEl.textContent = window.location.hostname;
    }
  }

  function renderDevices(devices, gateway) {
    deviceCount.textContent = devices ? devices.length : 0;
    setGateway(gateway);
    tbody.innerHTML = '';

    if (!devices || devices.length === 0) {
      tbody.innerHTML = '<tr><td colspan="4" style="text-align:center;color:var(--text-muted);padding:1.5rem;">Chưa có thiết bị nào. Bấm "Quét mạng" để quét.</td></tr>';
      return;
    }

    devices.forEach((d, i) => {
      const tr = document.createElement('tr');
      const isGateway = gateway && d.ip === gateway;
      const tip = isGateway
        ? 'Thử HTTP hoặc HTTPS. Nếu bị chặn, xem sách hướng dẫn router.'
        : 'Nhiều thiết bị (điện thoại, máy tính) không có giao diện web → có thể báo "refused to connect".';
      let actionCell;
      if (isGateway) {
        actionCell =
          '<a href="http://' + escapeHtml(d.ip) + '" target="_blank" rel="noopener" class="btn-block" title="' + escapeHtml(tip) + '">HTTP</a> ' +
          '<a href="https://' + escapeHtml(d.ip) + '" target="_blank" rel="noopener" class="btn-block" title="' + escapeHtml(tip) + '">HTTPS</a>';
      } else {
        actionCell = '<a href="http://' + escapeHtml(d.ip) + '" target="_blank" rel="noopener" class="btn-block" title="' + escapeHtml(tip) + '">Mở</a>';
      }
      tr.innerHTML =
        '<td>' + (i + 1) + '</td>' +
        '<td class="col-ip">' + escapeHtml(d.ip) + (isGateway ? ' <span style="color:var(--primary);font-size:0.75rem;">(Router)</span>' : '') + '</td>' +
        '<td class="col-mac">' + escapeHtml(d.mac) + '</td>' +
        '<td class="cell-actions">' + actionCell + '</td>';
      tbody.appendChild(tr);
    });
  }

  function escapeHtml(s) {
    const div = document.createElement('div');
    div.textContent = s;
    return div.innerHTML;
  }

  async function scan() {
    btnScan.disabled = true;
    showLoading(true);
    hideError();
    try {
      const res = await fetch(HOST + '/api/scan');
      const data = await res.json();
      if (data.error) {
        showError(data.error);
        showFallbackMessage('');
        renderDevices([], null);
      } else {
        showFallbackMessage(data.fallbackMessage || '');
        renderDevices(data.devices || [], data.gateway || null);
      }
    } catch (e) {
      showError('Không kết nối được server: ' + (e.message || 'Lỗi mạng'));
      renderDevices([], null);
    } finally {
      showLoading(false);
      btnScan.disabled = false;
    }
  }

  btnScan.addEventListener('click', scan);
  btnRefresh.addEventListener('click', function () {
    loadInfo();
    scan();
  });

  loadInfo();
  scan();
})();
