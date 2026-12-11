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

  let currentSpoofTarget = null; // IP đang spoof (nếu có)
  let trafficInterval = null;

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

  async function checkSpoofStatus() {
    try {
      const res = await fetch(HOST + '/api/spoof/status');
      const data = await res.json();
      if (data.running) {
        // Nếu backend đang spoof, ta có thể cập nhật UI (nhưng cần biết targetIp)
        // Hiện tại backend không trả về targetIp → chỉ hiển thị warning chung
        showError('Đang có quá trình ARP spoofing chạy. Vui lòng dừng trước khi thực hiện hành động mới.');
      }
      return data.running;
    } catch (e) {
      console.warn('Không kiểm tra được trạng thái spoof:', e);
      return false;
    }
  }

  function renderDevices(devices, gateway) {
    deviceCount.textContent = devices ? devices.length : 0;
    setGateway(gateway);
    tbody.innerHTML = '';

    if (!devices || devices.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" style="text-align:center;color:var(--text-muted);padding:1.5rem;">Chưa có thiết bị nào. Bấm "Quét mạng" để quét.</td></tr>';
      return;
    }

    devices.forEach((d, i) => {
      const tr = document.createElement('tr');
      const isGateway = gateway && d.ip === gateway;
      const isSpoofing = currentSpoofTarget === d.ip;

      const tip = isGateway
        ? 'Thử HTTP hoặc HTTPS. Nếu bị chặn, xem sách hướng dẫn router.'
        : 'Nhiều thiết bị (điện thoại, máy tính) không có giao diện web → có thể báo "refused to connect".';

      let actionCell = '';
      if (isGateway) {
        actionCell = 
          `<a href="http://${escapeHtml(d.ip)}" target="_blank" rel="noopener" class="btn-block" title="${escapeHtml(tip)}">HTTP</a> ` +
          `<a href="https://${escapeHtml(d.ip)}" target="_blank" rel="noopener" class="btn-block" title="${escapeHtml(tip)}">HTTPS</a>`;
      } else {
        actionCell = `<a href="http://${escapeHtml(d.ip)}" target="_blank" rel="noopener" class="btn-block" title="${escapeHtml(tip)}">Mở</a>`;
      }

      // Nút Spoof / Stop (dùng data-* để tránh XSS, không nhúng IP vào onclick)
      let spoofCell = '';
      if (!isGateway) {
        if (isSpoofing) {
          spoofCell = `<button type="button" class="btn-danger btn-block btn-stop-spoof" data-target-ip="${escapeHtml(d.ip)}">Dừng Spoof</button>`;
        } else {
          spoofCell = `<button type="button" class="btn-warning btn-block btn-start-spoof" data-target-ip="${escapeHtml(d.ip)}">Spoof</button>`;
        }
      }

      const vendor = d.vendor || 'Không rõ';
      const hostname = (d.hostname || '').trim();
      const isSelf = Boolean(d.isSelf);

      const ipBadges = [];
      if (isGateway) {
        ipBadges.push('<span class="ip-badge ip-badge-router">Router</span>');
      }
      if (isSelf) {
        ipBadges.push('<span class="ip-badge ip-badge-self">Máy này</span>');
      }

      const hostDisplay = hostname
        ? `<span class="ip-hostname" title="${escapeHtml(hostname)}">${escapeHtml(hostname)}</span>`
        : (!isGateway ? '<span class="ip-hostname ip-hostname-unknown">Chưa rõ tên</span>' : '');

      const ipCellContent =
        `<div class="ip-cell">` +
          `<span class="ip-address">${escapeHtml(d.ip)}</span>` +
          hostDisplay +
          ipBadges.join('') +
        `</div>`;

      const deviceDisplay = `<span class="v-name">${escapeHtml(vendor)}</span>`;

      tr.innerHTML =
        `<td>${i + 1}</td>` +
        `<td class="col-ip">${ipCellContent}</td>` +
        `<td class="col-mac">${escapeHtml(d.mac)}</td>` +
        `<td class="col-device">${deviceDisplay}</td>` +
        `<td class="cell-actions">${actionCell}</td>` +
        `<td class="cell-spoof">${spoofCell}</td>`;

      tbody.appendChild(tr);
    });
  }

  function escapeHtml(s) {
    const div = document.createElement('div');
    div.textContent = s;
    return div.innerHTML;
  }

  window.startSpoof = async function(ip) {
    if (await checkSpoofStatus()) {
      alert('Đã có một tiến trình spoof đang chạy. Vui lòng dừng trước.');
      return;
    }

    if (!confirm(`Bạn có chắc muốn bắt đầu ARP spoofing nhắm vào ${ip}?\n\nCẢNH BÁO: Đây là hành động MITM, chỉ dùng trên mạng bạn sở hữu và có sự đồng ý của chủ thiết bị.`)) {
      return;
    }

    try {
      const hostIp = hostIpEl.textContent.trim();
      const defaultRange = hostIp.split('.').slice(0, 3).join('.') + '.0/24';
      const ipRange = prompt('Nhập dải mạng (ví dụ: 192.168.1.0/24):', defaultRange);
      if (!ipRange) return;

      const res = await fetch(HOST + '/api/spoof/start', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          targetIp: ip,
          ipRange: ipRange.trim(),
        })
      });

      const contentType = res.headers.get('content-type') || '';
      const text = await res.text();
      if (contentType.includes('text/html') || text.trim().startsWith('<!')) {
        alert('Máy chủ trả về trang HTML thay vì JSON. Bạn đang mở đúng địa chỉ server chưa?\n\nMở lại trang tại địa chỉ in trong terminal khi chạy npm start (ví dụ: http://localhost:3789 hoặc http://localhost:3790).');
        return;
      }
      const data = JSON.parse(text);
      if (data.success) {
        currentSpoofTarget = ip;
        startTrafficPolling();
        alert('Đã bắt đầu ARP spoofing tới ' + ip + '\nTheo dõi nhật ký lưu lượng bên dưới.');
        scan();
      } else {
        alert('Lỗi: ' + (data.error || 'Không thể khởi động'));
      }
    } catch (e) {
      alert('Lỗi kết nối: ' + (e.message || e));
    }
  };

  window.stopSpoof = async function(ip) {
    if (!confirm(`Dừng ARP spoofing cho ${ip}?`)) return;

    try {
      const res = await fetch(HOST + '/api/spoof/stop', { method: 'POST' });
      const text = await res.text();
      if (text.trim().startsWith('<!')) {
        alert('Máy chủ trả về HTML. Mở lại đúng địa chỉ server (xem port trong terminal khi npm start).');
        return;
      }
      const data = JSON.parse(text);
      if (data.success) {
        currentSpoofTarget = null;
        stopTrafficPolling();
        alert('Đã dừng spoofing.');
        scan();
      } else {
        alert(data.message || 'Không có tiến trình nào đang chạy');
      }
    } catch (e) {
      alert('Lỗi: ' + (e.message || e));
    }
  };

  async function scan() {
    btnScan.disabled = true;
    showLoading(true);
    hideError();

    try {
      const res = await fetch(HOST + '/api/scan');
      const text = await res.text();
      if (text.trim().startsWith('<!')) {
        showError('Máy chủ trả về HTML thay vì JSON. Mở đúng địa chỉ in trong terminal khi chạy npm start (vd: http://localhost:3789).');
        renderDevices([], null);
        return;
      }
      const data = JSON.parse(text);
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

  // Event delegation cho nút Spoof / Dừng Spoof (tránh XSS từ IP trong onclick)
  tbody.addEventListener('click', function (e) {
    const btn = e.target.closest('.btn-start-spoof');
    if (btn) {
      e.preventDefault();
      startSpoof(btn.getAttribute('data-target-ip') || '');
      return;
    }
    const stopBtn = e.target.closest('.btn-stop-spoof');
    if (stopBtn) {
      e.preventDefault();
      stopSpoof(stopBtn.getAttribute('data-target-ip') || '');
    }
  });

  function startTrafficPolling() {
    const section = document.getElementById('traffic-section');
    const targetBadge = document.getElementById('traffic-target');
    const logsContainer = document.getElementById('traffic-logs');
    
    section.classList.remove('hidden');
    targetBadge.textContent = currentSpoofTarget;
    logsContainer.innerHTML = '<div class="empty-log">Đang khởi động theo dõi...</div>';

    if (trafficInterval) clearInterval(trafficInterval);
    
    trafficInterval = setInterval(async () => {
      try {
        const res = await fetch(HOST + '/api/spoof/traffic');
        const data = await res.json();
        
        if (data.logs && data.logs.length > 0) {
          logsContainer.innerHTML = data.logs.map(log => 
            `<div class="traffic-entry">
              <span class="t-time">[${log.time}]</span> 
              <span class="t-content">${escapeHtml(log.entry)}</span>
            </div>`
          ).join('');
        } else if (data.logs && data.logs.length === 0) {
          logsContainer.innerHTML = '<div class="empty-log">Đang chờ lưu lượng... (chưa có website nào được truy cập)</div>';
        }
      } catch (e) {
        console.error('Lỗi khi lấy log traffic:', e);
      }
    }, 2000);
  }

  function stopTrafficPolling() {
    if (trafficInterval) {
      clearInterval(trafficInterval);
      trafficInterval = null;
    }
    document.getElementById('traffic-section').classList.add('hidden');
  }

  // Khởi chạy ban đầu
  loadInfo();
  scan();
})();