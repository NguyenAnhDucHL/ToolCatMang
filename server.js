/**
 * Server quét mạng nội bộ - CHỈ dùng cho mạng bạn sở hữu/quản trị.
 * Không thực hiện ngắt kết nối thực tế; chặn thiết bị phải qua router.
 */

const express = require('express');
const cors = require('cors');
const path = require('path');
const { exec, spawn } = require('child_process');
const os = require('os');
const dns = require('dns').promises;
const { promisify } = require('util');

const execAsync = promisify(exec);
const app = express();
const PORT = process.env.PORT || 3789;

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

/**
 * Lấy danh sách thiết bị từ bảng ARP (chỉ đọc, không gửi gói tin).
 * macOS: arp -a
 * Linux: arp -a
 * Windows: arp -a
 */
async function scanNetwork() {
  const platform = os.platform();
  let raw = '';

  try {
    if (platform === 'darwin' || platform === 'linux') {
      const { stdout } = await execAsync('arp -an', { timeout: 10000 });
      raw = stdout;
    } else if (platform === 'win32') {
      const { stdout } = await execAsync('arp -a', { timeout: 10000, encoding: 'utf8' });
      raw = stdout;
    } else {
      return { error: 'Hệ điều hành chưa được hỗ trợ.' };
    }
  } catch (err) {
    const msg = err.message || String(err);
    console.error('LỖI KHI CHẠY ARP:', msg); // Added to debug
    if (platform === 'darwin') {
      const fallback = await scanViaBonjour();
      const gateway = await getDefaultGateway(platform);
      const projectPath = __dirname;
      const fallbackMessage =
        fallback.devices.length > 0
          ? 'Đang dùng Bonjour (một số thiết bị). Lỗi ARP: ' + msg
          : 'Lệnh arp không chạy được (' + msg + '). Để quét đầy đủ: mở app Terminal của macOS, chạy: cd ' + projectPath + ' && npm start';
      return { devices: fallback.devices, gateway, fallbackMessage };
    }
    return { error: 'Không thể chạy lệnh arp: ' + msg };
  }

  const devices = parseArpOutput(raw, platform);
  const gateway = await getDefaultGateway(platform);
  return { devices, gateway };
}

/**
 * Quét thiết bị qua Bonjour/mDNS (macOS) — không cần quyền đọc ARP.
 * Chỉ thấy thiết bị có bật mDNS (Apple, một số máy in, IoT...).
 */
function scanViaBonjour() {
  return new Promise((resolve) => {
    const devices = [];
    const hostnames = new Set();
    const proc = spawn('dns-sd', ['-B', '_workstation._tcp', '.'], { stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    proc.stdout.setEncoding('utf8');
    proc.stdout.on('data', (chunk) => { stdout += chunk; });
    proc.stderr.on('data', () => { });

    const timeout = setTimeout(() => {
      proc.kill('SIGKILL');
      const lines = stdout.split(/\r?\n/);
      for (const line of lines) {
        const m = line.match(/([\w.-]+)_workstation\._tcp\.local\.?/);
        if (m) hostnames.add(m[1] + '.local');
      }
      Promise.all(
        [...hostnames].map((name) =>
          dns.lookup(name, { family: 4 }).then((ip) => ({ ip, mac: '—', hostname: name })).catch(() => null)
        )
      ).then((results) => {
        const list = results.filter(Boolean).sort((a, b) => compareIp(a.ip, b.ip));
        resolve({ devices: list });
      });
    }, 4500);
  });
}

function parseArpOutput(raw, platform) {
  const devices = [];
  const seen = new Set();

  if (platform === 'win32') {
    const lines = raw.split(/\r?\n/);
    for (const line of lines) {
      const match = line.match(/^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]+)\s+(\w+)/);
      if (match) {
        const ip = match[1];
        const mac = match[2].replace(/-/g, ':');
        if (!seen.has(ip)) {
          seen.add(ip);
          devices.push({ ip, mac, hostname: '' });
        }
      }
    }
  } else {
    const re = /\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:]+)/g;
    let m;
    while ((m = re.exec(raw)) !== null) {
      const ip = m[1];
      const mac = m[2];
      if (mac !== 'ff:ff:ff:ff:ff:ff' && !seen.has(ip)) {
        seen.add(ip);
        devices.push({ ip, mac, hostname: '' });
      }
    }
  }

  return devices.sort((a, b) => compareIp(a.ip, b.ip));
}

function compareIp(a, b) {
  const toNum = (ip) => ip.split('.').map(Number).reduce((acc, n) => acc * 256 + n, 0);
  return toNum(a) - toNum(b);
}

async function getDefaultGateway(platform) {
  try {
    if (platform === 'darwin') {
      const { stdout } = await execAsync('route -n get default 2>/dev/null | grep gateway');
      const m = stdout.match(/gateway:\s*(\d+\.\d+\.\d+\.\d+)/);
      return m ? m[1] : null;
    }
    if (platform === 'linux') {
      const { stdout } = await execAsync("ip route | grep default | awk '{print $3}'");
      const m = stdout.match(/(\d+\.\d+\.\d+\.\d+)/);
      return m ? m[1] : null;
    }
    if (platform === 'win32') {
      const { stdout } = await execAsync('route print 0.0.0.0', { encoding: 'utf8' });
      const m = stdout.match(/0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)/);
      return m ? m[1] : null;
    }
  } catch (_) { }
  return null;
}

app.get('/api/scan', async (req, res) => {
  try {
    const result = await scanNetwork();
    res.json(result);
  } catch (err) {
    res.status(500).json({ error: err.message || 'Lỗi khi quét mạng.' });
  }
});

app.get('/api/info', (req, res) => {
  const ifaces = os.networkInterfaces();
  const addresses = [];
  for (const name of Object.keys(ifaces)) {
    for (const iface of ifaces[name]) {
      if (iface.family === 'IPv4' && !iface.internal) {
        addresses.push({ interface: name, address: iface.address });
      }
    }
  }
  res.json({ addresses, platform: os.platform() });
});

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

function startServer(port) {
  const server = app.listen(port, '0.0.0.0', () => {
    console.log('Tool quản lý mạng đang chạy: http://localhost:' + port);
    console.log('Trong mạng nội bộ dùng: http://<IP-máy-bạn>:' + port);
  });
  server.on('error', (err) => {
    if (err.code === 'EADDRINUSE') {
      console.log('Cổng ' + port + ' đang dùng, thử cổng ' + (port + 1) + '...');
      startServer(port + 1);
    } else {
      throw err;
    }
  });
}

startServer(PORT);
