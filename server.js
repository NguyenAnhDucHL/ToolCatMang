/**
 * Server quét mạng nội bộ - CHỈ dùng cho mạng bạn sở hữu/quản trị.
 * Không thực hiện ngắt kết nối thực tế; chặn thiết bị phải qua router.
 */

const express = require('express');
const cors = require('cors');
const path = require('path');
const fs = require('fs');
const { exec, execFile, spawn } = require('child_process');
const dgram = require('dgram');
const os = require('os');
const dns = require('dns').promises;
const { promisify } = require('util');

function isLocallyAdministered(mac) {
  if (!mac || mac.length < 2) return false;
  const firstByte = parseInt(mac.substring(0, 2), 16);
  // Bit 1 của byte đầu tiên là 1 nghĩa là địa chỉ được quản lý cục bộ (LAA) - thường là MAC ảo/ngẫu nhiên
  return (firstByte & 0x02) === 0x02;
}

// Nạp cơ sở dữ liệu MAC OUI
const macVendorsPath = path.join(__dirname, 'mac_vendors.json');
let macVendors = {};
try {
  macVendors = JSON.parse(fs.readFileSync(macVendorsPath, 'utf8'));
} catch (e) {
  console.warn('Không tìm thấy mac_vendors.json, sẽ tạo cache mới khi tra cứu hãng.');
}

const missingOuis = new Set();
const inflightOuiLookups = new Map();
let ouiLookupQueue = Promise.resolve();
let saveVendorsTimer = null;

function scheduleSaveMacVendors() {
  if (saveVendorsTimer) clearTimeout(saveVendorsTimer);
  saveVendorsTimer = setTimeout(() => {
    saveVendorsTimer = null;
    const sorted = Object.fromEntries(Object.entries(macVendors).sort(([a], [b]) => a.localeCompare(b)));
    fs.promises.writeFile(macVendorsPath, JSON.stringify(sorted, null, 2) + '\n', 'utf8').catch((err) => {
      console.warn('Không thể lưu cache mac_vendors.json:', err.message);
    });
  }, 500);
}

async function queryOuiFromApis(oui) {
  // Ưu tiên maclookup.app (JSON rõ ràng, giới hạn cao)
  try {
    const res = await fetch(`https://api.maclookup.app/v2/macs/${encodeURIComponent(oui)}`, {
      signal: AbortSignal.timeout(2500)
    });
    if (res.ok) {
      const data = await res.json();
      if (data && data.success) {
        if (data.found && data.company) {
          return String(data.company).trim();
        }
        if (data.found === false) {
          missingOuis.add(oui);
          return '';
        }
      }
    }
  } catch (_) {}

  // Dự phòng: api.macvendors.com
  try {
    const res = await fetch(`https://api.macvendors.com/${encodeURIComponent(oui)}`, {
      signal: AbortSignal.timeout(2500)
    });
    if (res.ok) {
      const company = (await res.text()).trim();
      if (company) return company;
    } else if (res.status === 404) {
      missingOuis.add(oui);
      return '';
    }
  } catch (_) {}

  return '';
}

function lookupOuiOnline(oui) {
  if (macVendors[oui]) return Promise.resolve(macVendors[oui]);
  if (missingOuis.has(oui)) return Promise.resolve('');
  if (inflightOuiLookups.has(oui)) return inflightOuiLookups.get(oui);

  const promise = new Promise((resolve) => {
    ouiLookupQueue = ouiLookupQueue
      .then(async () => {
        if (macVendors[oui]) return resolve(macVendors[oui]);
        if (missingOuis.has(oui)) return resolve('');
        const company = await queryOuiFromApis(oui);
        if (company) {
          macVendors[oui] = company;
          scheduleSaveMacVendors();
        }
        resolve(company);
        // Nghỉ ngắn để tránh bị giới hạn tốc độ API khi gặp nhiều MAC mới cùng lúc
        await new Promise((r) => setTimeout(r, 150));
      })
      .catch(() => resolve(''));
  }).finally(() => {
    inflightOuiLookups.delete(oui);
  });

  inflightOuiLookups.set(oui, promise);
  return promise;
}

async function resolveDeviceVendor(mac, isSelf, platform) {
  if (!mac || !mac.includes(':')) return 'Không rõ';

  const normalized = normalizeMac(mac);
  const oui = normalized.toUpperCase().substring(0, 8); // "XX:XX:XX"

  if (macVendors[oui]) {
    return macVendors[oui];
  }

  if (isLocallyAdministered(normalized)) {
    if (isSelf) {
      if (platform === 'darwin') return 'Apple (MAC riêng tư)';
      if (platform === 'win32') return 'Windows (MAC riêng tư)';
    }
    return 'MAC riêng tư (iPhone/Android/Mac)';
  }

  const onlineVendor = await lookupOuiOnline(oui);
  return onlineVendor || 'Không rõ';
}

const execAsync = promisify(exec);
const execFileAsync = promisify(execFile);
const app = express();
const PORT = process.env.PORT || 3789;

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

let activeScanPromise = null;

function ipToInt(ip) {
  const parts = String(ip).split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  return (((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0);
}

function intToIp(num) {
  return [
    (num >>> 24) & 255,
    (num >>> 16) & 255,
    (num >>> 8) & 255,
    num & 255
  ].join('.');
}

function isPrivateIPv4(ip) {
  const n = ipToInt(ip);
  if (n === null) return false;
  const first = (n >>> 24) & 255;
  const second = (n >>> 16) & 255;
  return (
    first === 10 ||
    (first === 172 && second >= 16 && second <= 31) ||
    (first === 192 && second === 168)
  );
}

function normalizeMac(mac) {
  return String(mac)
    .replace(/-/g, ':')
    .split(':')
    .map((part) => part.padStart(2, '0'))
    .join(':')
    .toLowerCase();
}

function isMulticastOrBroadcast(ip, mac) {
  const n = ipToInt(ip);
  if (n === null || n === 0) return true;
  const first = (n >>> 24) & 255;
  if (first >= 224) return true; // Multicast (224.0.0.0/4) & reserved/broadcast (240+)

  if (mac) {
    const norm = normalizeMac(mac);
    if (
      norm === 'ff:ff:ff:ff:ff:ff' ||
      norm === '00:00:00:00:00:00' ||
      norm.startsWith('01:00:5e:') ||
      norm.startsWith('33:33:')
    ) {
      return true;
    }
  }
  return false;
}

/**
 * Xác định danh sách IP trong cùng subnet LAN để quét chủ động.
 * Ưu tiên card mạng chứa default gateway; nếu subnet lớn hơn /23 (> 510 host)
 * sẽ thu gọn về dải /24 xung quanh IP máy chủ để quét nhanh.
 */
function getSubnetTargets(gateway) {
  const ifaces = os.networkInterfaces();
  const candidates = [];

  for (const name of Object.keys(ifaces)) {
    for (const iface of ifaces[name]) {
      if (iface.family !== 'IPv4' || iface.internal) continue;
      if (!iface.address || !iface.netmask) continue;
      if (iface.address.startsWith('127.') || iface.address.startsWith('169.254.')) continue;

      const ipInt = ipToInt(iface.address);
      const maskInt = ipToInt(iface.netmask);
      if (ipInt === null || maskInt === null) continue;

      candidates.push({ name, address: iface.address, ipInt, maskInt });
    }
  }

  const gwInt = gateway ? ipToInt(gateway) : null;
  let selected = [];
  if (gwInt !== null) {
    selected = candidates.filter((c) => ((c.ipInt & c.maskInt) >>> 0) === ((gwInt & c.maskInt) >>> 0));
  }
  if (selected.length === 0) {
    selected = candidates.filter((c) => isPrivateIPv4(c.address));
  }

  const targetSet = new Set();
  const selfIps = new Set(selected.map((c) => c.address));
  const scannedSubnets = [];

  for (const c of selected) {
    let network = (c.ipInt & c.maskInt) >>> 0;
    let broadcast = (network | (~c.maskInt >>> 0)) >>> 0;
    let hostCount = broadcast - network - 1;
    let effectivePrefix = c.maskInt.toString(2).split('1').length - 1;

    if (hostCount <= 0) continue;

    // Tránh quét quá lâu với mạng lớn hơn /23 (ví dụ /16, /22)
    if (hostCount > 510) {
      network = (c.ipInt & 0xffffff00) >>> 0;
      broadcast = (network | 0xff) >>> 0;
      effectivePrefix = 24;
    }

    scannedSubnets.push(`${intToIp(network)}/${effectivePrefix}`);

    for (let cur = network + 1; cur < broadcast; cur++) {
      const ip = intToIp(cur);
      if (!selfIps.has(ip)) {
        targetSet.add(ip);
      }
    }
  }

  return { targets: [...targetSet], scannedSubnets };
}

/**
 * Gửi gói UDP nhỏ theo từng đợt để kích hoạt kernel gửi ARP request
 * (hữu ích với thiết bị chặn ping ICMP hoặc đang ở chế độ tiết kiệm pin).
 */
async function sendUdpProbes(ips) {
  if (!ips.length) return;
  const socket = dgram.createSocket('udp4');
  socket.on('error', () => {});
  const payload = Buffer.from([0]);
  const batchSize = 32;

  try {
    for (let i = 0; i < ips.length; i += batchSize) {
      const batch = ips.slice(i, i + batchSize);
      for (const ip of batch) {
        try {
          socket.send(payload, 9, ip, () => {});
        } catch (_) {}
      }
      await new Promise((r) => setTimeout(r, 15));
    }
  } finally {
    try {
      socket.close();
    } catch (_) {}
  }
}

/**
 * Ping song song toàn bộ dải IP nội bộ để làm đầy bảng ARP của hệ điều hành.
 */
async function sweepSubnet(ips, platform) {
  if (!ips.length) return new Set();

  // Kích hoạt ARP trước bằng gói UDP nhẹ
  await sendUdpProbes(ips);

  const aliveIps = new Set();
  const concurrency = platform === 'win32' ? 32 : 64;
  let index = 0;

  async function pingOne(ip) {
    let args;
    if (platform === 'darwin') {
      args = ['-c', '1', '-W', '400', '-t', '1', ip];
    } else if (platform === 'linux') {
      args = ['-c', '1', '-W', '1', ip];
    } else {
      args = ['-n', '1', '-w', '400', ip];
    }

    try {
      await execFileAsync('ping', args, { timeout: 1500 });
      aliveIps.add(ip);
    } catch (_) {
      // Kể cả khi thiết bị chặn ICMP (ping thất bại), hệ điều hành vẫn đã gửi ARP và lưu MAC nếu thiết bị phản hồi
    }
  }

  async function worker() {
    while (index < ips.length) {
      const ip = ips[index++];
      await pingOne(ip);
    }
  }

  const workers = Array.from({ length: Math.min(concurrency, ips.length) }, () => worker());
  await Promise.all(workers);
  return aliveIps;
}

async function getLocalComputerName(platform) {
  if (platform === 'darwin') {
    try {
      const { stdout } = await execFileAsync('scutil', ['--get', 'ComputerName'], { timeout: 1000 });
      const name = stdout.trim();
      if (name) return name;
    } catch (_) {}
  }
  return os.hostname().replace(/\.local\.?$/i, '');
}

function encodeDnsName(name) {
  const labels = name.split('.').filter(Boolean);
  const parts = [];
  for (const label of labels) {
    const buf = Buffer.from(label, 'utf8');
    parts.push(Buffer.from([buf.length]), buf);
  }
  parts.push(Buffer.from([0]));
  return Buffer.concat(parts);
}

function decodeDnsName(buf, offset) {
  const labels = [];
  let pos = offset;
  let jumped = false;
  let nextOffset = offset;
  let safety = 0;

  while (pos < buf.length && safety++ < 64) {
    const len = buf[pos];
    if (len === 0) {
      if (!jumped) nextOffset = pos + 1;
      break;
    }
    if ((len & 0xc0) === 0xc0) {
      if (pos + 1 >= buf.length) break;
      const ptr = ((len & 0x3f) << 8) | buf[pos + 1];
      if (!jumped) nextOffset = pos + 2;
      pos = ptr;
      jumped = true;
    } else {
      pos += 1;
      if (pos + len > buf.length) break;
      labels.push(buf.subarray(pos, pos + len).toString('utf8'));
      pos += len;
    }
  }
  return { name: labels.join('.'), nextOffset };
}

/**
 * Truy vấn tên máy qua mDNS/Bonjour (UDP 224.0.0.251:5353 - Legacy Unicast PTR).
 * Hoạt động tốt với macOS, iPhone, iPad, Windows 10/11, Linux (Avahi), TV/máy in.
 */
function queryMdnsHostname(ip, timeoutMs = 600) {
  return new Promise((resolve) => {
    const octets = String(ip).split('.');
    if (octets.length !== 4) return resolve('');

    const ptrDomain = `${octets[3]}.${octets[2]}.${octets[1]}.${octets[0]}.in-addr.arpa`;
    const txId = Math.floor(Math.random() * 0xffff);
    const header = Buffer.alloc(12);
    header.writeUInt16BE(txId, 0);
    header.writeUInt16BE(0x0000, 2); // Standard query
    header.writeUInt16BE(1, 4);      // QDCOUNT = 1
    const qname = encodeDnsName(ptrDomain);
    const footer = Buffer.alloc(4);
    footer.writeUInt16BE(12, 0);     // QTYPE = PTR
    footer.writeUInt16BE(1, 2);      // QCLASS = IN
    const query = Buffer.concat([header, qname, footer]);

    const socket = dgram.createSocket('udp4');
    let settled = false;
    const finish = (val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { socket.close(); } catch (_) {}
      resolve(val);
    };

    const timer = setTimeout(() => finish(''), timeoutMs);
    socket.on('error', () => finish(''));

    socket.on('message', (msg) => {
      try {
        if (msg.length < 12) return;
        const qdCount = msg.readUInt16BE(4);
        const anCount = msg.readUInt16BE(6);
        if (anCount === 0) return;

        let offset = 12;
        for (let i = 0; i < qdCount; i++) {
          const decoded = decodeDnsName(msg, offset);
          offset = decoded.nextOffset + 4; // QTYPE + QCLASS
        }

        for (let i = 0; i < anCount && offset < msg.length; i++) {
          const decoded = decodeDnsName(msg, offset);
          offset = decoded.nextOffset;
          if (offset + 10 > msg.length) break;
          const type = msg.readUInt16BE(offset);
          const rdLength = msg.readUInt16BE(offset + 8);
          offset += 10;
          if (type === 12 && offset + rdLength <= msg.length) {
            const target = decodeDnsName(msg, offset).name.replace(/\.local\.?$/i, '').replace(/\.$/, '');
            if (target) return finish(target);
          }
          offset += rdLength;
        }
      } catch (_) {}
    });

    try {
      socket.send(query, 5353, '224.0.0.251', (err) => {
        if (err) finish('');
      });
    } catch (_) {
      finish('');
    }
  });
}

/**
 * Truy vấn tên máy qua NetBIOS Node Status (UDP port 137).
 * Hữu ích cho máy tính Windows và thiết bị chia sẻ SMB/Samba.
 */
function queryNetbiosHostname(ip, timeoutMs = 500) {
  return new Promise((resolve) => {
    const txId = Math.floor(Math.random() * 0xffff);
    const packet = Buffer.alloc(50);
    packet.writeUInt16BE(txId, 0);
    packet.writeUInt16BE(0x0000, 2);
    packet.writeUInt16BE(1, 4); // QDCOUNT = 1
    packet[12] = 0x20;
    packet.write('CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', 13, 'ascii');
    packet[45] = 0x00;
    packet.writeUInt16BE(0x0021, 46); // NBSTAT
    packet.writeUInt16BE(0x0001, 48); // IN

    const socket = dgram.createSocket('udp4');
    let settled = false;
    const finish = (val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { socket.close(); } catch (_) {}
      resolve(val);
    };

    const timer = setTimeout(() => finish(''), timeoutMs);
    socket.on('error', () => finish(''));

    socket.on('message', (msg) => {
      try {
        if (msg.length < 57) return;
        const numNames = msg[56];
        let offset = 57;
        for (let i = 0; i < numNames && offset + 18 <= msg.length; i++) {
          const rawName = msg.subarray(offset, offset + 15).toString('ascii').trim();
          const suffix = msg[offset + 15];
          const flags = msg.readUInt16BE(offset + 16);
          const isGroup = (flags & 0x8000) !== 0;
          offset += 18;
          if (!isGroup && (suffix === 0x00 || suffix === 0x20) && rawName) {
            return finish(rawName);
          }
        }
      } catch (_) {}
    });

    try {
      socket.send(packet, 137, ip, (err) => {
        if (err) finish('');
      });
    } catch (_) {
      finish('');
    }
  });
}

async function reverseDnsWithTimeout(ip, timeoutMs = 1000) {
  let timer;
  try {
    const names = await Promise.race([
      dns.reverse(ip),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('timeout')), timeoutMs);
      })
    ]);
    return names && names.length > 0 ? names[0].replace(/\.local\.?$/i, '').replace(/\.$/, '') : '';
  } catch (_) {
    return '';
  } finally {
    clearTimeout(timer);
  }
}

async function resolveDeviceHostname(ip, isSelf, localName) {
  if (isSelf && localName) return localName;
  const [mdnsName, netbiosName, rdnsName] = await Promise.all([
    queryMdnsHostname(ip, 600),
    queryNetbiosHostname(ip, 500),
    reverseDnsWithTimeout(ip, 1000)
  ]);
  return mdnsName || netbiosName || rdnsName || '';
}

/**
 * Quét thiết bị trong mạng nội bộ:
 * 1. Chủ động quét toàn bộ dải IP cùng subnet (UDP probe + ping song song) để làm đầy bảng ARP.
 * 2. Đọc bảng ARP hệ điều hành (arp -an trên macOS/Linux, arp -a trên Windows).
 */
async function scanNetwork(options = {}) {
  const activeSweep = options.activeSweep !== false;

  if (activeSweep && activeScanPromise) {
    return activeScanPromise;
  }

  const run = async () => {
    const platform = os.platform();
    if (platform !== 'darwin' && platform !== 'linux' && platform !== 'win32') {
      return { error: 'Hệ điều hành chưa được hỗ trợ.' };
    }

    const gateway = await getDefaultGateway(platform);
    let aliveIps = new Set();
    let scannedSubnets = [];

    if (activeSweep) {
      const { targets, scannedSubnets: subnets } = getSubnetTargets(gateway);
      scannedSubnets = subnets;
      if (targets.length > 0) {
        aliveIps = await sweepSubnet(targets, platform);
      }
    }

    let raw = '';
    try {
      if (platform === 'darwin' || platform === 'linux') {
        const { stdout } = await execAsync('arp -an', { timeout: 10000 });
        raw = stdout;
      } else {
        const { stdout } = await execAsync('arp -a', { timeout: 10000, encoding: 'utf8' });
        raw = stdout;
      }
    } catch (err) {
      const msg = err.message || String(err);
      console.error('LỖI KHI CHẠY ARP:', msg);
      if (platform === 'darwin') {
        const fallback = await scanViaBonjour();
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
    const seenIps = new Set(devices.map((d) => d.ip));

    // Nếu có IP phản hồi ping nhưng chưa xuất hiện trong bảng ARP, vẫn đưa vào danh sách
    for (const ip of aliveIps) {
      if (!seenIps.has(ip) && !isMulticastOrBroadcast(ip, '')) {
        seenIps.add(ip);
        devices.push({ ip, mac: '—', hostname: '' });
      }
    }
    devices.sort((a, b) => compareIp(a.ip, b.ip));

    // Xác định danh sách IP và tên của chính máy đang chạy server
    const localIps = new Set();
    const ifaces = os.networkInterfaces();
    for (const name of Object.keys(ifaces)) {
      for (const iface of ifaces[name]) {
        if (iface.family === 'IPv4' && !iface.internal && iface.address) {
          localIps.add(iface.address);
        }
      }
    }
    const localName = await getLocalComputerName(platform);

    // Bổ sung thông tin Hãng (Vendor) và Tên máy (Hostname) song song
    await Promise.all(
      devices.map(async (device) => {
        device.isSelf = localIps.has(device.ip);

        if (device.mac && device.mac.includes(':')) {
          // 0. Chuẩn hóa MAC (đảm bảo đủ 2 chữ số mỗi byte, ví dụ 8:a:b -> 08:0a:0b)
          device.mac = normalizeMac(device.mac);
        }

        // 1. Tìm hãng qua MAC OUI (cache nội bộ + tự tra online và lưu cache) & 2. Phân giải tên máy song song
        const [vendor, hostname] = await Promise.all([
          resolveDeviceVendor(device.mac, device.isSelf, platform),
          resolveDeviceHostname(device.ip, device.isSelf, localName)
        ]);
        device.vendor = vendor;
        if (hostname) {
          device.hostname = hostname;
        }
      })
    );

    return { devices, gateway, scannedSubnets };
  };

  if (!activeSweep) {
    return run();
  }

  activeScanPromise = run().finally(() => {
    activeScanPromise = null;
  });
  return activeScanPromise;
}

/**
 * Quét thiết bị qua Bonjour/mDNS (macOS) — không cần quyền đọc ARP.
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
          dns.lookup(name, { family: 4 }).then(({ address }) => ({ ip: address, mac: '—', hostname: name })).catch(() => null)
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
      const match = line.match(/^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(\w+)/);
      if (match) {
        const ip = match[1];
        const mac = normalizeMac(match[2]);
        if (!isMulticastOrBroadcast(ip, mac) && !seen.has(ip)) {
          seen.add(ip);
          devices.push({ ip, mac, hostname: '' });
        }
      }
    }
  } else {
    const re = /\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})/g;
    let m;
    while ((m = re.exec(raw)) !== null) {
      const ip = m[1];
      const mac = normalizeMac(m[2]);
      if (!isMulticastOrBroadcast(ip, mac) && !seen.has(ip)) {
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

// ────────────────────────────────────────────────
// API quét mạng và thông tin máy
// ────────────────────────────────────────────────

app.get('/api/scan', async (req, res) => {
  try {
    const activeSweep = req.query.mode !== 'arp';
    const result = await scanNetwork({ activeSweep });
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

// ────────────────────────────────────────────────
// API ARP Spoofing (gọi script Python)
// ────────────────────────────────────────────────

let currentSpoofProcess = null;
let trafficLogs = []; // Lưu 100 bản ghi traffic gần nhất
const MAX_TRAFFIC_LOGS = 100;

function isValidIPv4(s) {
  if (typeof s !== 'string') return false;
  const parts = s.trim().split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d+$/.test(p) && parseInt(p, 10) >= 0 && parseInt(p, 10) <= 255);
}

function isValidIPRange(s) {
  if (typeof s !== 'string') return false;
  const m = s.trim().match(/^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\/(\d{1,2})$/);
  if (!m) return false;
  const prefix = parseInt(m[2], 10);
  if (prefix < 0 || prefix > 32) return false;
  return isValidIPv4(m[1]);
}

app.get('/api/spoof/status', (req, res) => {
  res.json({
    running: currentSpoofProcess !== null && !currentSpoofProcess.killed,
    pid: currentSpoofProcess ? currentSpoofProcess.pid : null,
    targetIp: currentSpoofProcess ? currentSpoofProcess._targetIp : null
  });
});

app.get('/api/spoof/traffic', (req, res) => {
  res.json({
    logs: trafficLogs
  });
});

app.post('/api/spoof/start', async (req, res) => {
  const { targetIp, ipRange, interface: iface } = req.body;

  if (!targetIp || !ipRange) {
    return res.status(400).json({ error: 'Thiếu targetIp hoặc ipRange' });
  }
  if (!isValidIPv4(targetIp)) {
    return res.status(400).json({ error: 'targetIp không hợp lệ (cần IPv4)' });
  }
  if (!isValidIPRange(ipRange)) {
    return res.status(400).json({ error: 'ipRange không hợp lệ (ví dụ: 192.168.1.0/24)' });
  }

  if (currentSpoofProcess && !currentSpoofProcess.killed) {
    return res.status(400).json({ error: 'Đã có một tiến trình spoof đang chạy' });
  }

  try {
    const pythonScript = path.join(__dirname, 'arp_spoof.py');
    const venvPython = path.join(__dirname, 'venv', 'bin', 'python3');
    const pythonCmd = fs.existsSync(venvPython) ? venvPython : 'python3';

    const args = [
      pythonScript,
      '--range', ipRange,
      '--target', targetIp
    ];
    if (iface) {
      if (!/^[a-zA-Z0-9._-]+$/.test(String(iface))) {
        return res.status(400).json({ error: 'Tên interface không hợp lệ' });
      }
      args.push('--interface', iface);
    }

    console.log('Chạy lệnh: sudo', pythonCmd, ...args);

    currentSpoofProcess = spawn('sudo', [pythonCmd, ...args], {
      stdio: ['ignore', 'pipe', 'pipe']
    });

    currentSpoofProcess.stdout.on('data', (data) => {
      const text = data.toString().trim();
      console.log('[spoof]', text);

      // Xử lý log traffic: [TRAFFIC] <IP> -> <Host>
      const lines = text.split('\n');
      lines.forEach(line => {
        if (line.includes('[TRAFFIC]')) {
          const parts = line.split('[TRAFFIC]');
          if (parts.length > 1) {
            const entry = parts[1].trim();
            trafficLogs.unshift({
              time: new Date().toLocaleTimeString(),
              entry: entry
            });
            if (trafficLogs.length > MAX_TRAFFIC_LOGS) {
              trafficLogs.pop();
            }
          }
        }
      });
    });

    currentSpoofProcess._targetIp = targetIp;

    currentSpoofProcess.stderr.on('data', (data) => {
      console.error('[spoof ERROR]', data.toString().trim());
    });

    currentSpoofProcess.on('close', (code) => {
      console.log(`Spoof process kết thúc với mã ${code}`);
      currentSpoofProcess = null;
    });

    // Đợi một chút để python khởi động ổn định, rồi kiểm tra còn chạy không
    await new Promise(r => setTimeout(r, 2000));
    if (!currentSpoofProcess || currentSpoofProcess.killed) {
      return res.status(500).json({ error: 'Tiến trình spoof đã thoát ngay sau khi khởi động (kiểm tra sudo, Python, scapy, arp_spoof.py)' });
    }

    res.json({
      success: true,
      message: 'Đã khởi động ARP spoofing',
      pid: currentSpoofProcess.pid
    });
  } catch (err) {
    res.status(500).json({ error: err.message || 'Không thể khởi động tiến trình' });
  }
});

app.post('/api/spoof/stop', (req, res) => {
  if (!currentSpoofProcess || currentSpoofProcess.killed) {
    return res.json({ success: false, message: 'Không có tiến trình nào đang chạy' });
  }

  currentSpoofProcess.kill('SIGINT');
  currentSpoofProcess = null;
  trafficLogs = []; // Xóa log khi dừng

  res.json({ success: true, message: 'Đã gửi tín hiệu dừng' });
});

// ────────────────────────────────────────────────
// Route fallback cho frontend (SPA)
// ────────────────────────────────────────────────

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// ────────────────────────────────────────────────
// Khởi động server
// ────────────────────────────────────────────────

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