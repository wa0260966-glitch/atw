const express = require('express');
const fetch = require('node-fetch');
const https = require('https');
const path = require('path');
const fs = require('fs');
const zlib = require('zlib');
const app = express();

const TARGET_HOST = "mangarw.com";
const TARGET_BASE = `https://${TARGET_HOST}`;
const proxyAgent = new https.Agent({ keepAlive: true, maxSockets: 512, timeout: 60000 });

// ==========================================
// Global Admin, Security & System State
// ==========================================
const ADMIN_PASSWORD = "@kaito0726";
let systemState = {
    isSiteStopped: false,
    maintenanceReason: "現在システムメンテナンス中です。しばらくお待ちください。",
    announcement: "",
    announcementActive: false,
    downloadsDisabled: false,
    blockOverseas: false,
    blockVpnProxy: false,
    antiDevTools: false,
    updatedAt: Date.now(),
    activeSessions: 1,
    totalRequests: 0,
    cachedImagesCount: 0,
    bannedIps: [],
    bannedUsers: []
};

// Real-time tracking
const recentAccessLogs = []; // Max 80 items
const activeIpMap = new Map(); // IP -> { ip, lastSeen, userAgent, path, country, count, isVpn }
const registeredUsersStore = new Map(); // nickname -> { nickname, passHash, ip, country, createdAt, lastLogin, isBanned }
const adminFailedAttempts = []; // Max 50 items: { ip, country, timestamp, attemptedPassword }

function getClientIp(req) {
    const xf = req.headers['x-forwarded-for'];
    if (xf) {
        return xf.split(',')[0].trim();
    }
    return req.socket.remoteAddress || req.ip || '127.0.0.1';
}

function getClientCountry(req) {
    const cc = req.headers['cf-ipcountry'] || 
               req.headers['x-country-code'] || 
               req.headers['geoip-country-code'] || 
               req.headers['x-appengine-country'];
    if (cc) return cc.toUpperCase();
    const lang = (req.headers['accept-language'] || '').toLowerCase();
    if (lang.includes('ja') || lang.includes('jp')) return 'JP';
    return 'UNKNOWN';
}

function detectVpnOrProxy(req) {
    const headers = req.headers;
    const via = headers['via'] || headers['x-via'] || '';
    const forwarded = headers['forwarded'] || '';
    const proxyConn = headers['proxy-connection'] || '';
    const cfConnectingIp = headers['cf-connecting-ip'];
    const xf = headers['x-forwarded-for'];

    if (via || proxyConn || (xf && xf.split(',').length > 2)) return true;
    const ua = (headers['user-agent'] || '').toLowerCase();
    if (ua.includes('tor') || ua.includes('bot') || ua.includes('crawler') || ua.includes('spider') || ua.includes('curl') || ua.includes('python') || ua.includes('axios')) {
        return true;
    }
    return false;
}

// In-Memory Image Cache
const imageCache = new Map();
const MAX_CACHE_ITEMS = 600;

function getCachedImage(url) {
    const item = imageCache.get(url);
    if (!item) return null;
    if (Date.now() - item.timestamp > 7200000) {
        imageCache.delete(url);
        return null;
    }
    return item;
}

function setCachedImage(url, data) {
    if (imageCache.size >= MAX_CACHE_ITEMS) {
        const oldestKey = imageCache.keys().next().value;
        imageCache.delete(oldestKey);
    }
    imageCache.set(url, { ...data, timestamp: Date.now() });
}

function decompressBuffer(buffer, contentEncoding) {
    if (!buffer || buffer.length === 0) return buffer;
    const encoding = (contentEncoding || '').toLowerCase();
    try {
        if (encoding.includes('gzip')) {
            return zlib.gunzipSync(buffer);
        } else if (encoding.includes('deflate')) {
            return zlib.inflateSync(buffer);
        }
    } catch (e) {}
    return buffer;
}

function detectContentType(buffer, url, headerContentType) {
    if (headerContentType && headerContentType.startsWith('image/')) {
        return headerContentType.split(';')[0].trim();
    }
    if (buffer && buffer.length >= 4) {
        if (buffer[0] === 0x89 && buffer[1] === 0x50 && buffer[2] === 0x4E && buffer[3] === 0x47) return 'image/png';
        if (buffer[0] === 0xFF && buffer[1] === 0xD8 && buffer[2] === 0xFF) return 'image/jpeg';
        if (buffer[0] === 0x47 && buffer[1] === 0x49 && buffer[2] === 0x46 && buffer[3] === 0x38) return 'image/gif';
        if (buffer.length >= 12 && buffer.toString('ascii', 0, 4) === 'RIFF' && buffer.toString('ascii', 8, 12) === 'WEBP') return 'image/webp';
        if (buffer.length >= 12 && buffer.toString('ascii', 4, 12).includes('ftyp')) return 'image/avif';
        const startStr = buffer.slice(0, 100).toString('utf-8').trim();
        if (startStr.startsWith('<svg') || startStr.startsWith('<?xml') || startStr.includes('<svg')) return 'image/svg+xml';
    }
    const cleanUrl = (url || '').split('?')[0].split('#')[0].toLowerCase();
    if (cleanUrl.endsWith('.png')) return 'image/png';
    if (cleanUrl.endsWith('.webp')) return 'image/webp';
    if (cleanUrl.endsWith('.gif')) return 'image/gif';
    if (cleanUrl.endsWith('.svg')) return 'image/svg+xml';
    if (cleanUrl.endsWith('.avif')) return 'image/avif';
    return 'image/jpeg';
}

async function fetchImageResource(targetUrl) {
    const cached = getCachedImage(targetUrl);
    if (cached) return cached;

    let urlObj;
    try { urlObj = new URL(targetUrl); } catch (e) { return null; }

    const baseHeaders = {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36',
        'Accept': 'image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8',
        'Sec-Fetch-Dest': 'image',
        'Sec-Fetch-Mode': 'no-cors',
        'Sec-Fetch-Site': 'cross-site'
    };

    try {
        const resp = await fetch(targetUrl, {
            headers: { ...baseHeaders, 'Referer': urlObj.origin + '/', 'Origin': urlObj.origin },
            timeout: 8000
        });
        if (resp && resp.ok) {
            const raw = await resp.buffer();
            const ce = resp.headers.get('content-encoding') || '';
            const buf = decompressBuffer(raw, ce);
            const ct = detectContentType(buf, targetUrl, resp.headers.get('content-type'));
            const base64 = buf.toString('base64');
            const dataUrl = `data:${ct};base64,${base64}`;
            const result = { buffer: buf, contentType: ct, base64, dataUrl };
            setCachedImage(targetUrl, result);
            return result;
        }
    } catch (e) {}

    try {
        const resp = await fetch(targetUrl, {
            headers: { ...baseHeaders, 'Referer': TARGET_BASE + '/', 'Origin': TARGET_BASE },
            timeout: 8000
        });
        if (resp && resp.ok) {
            const raw = await resp.buffer();
            const ce = resp.headers.get('content-encoding') || '';
            const buf = decompressBuffer(raw, ce);
            const ct = detectContentType(buf, targetUrl, resp.headers.get('content-type'));
            const base64 = buf.toString('base64');
            const dataUrl = `data:${ct};base64,${base64}`;
            const result = { buffer: buf, contentType: ct, base64, dataUrl };
            setCachedImage(targetUrl, result);
            return result;
        }
    } catch (e) {}

    try {
        const fallbackUrl = `https://wsrv.nl/?url=${encodeURIComponent(targetUrl)}&output=webp`;
        const resp = await fetch(fallbackUrl, { timeout: 8000 });
        if (resp && resp.ok) {
            const raw = await resp.buffer();
            const ce = resp.headers.get('content-encoding') || '';
            const buf = decompressBuffer(raw, ce);
            const ct = 'image/webp';
            const base64 = buf.toString('base64');
            const dataUrl = `data:${ct};base64,${base64}`;
            const result = { buffer: buf, contentType: ct, base64, dataUrl };
            setCachedImage(targetUrl, result);
            return result;
        }
    } catch (e) {}

    return null;
}

// Static Libraries
app.get('/_lib_/jszip.js', (req, res) => {
    try {
        res.sendFile(require.resolve('jszip/dist/jszip.min.js'));
    } catch (e) {
        res.status(404).end();
    }
});
app.get('/_lib_/jspdf.js', (req, res) => {
    try {
        res.sendFile(require.resolve('jspdf/dist/jspdf.umd.min.js'));
    } catch (e) {
        res.status(404).end();
    }
});

// JSON Middleware for API
app.use(express.json());

// User Account Sync
app.post('/api/user/sync', (req, res) => {
    const { nickname, passHash } = req.body || {};
    if (!nickname) return res.status(400).end();
    const clientIp = getClientIp(req);
    const country = getClientCountry(req);
    const existing = registeredUsersStore.get(nickname);
    if (!existing) {
        registeredUsersStore.set(nickname, {
            nickname,
            passHash: passHash || '',
            ip: clientIp,
            country: country,
            createdAt: Date.now(),
            lastLogin: Date.now(),
            isBanned: false
        });
    } else {
        existing.ip = clientIp;
        existing.country = country;
        existing.lastLogin = Date.now();
        if (passHash) existing.passHash = passHash;
    }
    res.json({ success: true, isBanned: existing ? existing.isBanned : false });
});

// Admin API
app.post('/api/admin/login', (req, res) => {
    const clientIp = getClientIp(req);
    const country = getClientCountry(req);
    const { password } = req.body || {};

    if (password === ADMIN_PASSWORD) {
        const adminToken = 'admin_' + Buffer.from(ADMIN_PASSWORD + '_' + Date.now()).toString('base64');
        return res.json({ success: true, token: adminToken, systemState });
    }

    // Record Failed Admin Login Attempt
    adminFailedAttempts.unshift({
        ip: clientIp,
        country,
        timestamp: Date.now(),
        attemptedPassword: password ? (password.length > 20 ? password.substring(0, 20) + '...' : password) : '(空)'
    });
    if (adminFailedAttempts.length > 50) adminFailedAttempts.pop();

    return res.status(401).json({ success: false, message: '認証に失敗しました' });
});

app.get('/api/admin/status', (req, res) => {
    const now = Date.now();
    let activeCount = 0;
    for (const [ip, data] of activeIpMap.entries()) {
        if (now - data.lastSeen < 300000) activeCount++;
        else if (now - data.lastSeen > 3600000) activeIpMap.delete(ip);
    }
    systemState.activeSessions = Math.max(1, activeCount);
    systemState.cachedImagesCount = imageCache.size;

    res.json({
        ...systemState,
        recentLogs: recentAccessLogs.slice(0, 50),
        activeIps: Array.from(activeIpMap.values()).sort((a, b) => b.lastSeen - a.lastSeen).slice(0, 50),
        userAccounts: Array.from(registeredUsersStore.values()),
        failedAdminLogins: adminFailedAttempts.slice(0, 30)
    });
});

app.post('/api/admin/update-settings', (req, res) => {
    const authHeader = req.headers['authorization'] || '';
    const token = authHeader.replace('Bearer ', '');
    const { password, settings } = req.body || {};

    if (token.startsWith('admin_') || password === ADMIN_PASSWORD) {
        if (settings) {
            if (typeof settings.isSiteStopped === 'boolean') systemState.isSiteStopped = settings.isSiteStopped;
            if (typeof settings.maintenanceReason === 'string') systemState.maintenanceReason = settings.maintenanceReason;
            if (typeof settings.announcement === 'string') systemState.announcement = settings.announcement;
            if (typeof settings.announcementActive === 'boolean') systemState.announcementActive = settings.announcementActive;
            if (typeof settings.downloadsDisabled === 'boolean') systemState.downloadsDisabled = settings.downloadsDisabled;
            if (typeof settings.blockOverseas === 'boolean') systemState.blockOverseas = settings.blockOverseas;
            if (typeof settings.blockVpnProxy === 'boolean') systemState.blockVpnProxy = settings.blockVpnProxy;
            if (typeof settings.antiDevTools === 'boolean') systemState.antiDevTools = settings.antiDevTools;
            systemState.updatedAt = Date.now();
        }
        return res.json({ success: true, systemState });
    }
    return res.status(401).json({ success: false, message: '管理者権限がありません' });
});

app.post('/api/admin/ban-ip', (req, res) => {
    const authHeader = req.headers['authorization'] || '';
    const token = authHeader.replace('Bearer ', '');
    const { ip, action } = req.body || {};
    if (!token.startsWith('admin_')) return res.status(401).json({ success: false });

    if (ip) {
        if (action === 'unban') {
            systemState.bannedIps = systemState.bannedIps.filter(x => x !== ip);
        } else {
            if (!systemState.bannedIps.includes(ip)) systemState.bannedIps.push(ip);
        }
        return res.json({ success: true, bannedIps: systemState.bannedIps });
    }
    return res.status(400).json({ success: false });
});

app.post('/api/admin/ban-user', (req, res) => {
    const authHeader = req.headers['authorization'] || '';
    const token = authHeader.replace('Bearer ', '');
    const { nickname, action } = req.body || {};
    if (!token.startsWith('admin_')) return res.status(401).json({ success: false });

    const user = registeredUsersStore.get(nickname);
    if (user) {
        if (action === 'delete') {
            registeredUsersStore.delete(nickname);
            systemState.bannedUsers = systemState.bannedUsers.filter(x => x !== nickname);
        } else if (action === 'ban') {
            user.isBanned = true;
            if (!systemState.bannedUsers.includes(nickname)) systemState.bannedUsers.push(nickname);
        } else if (action === 'unban') {
            user.isBanned = false;
            systemState.bannedUsers = systemState.bannedUsers.filter(x => x !== nickname);
        } else if (action === 'reset-pass') {
            user.passHash = '';
        }
        return res.json({ success: true, userAccounts: Array.from(registeredUsersStore.values()) });
    }
    return res.status(404).json({ success: false, message: 'ユーザーが見つかりません' });
});

app.post('/api/admin/clear-cache', (req, res) => {
    const authHeader = req.headers['authorization'] || '';
    const token = authHeader.replace('Bearer ', '');
    if (token.startsWith('admin_') || req.body.password === ADMIN_PASSWORD) {
        imageCache.clear();
        systemState.cachedImagesCount = 0;
        return res.json({ success: true, message: '画像キャッシュを全消去しました' });
    }
    return res.status(401).json({ success: false });
});

// Maintenance & Block Page Templates
const renderMaintenancePage = (reason) => `
<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="UTF-8"><title>メンテナンス中 | サイト停止中</title>
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
  <style>
    body{margin:0;padding:0;background:#0d1117;color:#f0f6fc;font-family:-apple-system,BlinkMacSystemFont,sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;text-align:center;}
    .box{background:#161b22;padding:40px 30px;border-radius:16px;border:1px solid #30363d;max-width:500px;box-shadow:0 20px 40px rgba(0,0,0,0.6);}
    h1{color:#ef4444;font-size:24px;margin-bottom:12px;}
    p{color:#8b949e;line-height:1.6;font-size:14px;margin-bottom:24px;}
    .admin-btn{background:transparent;border:1px solid #30363d;color:#58a6ff;padding:8px 16px;border-radius:8px;font-size:13px;cursor:pointer;margin-top:10px;display:inline-flex;align-items:center;gap:6px;}
    .admin-btn:hover{background:#21262d;}
    .modal{position:fixed;top:0;left:0;width:100vw;height:100vh;background:rgba(0,0,0,0.8);display:none;align-items:center;justify-content:center;z-index:999999;}
    .modal.open{display:flex;}
    .modal-content{background:#1c2128;padding:24px;border-radius:12px;border:1px solid #444c56;width:90%;max-width:360px;text-align:left;}
    input{width:100%;box-sizing:border-box;background:#0d1117;border:1px solid #30363d;color:#fff;padding:10px;border-radius:6px;margin:8px 0 16px 0;}
    .submit-btn{width:100%;background:#e11d48;color:#fff;border:none;padding:10px;border-radius:6px;font-weight:600;cursor:pointer;}
  </style>
</head>
<body>
  <div class="box">
    <h1><span style="font-size:32px;">⛔</span><br>現在サイトは停止中です</h1>
    <p>${reason || '管理者によりサイトが一時停止されています。復旧まで今しばらくお待ちください。'}</p>
    <div style="display:flex;justify-content:center;gap:10px;">
      <button class="admin-btn" onclick="location.reload()"><i class="fa-solid fa-rotate-right"></i> 再読み込み</button>
      <button class="admin-btn" onclick="document.getElementById('maint-admin-modal').classList.add('open')" style="color:#fb7185;border-color:rgba(251,113,133,0.3);"><i class="fa-solid fa-shield-halved"></i> 管理者ログイン</button>
    </div>
  </div>
  <div id="maint-admin-modal" class="modal">
    <div class="modal-content">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;">
        <h3 style="margin:0;color:#fb7185;font-size:16px;"><i class="fa-solid fa-shield-halved"></i> 管理者ログイン</h3>
        <span style="cursor:pointer;color:#8b949e;font-size:18px;" onclick="document.getElementById('maint-admin-modal').classList.remove('open')">&times;</span>
      </div>
      <label style="font-size:12px;color:#8b949e;">パスワード</label>
      <input type="password" id="maint-admin-pass">
      <div id="maint-admin-err" style="color:#ef4444;font-size:12px;display:none;margin-bottom:10px;">パスワードが違います</div>
      <button class="submit-btn" onclick="loginFromMaint()">ログインして停止解除</button>
    </div>
  </div>
  <script>
    async function loginFromMaint() {
      const pass = document.getElementById('maint-admin-pass').value;
      const err = document.getElementById('maint-admin-err');
      err.style.display = 'none';
      try {
        const res = await fetch('/api/admin/login', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({password: pass})
        });
        const data = await res.json();
        if (data.success) {
          localStorage.setItem('manga_admin_token', data.token);
          document.cookie = "admin_mode=true; path=/; max-age=86400";
          location.reload();
        } else {
          err.style.display = 'block';
        }
      } catch(e) {
        err.textContent = '通信エラー';
        err.style.display = 'block';
      }
    }
  </script>
</body>
</html>
`;

const renderBannedPage = (ip) => `
<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="UTF-8"><title>403 Forbidden | Access Denied</title>
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <style>
    body{margin:0;padding:0;background:#0d1117;color:#f0f6fc;font-family:-apple-system,BlinkMacSystemFont,sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;text-align:center;}
    .box{background:#161b22;padding:40px 30px;border-radius:16px;border:1px solid #ef4444;max-width:500px;box-shadow:0 20px 40px rgba(0,0,0,0.6);}
    h1{color:#ef4444;font-size:26px;margin-bottom:12px;}
    p{color:#8b949e;line-height:1.6;font-size:14px;}
    .ip{font-family:monospace;color:#f87171;background:#2d1215;padding:4px 8px;border-radius:4px;}
  </style>
</head>
<body>
  <div class="box">
    <h1>🚫 アクセスが拒否されました</h1>
    <p>あなたのIPアドレス (<span class="ip">${ip}</span>) は管理者によりブロック（BAN）されています。</p>
  </div>
</body>
</html>
`;

const renderBlockInfoPage = (title, reason) => `
<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="UTF-8"><title>${title}</title>
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <style>
    body{margin:0;padding:0;background:#0d1117;color:#f0f6fc;font-family:-apple-system,BlinkMacSystemFont,sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;text-align:center;}
    .box{background:#161b22;padding:40px 30px;border-radius:16px;border:1px solid #f59e0b;max-width:500px;}
    h1{color:#f59e0b;font-size:24px;}
    p{color:#8b949e;font-size:14px;line-height:1.6;}
  </style>
</head>
<body>
  <div class="box">
    <h1>🛡️ ${title}</h1>
    <p>${reason}</p>
  </div>
</body>
</html>
`;

// Request Interceptor (Security + Stats)
app.use((req, res, next) => {
    systemState.totalRequests++;
    const clientIp = getClientIp(req);
    const country = getClientCountry(req);
    const isVpn = detectVpnOrProxy(req);
    const adminCookie = req.headers.cookie || '';
    const isAdmin = adminCookie.includes('admin_mode=true') || req.headers['authorization']?.startsWith('Bearer admin_');

    if (!req.path.startsWith('/_img_') && !req.path.startsWith('/_lib_')) {
        const existingIp = activeIpMap.get(clientIp) || { ip: clientIp, count: 0 };
        existingIp.lastSeen = Date.now();
        existingIp.country = country;
        existingIp.isVpn = isVpn;
        existingIp.userAgent = req.headers['user-agent'] || 'Unknown';
        existingIp.path = req.path;
        existingIp.count = (existingIp.count || 0) + 1;
        activeIpMap.set(clientIp, existingIp);

        recentAccessLogs.unshift({
            ip: clientIp,
            country,
            isVpn,
            path: req.path,
            timestamp: Date.now(),
            userAgent: req.headers['user-agent'] ? req.headers['user-agent'].substring(0, 80) : ''
        });
        if (recentAccessLogs.length > 80) recentAccessLogs.pop();
    }

    if (systemState.bannedIps.includes(clientIp) && !isAdmin) {
        return res.status(403).send(renderBannedPage(clientIp));
    }

    if (systemState.blockOverseas && country !== 'JP' && !isAdmin) {
        return res.status(403).send(renderBlockInfoPage("地域制限エラー", `日本国外（地域: ${country}）からのアクセスは管理者設定により制限されています。`));
    }

    if (systemState.blockVpnProxy && isVpn && !isAdmin) {
        return res.status(403).send(renderBlockInfoPage("VPN / プロキシ遮断", "VPNや公開プロキシ経由の接続はセキュリティ設定により遮断されています。通常の接続でお試しください。"));
    }

    if (req.path.startsWith('/api/admin') || req.path.startsWith('/_lib_')) {
        return next();
    }

    if (systemState.isSiteStopped && !isAdmin && !req.path.startsWith('/_img_')) {
        return res.status(503).send(renderMaintenancePage(systemState.maintenanceReason));
    }

    next();
});

// Image Proxy Endpoints
const handleImageBase64 = async (req, res) => {
    let imgUrl = req.query.url;
    if (!imgUrl) return res.status(400).send('Missing url parameter');

    if (imgUrl.startsWith('//')) imgUrl = 'https:' + imgUrl;
    else if (imgUrl.startsWith('/')) imgUrl = TARGET_BASE + imgUrl;
    else if (!imgUrl.startsWith('http://') && !imgUrl.startsWith('https://')) imgUrl = TARGET_BASE + '/' + imgUrl;

    try {
        const imgData = await fetchImageResource(imgUrl);
        if (!imgData) return res.status(502).send('Failed to fetch image');

        res.set('Access-Control-Allow-Origin', '*');
        res.set('Cache-Control', 'public, max-age=86400');

        if (req.query.mode === 'raw') {
            res.set('Content-Type', 'text/plain');
            return res.send(imgData.base64);
        } else if (req.query.mode === 'json') {
            return res.json({ dataUrl: imgData.dataUrl, base64: imgData.base64, contentType: imgData.contentType });
        } else if (req.query.mode === 'image') {
            res.set('Content-Type', imgData.contentType);
            return res.send(imgData.buffer);
        }

        res.set('Content-Type', 'text/plain');
        return res.send(imgData.dataUrl);
    } catch (err) {
        return res.status(500).send('Error converting image: ' + err.message);
    }
};

app.get('/_img_/', handleImageBase64);
app.get('/_img_', handleImageBase64);
app.get('/api/base64', handleImageBase64);

// Proxy Injected Scripts & CSS
const INJECT_HEADER_CODE = `
<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
<script src="/_lib_/jszip.js"></script>
<script src="/_lib_/jspdf.js"></script>
<style>
  iframe, .pop--excl, .bg-ssp-11557, [id*="bg-ssp"], [class*="ad-"], #toast,
  [style*="z-index: 2147483647"], [style*="z-index: 9999"], 
  a[href*="adexchangerapid"], a[href*="university"] { display: none !important; pointer-events: none !important; }
  
  .manga-floating-bar {
    position: fixed;
    bottom: 24px;
    right: 24px;
    background: rgba(18, 20, 26, 0.95);
    backdrop-filter: blur(12px);
    border: 1px solid rgba(255, 255, 255, 0.15);
    border-radius: 40px;
    padding: 8px 16px;
    display: flex;
    align-items: center;
    gap: 12px;
    box-shadow: 0 8px 32px rgba(0, 0, 0, 0.5);
    z-index: 1000000;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  .manga-bar-btn {
    background: transparent;
    color: #e2e8f0;
    border: none;
    cursor: pointer;
    font-size: 13px;
    font-weight: 500;
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 8px 12px;
    border-radius: 20px;
    transition: all 0.2s ease;
  }
  .manga-bar-btn:hover {
    background: rgba(255, 255, 255, 0.1);
    color: #fff;
  }
  .manga-bar-btn.primary {
    background: #2563eb;
    color: #fff;
  }
  .manga-bar-badge {
    background: #ef4444;
    color: #fff;
    font-size: 10px;
    padding: 2px 6px;
    border-radius: 10px;
    font-weight: bold;
  }
  #manga-reader-overlay {
    position: fixed;
    top: 0; left: 0; width: 100vw; height: 100vh;
    background: #090a0f;
    z-index: 1000001;
    display: none;
    flex-direction: column;
    color: #fff;
  }
  #manga-reader-overlay.active {
    display: flex;
  }
  .reader-header {
    height: 52px;
    background: rgba(18, 20, 26, 0.95);
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 0 16px;
    border-bottom: 1px solid rgba(255, 255, 255, 0.1);
  }
  .reader-mode-tabs {
    display: flex;
    background: rgba(255, 255, 255, 0.08);
    border-radius: 8px;
    padding: 2px;
    gap: 2px;
  }
  .reader-mode-btn {
    background: transparent;
    border: none;
    color: #94a3b8;
    padding: 6px 12px;
    font-size: 12px;
    border-radius: 6px;
    cursor: pointer;
  }
  .reader-mode-btn.active {
    background: #2563eb;
    color: #fff;
  }
  .reader-content-area {
    flex: 1;
    overflow: auto;
    display: flex;
    flex-direction: column;
    align-items: center;
    position: relative;
  }
  .reader-mode-vertical img {
    max-width: 900px;
    width: 100%;
    height: auto;
    display: block;
    margin: 0 auto;
  }
  .reader-mode-paged {
    display: flex;
    justify-content: center;
    align-items: center;
    height: 100%;
    width: 100%;
  }
  .reader-page-wrapper {
    height: 94vh;
    display: flex;
    justify-content: center;
    align-items: center;
    gap: 8px;
  }
  .reader-page-wrapper img {
    max-height: 100%;
    max-width: 48vw;
    object-fit: contain;
  }
  .reader-chapter-end-card {
    width: 90%;
    max-width: 600px;
    background: #181a20;
    border: 1px solid rgba(255, 255, 255, 0.15);
    border-radius: 16px;
    padding: 30px 20px;
    margin: 40px auto 120px auto;
    text-align: center;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 16px;
  }
  .reader-next-big-btn {
    background: linear-gradient(135deg, #2563eb, #3b82f6);
    color: #fff;
    font-size: 16px;
    font-weight: 700;
    padding: 14px 32px;
    border-radius: 30px;
    border: none;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 10px;
  }
  .manga-modal-backdrop {
    position: fixed;
    top: 0; left: 0; width: 100vw; height: 100vh;
    background: rgba(0, 0, 0, 0.75);
    backdrop-filter: blur(4px);
    z-index: 1000002;
    display: none;
    align-items: center;
    justify-content: center;
  }
  .manga-modal-backdrop.open { display: flex; }
  .manga-modal-box {
    background: #161821;
    border: 1px solid rgba(255, 255, 255, 0.15);
    border-radius: 16px;
    width: 90%;
    max-width: 680px;
    max-height: 90vh;
    display: flex;
    flex-direction: column;
    box-shadow: 0 20px 50px rgba(0, 0, 0, 0.6);
    color: #f1f5f9;
  }
  .manga-modal-header {
    padding: 16px 20px;
    border-bottom: 1px solid rgba(255, 255, 255, 0.1);
    display: flex;
    justify-content: space-between;
    align-items: center;
  }
  .manga-modal-body { padding: 20px; overflow-y: auto; }
  .manga-input-group { margin-bottom: 14px; }
  .manga-input-label { font-size: 12px; color: #94a3b8; margin-bottom: 4px; display: block; }
  .manga-input {
    width: 100%; box-sizing: border-box;
    background: #0d0e14;
    border: 1px solid rgba(255, 255, 255, 0.15);
    border-radius: 8px;
    padding: 10px 14px;
    color: #fff;
    font-size: 14px;
  }
  .manga-submit-btn {
    width: 100%; background: #2563eb; color: #fff; border: none; border-radius: 8px;
    padding: 12px; font-weight: 600; font-size: 14px; cursor: pointer;
  }
  .item-card {
    background: #1e212d; border-radius: 8px; padding: 12px 14px; margin-bottom: 8px;
    display: flex; justify-content: space-between; align-items: center; gap: 10px;
  }
  .btn-sm {
    padding: 6px 12px; font-size: 12px; border-radius: 6px; border: none; cursor: pointer;
    display: inline-flex; align-items: center; gap: 4px;
  }
  .btn-sm.read { background: #2563eb; color: #fff; }
  .btn-sm.delete { background: #ef4444; color: #fff; }
  #manga-announcement-banner {
    position: fixed; top: 0; left: 0; right: 0;
    background: linear-gradient(90deg, #dc2626, #b91c1c);
    color: #fff; padding: 10px 16px; font-size: 13px; font-weight: 600;
    text-align: center; z-index: 1000002; display: none;
  }
  .admin-panel-grid {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 10px; margin-bottom: 16px;
  }
  .admin-stat-card {
    background: #0f1115; border: 1px solid rgba(255,255,255,0.08); border-radius: 8px; padding: 10px;
    display: flex; flex-direction: column; gap: 2px;
  }
  .admin-stat-title { font-size: 11px; color: #94a3b8; }
  .admin-stat-val { font-size: 16px; font-weight: 700; color: #38bdf8; }
  .admin-control-switch-box {
    background: #202430; border: 1px solid rgba(255,255,255,0.1); border-radius: 8px;
    padding: 12px 14px; margin-bottom: 10px; display: flex; align-items: center; justify-content: space-between;
  }
  .toggle-switch { position: relative; display: inline-block; width: 44px; height: 24px; }
  .toggle-switch input { opacity: 0; width: 0; height: 0; }
  .toggle-slider {
    position: absolute; cursor: pointer; top: 0; left: 0; right: 0; bottom: 0;
    background-color: #334155; transition: .2s; border-radius: 24px;
  }
  .toggle-slider:before {
    position: absolute; content: ""; height: 16px; width: 16px; left: 4px; bottom: 4px;
    background-color: white; transition: .2s; border-radius: 50%;
  }
  input:checked + .toggle-slider { background-color: #ef4444; }
  input:checked + .toggle-slider:before { transform: translateX(20px); }
  #manga-maintenance-shield {
    position: fixed; top: 0; left: 0; width: 100vw; height: 100vh;
    background: #0b0c0e; color: #fff; z-index: 1000001; display: none;
    flex-direction: column; align-items: center; justify-content: center; text-align: center; padding: 20px;
  }
</style>
`;

const INJECT_SCRIPT_CODE = `
<script>
  (function() {
    window.open = () => null;

    let currentSystemState = {};
    let isAdminLoggedIn = !!localStorage.getItem('manga_admin_token');
    if (isAdminLoggedIn) document.cookie = "admin_mode=true; path=/; max-age=86400";

    async function pollSystemStatus() {
      try {
        const res = await fetch('/api/admin/status');
        if (res.ok) {
          const state = await res.json();
          currentSystemState = state;
          applySystemStateToClient(state);
        }
      } catch (e) {}
    }

    function applySystemStateToClient(state) {
      const shield = document.getElementById('manga-maintenance-shield');
      if (shield) {
        if (state.isSiteStopped && !isAdminLoggedIn) {
          shield.style.display = 'flex';
          const reasonEl = document.getElementById('maint-reason-text');
          if (reasonEl) reasonEl.textContent = state.maintenanceReason || '現在メンテナンス中です。';
        } else {
          shield.style.display = 'none';
        }
      }

      const banner = document.getElementById('manga-announcement-banner');
      if (banner) {
        if (state.announcementActive && state.announcement) {
          banner.innerHTML = '<i class="fa-solid fa-triangle-exclamation"></i> ' + state.announcement;
          banner.style.display = 'block';
        } else {
          banner.style.display = 'none';
        }
      }

      const dlBtn = document.getElementById('btn-download-menu');
      if (dlBtn) {
        dlBtn.style.display = (state.downloadsDisabled && !isAdminLoggedIn) ? 'none' : 'inline-flex';
      }

      // Anti-DevTools Enforcement
      if (state.antiDevTools && !isAdminLoggedIn) {
        document.oncontextmenu = () => false;
        document.onkeydown = (e) => {
          if (e.keyCode === 123 || (e.ctrlKey && e.shiftKey && (e.keyCode === 73 || e.keyCode === 74 || e.keyCode === 67)) || (e.ctrlKey && e.keyCode === 85)) {
            e.preventDefault();
            return false;
          }
        };
      }

      // Controls sync
      const stopToggle = document.getElementById('admin-toggle-sitestop');
      const annToggle = document.getElementById('admin-toggle-announcement');
      const annInput = document.getElementById('admin-input-announcement');
      const maintInput = document.getElementById('admin-input-maint-reason');
      const dlToggle = document.getElementById('admin-toggle-downloads');
      const geoToggle = document.getElementById('admin-toggle-overseas');
      const vpnToggle = document.getElementById('admin-toggle-vpn');
      const dtToggle = document.getElementById('admin-toggle-devtools');

      if (stopToggle && document.activeElement !== stopToggle) stopToggle.checked = state.isSiteStopped;
      if (annToggle && document.activeElement !== annToggle) annToggle.checked = state.announcementActive;
      if (annInput && document.activeElement !== annInput) annInput.value = state.announcement || '';
      if (maintInput && document.activeElement !== maintInput) maintInput.value = state.maintenanceReason || '';
      if (dlToggle && document.activeElement !== dlToggle) dlToggle.checked = state.downloadsDisabled;
      if (geoToggle && document.activeElement !== geoToggle) geoToggle.checked = state.blockOverseas;
      if (vpnToggle && document.activeElement !== vpnToggle) vpnToggle.checked = state.blockVpnProxy;
      if (dtToggle && document.activeElement !== dtToggle) dtToggle.checked = state.antiDevTools;

      const totalReq = document.getElementById('admin-stat-requests');
      const cacheSize = document.getElementById('admin-stat-cache');
      const activeUsers = document.getElementById('admin-stat-active-users');
      if (totalReq) totalReq.textContent = state.totalRequests || 0;
      if (cacheSize) cacheSize.textContent = state.cachedImagesCount || 0;
      if (activeUsers) activeUsers.textContent = state.activeSessions || 1;

      if (window.renderAdminIpList && state.activeIps) window.renderAdminIpList(state.activeIps, state.bannedIps || []);
      if (window.renderAdminLogList && state.recentLogs) window.renderAdminLogList(state.recentLogs);
      if (window.renderAdminUserList && state.userAccounts) window.renderAdminUserList(state.userAccounts);
      if (window.renderAdminFailedLogins && state.failedAdminLogins) window.renderAdminFailedLogins(state.failedAdminLogins);
    }

    setInterval(pollSystemStatus, 3000);
    pollSystemStatus();

    // IndexedDB for Client
    let db = null;
    function initDB() {
      return new Promise((resolve, reject) => {
        if (db) return resolve(db);
        const req = indexedDB.open('MangaOfflineDB', 2);
        req.onupgradeneeded = (e) => {
          const d = e.target.result;
          if (!d.objectStoreNames.contains('users')) d.createObjectStore('users', { keyPath: 'nickname' });
          if (!d.objectStoreNames.contains('offline_manga')) {
            const store = d.createObjectStore('offline_manga', { keyPath: 'id' });
            store.createIndex('user_idx', 'nickname', { unique: false });
          }
          if (!d.objectStoreNames.contains('reading_history')) {
            const store = d.createObjectStore('reading_history', { keyPath: 'id' });
            store.createIndex('user_idx', 'nickname', { unique: false });
          }
        };
        req.onsuccess = (e) => { db = e.target.result; resolve(db); };
        req.onerror = () => reject(new Error('IndexedDB init failed'));
      });
    }

    let currentUser = localStorage.getItem('manga_current_user') || null;

    async function hashPassword(str) {
      const buf = new TextEncoder().encode(str);
      const hashBuf = await crypto.subtle.digest('SHA-256', buf);
      return Array.from(new Uint8Array(hashBuf)).map(b => b.toString(16).padStart(2, '0')).join('');
    }

    async function registerUser(nickname, password) {
      if (!nickname || !password) throw new Error('ユーザー名とパスワードを入力してください');
      const passHash = await hashPassword(password);
      await initDB();
      return new Promise((resolve, reject) => {
        const tx = db.transaction(['users'], 'readwrite');
        const store = tx.objectStore('users');
        const checkReq = store.get(nickname);
        checkReq.onsuccess = () => {
          if (checkReq.result) return reject(new Error('このニックネームは既に使用されています'));
          store.add({ nickname, passHash, createdAt: Date.now(), lastLogin: Date.now() });
          currentUser = nickname;
          localStorage.setItem('manga_current_user', nickname);
          resolve(nickname);
          fetch('/api/user/sync', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ nickname, passHash })
          }).catch(()=>{});
        };
        checkReq.onerror = () => reject(new Error('登録に失敗しました'));
      });
    }

    async function loginUser(nickname, password) {
      if (!nickname || !password) throw new Error('ユーザー名とパスワードを入力してください');
      const passHash = await hashPassword(password);
      await initDB();
      return new Promise((resolve, reject) => {
        const tx = db.transaction(['users'], 'readonly');
        const store = tx.objectStore('users');
        const req = store.get(nickname);
        req.onsuccess = () => {
          const user = req.result;
          if (!user || (user.passHash && user.passHash !== passHash)) {
            return reject(new Error('ニックネームまたはパスワードが正しくありません'));
          }
          currentUser = nickname;
          localStorage.setItem('manga_current_user', nickname);
          resolve(nickname);
          fetch('/api/user/sync', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ nickname, passHash })
          }).catch(()=>{});
        };
        req.onerror = () => reject(new Error('ログインに失敗しました'));
      });
    }

    async function saveOfflineChapter(title, chapterName, url, pages) {
      if (!currentUser) throw new Error('アカウント登録・ログインが必要です');
      const existingList = await getOfflineChapters();
      const isUpdatingCurrent = existingList.some(item => item.url === url);
      if (!isUpdatingCurrent && existingList.length >= 5) {
        throw new Error('アカウントごとに保存できる作品は最大5話までです。「しおり・保存済」から不要な作品を削除してください。');
      }
      await initDB();
      const id = currentUser + '_' + encodeURIComponent(url);
      const bytesSize = pages.reduce((acc, p) => acc + (p.length || 0), 0);
      return new Promise((resolve, reject) => {
        const tx = db.transaction(['offline_manga'], 'readwrite');
        const store = tx.objectStore('offline_manga');
        store.put({ id, nickname: currentUser, title, chapterName, url, pages, pageCount: pages.length, bytesSize, savedAt: Date.now() });
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(new Error('保存に失敗しました'));
      });
    }

    async function getOfflineChapters() {
      if (!currentUser) return [];
      await initDB();
      return new Promise((resolve) => {
        const tx = db.transaction(['offline_manga'], 'readonly');
        const store = tx.objectStore('offline_manga');
        const index = store.index('user_idx');
        const req = index.getAll(currentUser);
        req.onsuccess = () => resolve(req.result || []);
        req.onerror = () => resolve([]);
      });
    }

    async function deleteOfflineChapter(id) {
      await initDB();
      return new Promise((resolve) => {
        const tx = db.transaction(['offline_manga'], 'readwrite');
        tx.objectStore('offline_manga').delete(id);
        tx.oncomplete = () => resolve();
      });
    }

    async function clearAllOfflineChapters() {
      if (!currentUser) return;
      await initDB();
      return new Promise((resolve) => {
        const tx = db.transaction(['offline_manga'], 'readwrite');
        const store = tx.objectStore('offline_manga');
        const index = store.index('user_idx');
        const req = index.openCursor(currentUser);
        req.onsuccess = (e) => {
          const cursor = e.target.result;
          if (cursor) { cursor.delete(); cursor.continue(); }
          else resolve();
        };
      });
    }

    async function saveReadingHistory(title, chapterName, url, pageIndex, totalPages) {
      if (!currentUser) return;
      await initDB();
      const id = currentUser + '_' + encodeURIComponent(url);
      return new Promise((resolve) => {
        const tx = db.transaction(['reading_history'], 'readwrite');
        tx.objectStore('reading_history').put({ id, nickname: currentUser, title, chapterName, url, pageIndex, totalPages, lastReadAt: Date.now() });
        tx.oncomplete = () => resolve();
      });
    }

    async function getReadingHistories() {
      if (!currentUser) return [];
      await initDB();
      return new Promise((resolve) => {
        const tx = db.transaction(['reading_history'], 'readonly');
        const req = tx.objectStore('reading_history').index('user_idx').getAll(currentUser);
        req.onsuccess = () => resolve(req.result || []);
        req.onerror = () => resolve([]);
      });
    }

    // Image Base64 helper
    const base64Cache = new Map();
    const fetchBase64 = async (rawUrl) => {
      if (!rawUrl || rawUrl.startsWith('data:')) return rawUrl;
      let absUrl = rawUrl;
      if (absUrl.startsWith('//')) absUrl = window.location.protocol + absUrl;
      else if (absUrl.startsWith('/')) absUrl = window.location.origin + absUrl;
      else if (!absUrl.startsWith('http://') && !absUrl.startsWith('https://')) absUrl = window.location.origin + '/' + absUrl;

      if (base64Cache.has(absUrl)) return base64Cache.get(absUrl);
      try {
        const res = await fetch('/_img_/?url=' + encodeURIComponent(absUrl));
        if (res.ok) {
          const dataUrl = await res.text();
          if (dataUrl && dataUrl.startsWith('data:')) {
            base64Cache.set(absUrl, dataUrl);
            return dataUrl;
          }
        }
      } catch (e) {}
      return null;
    };

    // Chapter Navigation & Prefetch
    let prevChapterUrl = null;
    let nextChapterUrl = null;
    let prefetchedNextPages = null;

    function detectChapterLinks() {
      prevChapterUrl = null; nextChapterUrl = null;
      document.querySelectorAll('a, button').forEach(a => {
        const txt = (a.innerText || a.textContent || '').trim().toLowerCase();
        const href = a.getAttribute('href');
        if (!href || href === '#' || href.startsWith('javascript:')) return;
        if (!nextChapterUrl && (txt.includes('次の話') || txt.includes('次へ') || txt.includes('next'))) nextChapterUrl = a.href;
        if (!prevChapterUrl && (txt.includes('前の話') || txt.includes('前へ') || txt.includes('prev'))) prevChapterUrl = a.href;
      });
    }

    // Manga Reader State
    let readerPages = [];
    let currentReaderIndex = 0;
    let currentReaderMode = 'vertical';
    let readerTitle = '';

    function openReader(pages, initialIndex = 0, title = 'マンガリーダー') {
      readerPages = pages; currentReaderIndex = initialIndex; readerTitle = title;
      const overlay = document.getElementById('manga-reader-overlay');
      if (!overlay) return;
      overlay.classList.add('active');
      document.getElementById('reader-manga-title').textContent = title;
      renderReaderView();
      saveReadingHistory(title, document.title, window.location.href, initialIndex + 1, pages.length);
    }

    function closeReader() {
      const overlay = document.getElementById('manga-reader-overlay');
      if (overlay) overlay.classList.remove('active');
    }

    function renderReaderView() {
      const container = document.getElementById('reader-content-container');
      if (!container) return;
      container.innerHTML = '';
      const pageCounter = document.getElementById('reader-page-counter');

      if (currentReaderMode === 'vertical') {
        container.className = 'reader-mode-vertical';
        readerPages.forEach((p, idx) => {
          const img = document.createElement('img');
          img.src = p; img.loading = 'lazy';
          container.appendChild(img);
        });
        if (pageCounter) pageCounter.textContent = '全 ' + readerPages.length + ' ページ (縦スクロール)';
      } else {
        container.className = 'reader-mode-paged';
        const wrapper = document.createElement('div');
        wrapper.className = 'reader-page-wrapper';
        const img = document.createElement('img');
        img.src = readerPages[currentReaderIndex] || '';
        wrapper.appendChild(img);
        container.appendChild(wrapper);
        if (pageCounter) pageCounter.textContent = (currentReaderIndex + 1) + ' / ' + readerPages.length;
      }
    }

    function buildAppUI() {
      if (document.getElementById('manga-app-root')) return;
      const root = document.createElement('div');
      root.id = 'manga-app-root';
      root.innerHTML = \`
        <div class="manga-floating-bar">
          <button id="btn-open-reader" class="manga-bar-btn primary"><i class="fa-solid fa-book-open"></i> ビューアで読む</button>
          <button id="btn-download-menu" class="manga-bar-btn"><i class="fa-solid fa-cloud-arrow-down"></i> 保存 / DL</button>
          <button id="btn-history-menu" class="manga-bar-btn"><i class="fa-solid fa-bookmark"></i> しおり・保存済</button>
          <button id="btn-auth-trigger" class="manga-bar-btn"><i class="fa-solid fa-user-circle"></i> <span id="auth-user-name">アカウント</span></button>
          <button id="btn-admin-trigger" class="manga-bar-btn" style="color: #fb7185;"><i class="fa-solid fa-shield-halved"></i> 管理</button>
        </div>
        <div id="manga-announcement-banner"></div>
        <div id="manga-maintenance-shield">
          <div style="background: #181a20; padding: 40px 30px; border-radius: 16px; border: 1px solid rgba(255,255,255,0.15); max-width: 500px;">
            <div style="font-size: 48px; margin-bottom: 12px;">⛔</div>
            <h2 style="color: #ef4444;">現在サイトは停止中です</h2>
            <p id="maint-reason-text" style="color: #94a3b8; font-size: 14px; margin-bottom: 24px;">メンテナンス中です。</p>
            <button onclick="location.reload()" class="btn-sm read">再読み込み</button>
            <button onclick="document.getElementById('modal-admin').classList.add('open')" class="btn-sm" style="background:rgba(251,113,133,0.2); color:#fb7185; margin-left:8px;">管理者ログイン</button>
          </div>
        </div>

        <div id="manga-reader-overlay">
          <div class="reader-header">
            <div>
              <button id="reader-close-btn" class="btn-sm" style="background:rgba(255,255,255,0.15); color:#fff;"><i class="fa-solid fa-xmark"></i> 閉じる</button>
              <span id="reader-manga-title" style="margin-left: 8px; font-weight:600;">マンガリーダー</span>
            </div>
            <div>
              <div class="reader-mode-tabs">
                <button class="reader-mode-btn active" data-mode="vertical">縦スクロール</button>
                <button class="reader-mode-btn" data-mode="single">単ページ</button>
              </div>
              <span id="reader-page-counter" style="font-size: 12px; color: #94a3b8; margin-left: 8px;"></span>
            </div>
          </div>
          <div id="reader-content-container" class="reader-content-area"></div>
        </div>

        <div id="modal-auth" class="manga-modal-backdrop">
          <div class="manga-modal-box">
            <div class="manga-modal-header">
              <div><i class="fa-solid fa-user-lock"></i> アカウント管理</div>
              <button class="btn-sm" onclick="document.getElementById('modal-auth').classList.remove('open')" style="background:transparent;color:#94a3b8;">&times;</button>
            </div>
            <div class="manga-modal-body">
              <div id="auth-logged-in-view" style="display: none;">
                <p>ログイン中: <strong><span id="auth-view-nickname"></span></strong></p>
                <button id="btn-logout" class="manga-submit-btn" style="background: #ef4444; margin-top: 10px;">ログアウト</button>
              </div>
              <div id="auth-form-view">
                <div style="display: flex; gap: 8px; margin-bottom: 16px;">
                  <button id="tab-login" class="btn-sm read" style="flex:1; justify-content:center;">ログイン</button>
                  <button id="tab-register" class="btn-sm" style="flex:1; justify-content:center; background:rgba(255,255,255,0.08); color:#94a3b8;">新規登録</button>
                </div>
                <div class="manga-input-group">
                  <label class="manga-input-label">ニックネーム</label>
                  <input type="text" id="auth-input-nickname" class="manga-input">
                </div>
                <div class="manga-input-group">
                  <label class="manga-input-label">パスワード</label>
                  <input type="password" id="auth-input-password" class="manga-input">
                </div>
                <div id="auth-error-msg" style="color: #ef4444; font-size: 12px; margin-bottom: 10px; display: none;"></div>
                <button id="btn-auth-submit" class="manga-submit-btn">ログイン</button>
              </div>
            </div>
          </div>
        </div>

        <div id="modal-download" class="manga-modal-backdrop">
          <div class="manga-modal-box">
            <div class="manga-modal-header">
              <div><i class="fa-solid fa-download"></i> 1話まるごと保存 & ダウンロード</div>
              <button class="btn-sm" onclick="document.getElementById('modal-download').classList.remove('open')" style="background:transparent;color:#94a3b8;">&times;</button>
            </div>
            <div class="manga-modal-body">
              <div style="display: flex; flex-direction: column; gap: 10px;">
                <button id="btn-save-offline-db" class="btn-sm read" style="padding: 12px; justify-content: center;"><i class="fa-solid fa-cloud-arrow-down"></i> ブラウザ内に保存（最大5話まで）</button>
                <button id="btn-export-zip" class="btn-sm" style="padding: 12px; justify-content: center; background:#059669; color:#fff;"><i class="fa-solid fa-file-zipper"></i> ZIP一括ダウンロード</button>
                <button id="btn-export-pdf" class="btn-sm" style="padding: 12px; justify-content: center; background:#d97706; color:#fff;"><i class="fa-solid fa-file-pdf"></i> PDF一括ダウンロード</button>
              </div>
            </div>
          </div>
        </div>

        <div id="modal-history" class="manga-modal-backdrop">
          <div class="manga-modal-box">
            <div class="manga-modal-header">
              <div><i class="fa-solid fa-bookmark"></i> しおり・保存済</div>
              <button class="btn-sm" onclick="document.getElementById('modal-history').classList.remove('open')" style="background:transparent;color:#94a3b8;">&times;</button>
            </div>
            <div class="manga-modal-body">
              <div style="display: flex; gap: 8px; margin-bottom: 12px;">
                <button id="tab-history-list" class="btn-sm read" style="flex: 1; justify-content: center;">閲覧履歴</button>
                <button id="tab-saved-list" class="btn-sm" style="flex: 1; justify-content: center; background:rgba(255,255,255,0.08); color:#94a3b8;">オフライン保存</button>
              </div>
              <div id="history-container-view"></div>
              <div id="saved-container-view" style="display: none;"></div>
            </div>
          </div>
        </div>

        <div id="modal-admin" class="manga-modal-backdrop">
          <div class="manga-modal-box" style="max-width: 720px; width: 95%;">
            <div class="manga-modal-header" style="background:#1e1b2e;">
              <div style="color: #fb7185;"><i class="fa-solid fa-shield-halved"></i> 管理者コントロールパネル</div>
              <button class="btn-sm" onclick="document.getElementById('modal-admin').classList.remove('open')" style="background:transparent;color:#94a3b8;">&times;</button>
            </div>
            <div class="manga-modal-body">
              <div id="admin-login-view">
                <div class="manga-input-group">
                  <label class="manga-input-label">管理者パスワード</label>
                  <input type="password" id="admin-input-pass" class="manga-input">
                </div>
                <div id="admin-login-error" style="color:#ef4444; font-size:12px; display:none; margin-bottom:10px;"></div>
                <button id="btn-admin-login-submit" class="manga-submit-btn" style="background:#e11d48;">管理者ログイン</button>
              </div>

              <div id="admin-dashboard-view" style="display: none;">
                <div style="display: flex; gap: 4px; margin-bottom: 16px; border-bottom: 1px solid rgba(255,255,255,0.1); padding-bottom: 8px; flex-wrap: wrap;">
                  <button id="tab-admin-overview" class="btn-sm read">📊 システム設定</button>
                  <button id="tab-admin-ips" class="btn-sm" style="background:rgba(255,255,255,0.08); color:#94a3b8;">🌐 訪問IP一覧・BAN</button>
                  <button id="tab-admin-logs" class="btn-sm" style="background:rgba(255,255,255,0.08); color:#94a3b8;">📜 リアルタイムログ</button>
                  <button id="tab-admin-users" class="btn-sm" style="background:rgba(255,255,255,0.08); color:#94a3b8;">👥 登録ユーザー</button>
                  <button id="tab-admin-fails" class="btn-sm" style="background:rgba(255,255,255,0.08); color:#94a3b8;">⚠️ 失敗IPログ</button>
                </div>

                <div id="admin-view-overview">
                  <div class="admin-panel-grid">
                    <div class="admin-stat-card"><span class="admin-stat-title">アクティブ訪問者</span><span class="admin-stat-val" id="admin-stat-active-users">1</span></div>
                    <div class="admin-stat-card"><span class="admin-stat-title">総リクエスト</span><span class="admin-stat-val" id="admin-stat-requests">0</span></div>
                    <div class="admin-stat-card"><span class="admin-stat-title">画像キャッシュ</span><span class="admin-stat-val" id="admin-stat-cache">0</span></div>
                  </div>

                  <div class="admin-control-switch-box" style="border-color: rgba(239, 68, 68, 0.3);">
                    <div><h4 style="color:#f87171; margin:0 0 4px 0;"><i class="fa-solid fa-power-off"></i> サイト停止（メンテナンス）</h4><p style="margin:0; font-size:12px; color:#94a3b8;">全一般ユーザーの画面を即座に停止画面にします。</p></div>
                    <label class="toggle-switch"><input type="checkbox" id="admin-toggle-sitestop"><span class="toggle-slider"></span></label>
                  </div>
                  <div class="manga-input-group">
                    <label class="manga-input-label">メンテナンス理由</label>
                    <input type="text" id="admin-input-maint-reason" class="manga-input">
                  </div>

                  <div class="admin-control-switch-box">
                    <div><h4 style="margin:0 0 4px 0;"><i class="fa-solid fa-file-zipper"></i> ZIP/PDFダウンロード一時停止</h4><p style="margin:0; font-size:12px; color:#94a3b8;">全ユーザーのダウンロードボタンを非表示・無効化。</p></div>
                    <label class="toggle-switch"><input type="checkbox" id="admin-toggle-downloads"><span class="toggle-slider"></span></label>
                  </div>

                  <div class="admin-control-switch-box">
                    <div><h4 style="margin:0 0 4px 0;"><i class="fa-solid fa-globe"></i> 海外IPアクセス遮断 (日本国外ブロック)</h4><p style="margin:0; font-size:12px; color:#94a3b8;">日本以外の国からのアクセスを403でブロック。</p></div>
                    <label class="toggle-switch"><input type="checkbox" id="admin-toggle-overseas"><span class="toggle-slider"></span></label>
                  </div>

                  <div class="admin-control-switch-box">
                    <div><h4 style="margin:0 0 4px 0;"><i class="fa-solid fa-user-secret"></i> VPN / プロキシ / TOR アクセス遮断</h4><p style="margin:0; font-size:12px; color:#94a3b8;">荒らし・IP偽装によく使われる中継サーバーを検知して遮断。</p></div>
                    <label class="toggle-switch"><input type="checkbox" id="admin-toggle-vpn"><span class="toggle-slider"></span></label>
                  </div>

                  <div class="admin-control-switch-box">
                    <div><h4 style="margin:0 0 4px 0;"><i class="fa-solid fa-code"></i> F12 / 開発者ツール & 右クリック無効化</h4><p style="margin:0; font-size:12px; color:#94a3b8;">一般ユーザーのデバッガー起動やスクリプト改ざんを防止。</p></div>
                    <label class="toggle-switch"><input type="checkbox" id="admin-toggle-devtools"><span class="toggle-slider"></span></label>
                  </div>

                  <div class="admin-control-switch-box">
                    <div><h4 style="margin:0 0 4px 0;"><i class="fa-solid fa-bullhorn"></i> 全体緊急アナウンス</h4><p style="margin:0; font-size:12px; color:#94a3b8;">全ユーザーの画面最上部に赤い告知バナーを配信。</p></div>
                    <label class="toggle-switch"><input type="checkbox" id="admin-toggle-announcement"><span class="toggle-slider"></span></label>
                  </div>
                  <div class="manga-input-group">
                    <input type="text" id="admin-input-announcement" class="manga-input" placeholder="告知メッセージを入力...">
                  </div>

                  <div style="display:flex; gap:8px; margin-top:16px;">
                    <button id="btn-admin-apply-settings" class="btn-sm read" style="flex:2; padding:12px; justify-content:center;">設定を即時反映</button>
                    <button id="btn-admin-clear-cache" class="btn-sm" style="flex:1; padding:12px; justify-content:center; background:#334155; color:#fff;">キャッシュ消去</button>
                  </div>
                </div>

                <div id="admin-view-ips" style="display: none;">
                  <div id="admin-ip-list-container" style="max-height: 400px; overflow-y: auto;"></div>
                </div>

                <div id="admin-view-logs" style="display: none;">
                  <div id="admin-log-list-container" style="max-height: 400px; overflow-y: auto; font-family: monospace; font-size: 11px;"></div>
                </div>

                <div id="admin-view-users" style="display: none;">
                  <div id="admin-user-list-container" style="max-height: 400px; overflow-y: auto;"></div>
                </div>

                <div id="admin-view-fails" style="display: none;">
                  <p style="font-size:12px; color:#94a3b8; margin-bottom:10px;">管理者ログインに失敗したIPアドレスと試行ログです。</p>
                  <div id="admin-fail-list-container" style="max-height: 400px; overflow-y: auto; font-family: monospace; font-size: 12px;"></div>
                </div>

                <div style="margin-top: 16px; text-align: right; border-top: 1px solid rgba(255,255,255,0.08); padding-top: 10px;">
                  <button id="btn-admin-logout" class="btn-sm delete" style="padding: 6px 12px;"><i class="fa-solid fa-arrow-right-from-bracket"></i> 管理者ログアウト</button>
                </div>
              </div>
            </div>
          </div>
        </div>
      \`;
      document.body.appendChild(root);

      // Event Bindings
      document.getElementById('btn-admin-trigger').addEventListener('click', () => {
        if (isAdminLoggedIn) {
          document.getElementById('admin-login-view').style.display = 'none';
          document.getElementById('admin-dashboard-view').style.display = 'block';
          pollSystemStatus();
        } else {
          document.getElementById('admin-login-view').style.display = 'block';
          document.getElementById('admin-dashboard-view').style.display = 'none';
        }
        document.getElementById('modal-admin').classList.add('open');
      });

      document.getElementById('btn-admin-login-submit').addEventListener('click', async () => {
        const pass = document.getElementById('admin-input-pass').value.trim();
        const errEl = document.getElementById('admin-login-error');
        errEl.style.display = 'none';
        try {
          const res = await fetch('/api/admin/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ password: pass })
          });
          const data = await res.json();
          if (data.success) {
            isAdminLoggedIn = true;
            localStorage.setItem('manga_admin_token', data.token);
            document.cookie = "admin_mode=true; path=/; max-age=86400";
            document.getElementById('admin-login-view').style.display = 'none';
            document.getElementById('admin-dashboard-view').style.display = 'block';
            applySystemStateToClient(data.systemState);
          } else {
            errEl.textContent = 'パスワードが違います';
            errEl.style.display = 'block';
          }
        } catch (e) {
          errEl.textContent = '通信エラー';
          errEl.style.display = 'block';
        }
      });

      document.getElementById('btn-admin-logout').addEventListener('click', () => {
        isAdminLoggedIn = false;
        localStorage.removeItem('manga_admin_token');
        document.cookie = "admin_mode=; path=/; max-age=0";
        document.getElementById('modal-admin').classList.remove('open');
        pollSystemStatus();
      });

      document.getElementById('btn-admin-apply-settings').addEventListener('click', async () => {
        const token = localStorage.getItem('manga_admin_token') || '';
        const isSiteStopped = document.getElementById('admin-toggle-sitestop').checked;
        const maintenanceReason = document.getElementById('admin-input-maint-reason').value;
        const announcementActive = document.getElementById('admin-toggle-announcement').checked;
        const announcement = document.getElementById('admin-input-announcement').value;
        const downloadsDisabled = document.getElementById('admin-toggle-downloads').checked;
        const blockOverseas = document.getElementById('admin-toggle-overseas').checked;
        const blockVpnProxy = document.getElementById('admin-toggle-vpn').checked;
        const antiDevTools = document.getElementById('admin-toggle-devtools').checked;

        const res = await fetch('/api/admin/update-settings', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token },
          body: JSON.stringify({
            settings: { isSiteStopped, maintenanceReason, announcementActive, announcement, downloadsDisabled, blockOverseas, blockVpnProxy, antiDevTools }
          })
        });
        const d = await res.json();
        if (d.success) alert('設定を即時反映しました！');
      });

      document.getElementById('btn-admin-clear-cache').addEventListener('click', async () => {
        const token = localStorage.getItem('manga_admin_token') || '';
        const res = await fetch('/api/admin/clear-cache', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token }
        });
        const d = await res.json();
        if (d.success) alert(d.message);
      });

      // Admin Sub-tabs
      const tabs = ['overview', 'ips', 'logs', 'users', 'fails'];
      tabs.forEach(t => {
        const btn = document.getElementById('tab-admin-' + t);
        if (btn) {
          btn.addEventListener('click', () => {
            tabs.forEach(x => {
              const b = document.getElementById('tab-admin-' + x);
              const v = document.getElementById('admin-view-' + x);
              if (b) {
                b.className = (x === t) ? 'btn-sm read' : 'btn-sm';
                b.style.background = (x === t) ? '#2563eb' : 'rgba(255,255,255,0.08)';
                b.style.color = (x === t) ? '#fff' : '#94a3b8';
              }
              if (v) v.style.display = (x === t) ? 'block' : 'none';
            });
            pollSystemStatus();
          });
        }
      });

      window.renderAdminIpList = (ips, bannedIps) => {
        const c = document.getElementById('admin-ip-list-container');
        if (!c) return;
        c.innerHTML = ips.map(item => {
          const isBanned = bannedIps.includes(item.ip);
          return \`
            <div class="item-card" style="border-left: 3px solid \${isBanned ? '#ef4444' : '#10b981'};">
              <div class="item-card-info">
                <div style="font-weight:600;"><span style="font-family:monospace; color:\${isBanned ? '#f87171' : '#38bdf8'};">\${item.ip}</span> \${item.country ? ' ['+item.country+']' : ''} \${item.isVpn ? '<span class="manga-bar-badge" style="background:#f59e0b;">VPN/Proxy</span>' : ''}</div>
                <div style="font-size:11px; color:#94a3b8;">閲覧先: \${item.path} (\${item.count}回)</div>
              </div>
              <button class="btn-sm \${isBanned ? 'read' : 'delete'} btn-action-ip" data-ip="\${item.ip}" data-action="\${isBanned ? 'unban' : 'ban'}">
                \${isBanned ? 'BAN解除' : 'IP BAN'}
              </button>
            </div>
          \`;
        }).join('');

        c.querySelectorAll('.btn-action-ip').forEach(b => {
          b.addEventListener('click', async () => {
            const token = localStorage.getItem('manga_admin_token') || '';
            await fetch('/api/admin/ban-ip', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token },
              body: JSON.stringify({ ip: b.getAttribute('data-ip'), action: b.getAttribute('data-action') })
            });
            pollSystemStatus();
          });
        });
      };

      window.renderAdminLogList = (logs) => {
        const c = document.getElementById('admin-log-list-container');
        if (!c) return;
        c.innerHTML = logs.map(l => {
          const d = new Date(l.timestamp).toLocaleTimeString();
          return \`
            <div style="padding: 4px 6px; border-bottom: 1px solid rgba(255,255,255,0.05); display: flex; gap: 8px;">
              <span style="color: #64748b;">[\${d}]</span>
              <span style="color: #38bdf8;">\${l.ip} (\${l.country})</span>
              <span style="color: #f1f5f9; flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">\${l.path}</span>
            </div>
          \`;
        }).join('');
      };

      window.renderAdminUserList = (users) => {
        const c = document.getElementById('admin-user-list-container');
        if (!c) return;
        const validUsers = (users || []).filter(u => u && u.nickname);
        if (validUsers.length === 0) {
          c.innerHTML = '<p style="text-align:center;color:#94a3b8;padding:20px;">登録ユーザーはまだいません（登録されると表示されます）。</p>';
          return;
        }

        // Group Users by IP Subnet / Same IP family
        const ipGroups = {};
        validUsers.forEach(u => {
          const ip = u.ip || 'Unknown';
          const subnet = ip.includes('.') ? ip.split('.').slice(0, 3).join('.') + '.*' : ip;
          if (!ipGroups[subnet]) ipGroups[subnet] = [];
          ipGroups[subnet].push(u);
        });

        c.innerHTML = Object.keys(ipGroups).map(subnet => {
          const uList = ipGroups[subnet];
          return \`
            <div style="background:#13151f; border:1px solid rgba(255,255,255,0.08); border-radius:8px; padding:10px; margin-bottom:10px;">
              <div style="font-size:12px; font-weight:700; color:#38bdf8; margin-bottom:8px; display:flex; justify-content:space-between;">
                <span><i class="fa-solid fa-network-wired"></i> 同一IP系列: \${subnet}</span>
                <span style="color:#94a3b8; font-weight:normal;">\${uList.length} アカウント</span>
              </div>
              \${uList.map(u => \`
                <div class="item-card" style="margin-bottom:6px; background:#1c202d;">
                  <div class="item-card-info">
                    <div style="font-weight:600;"><i class="fa-solid fa-user"></i> \${u.nickname} \${u.isBanned ? '<span class="manga-bar-badge">BAN中</span>' : ''}</div>
                    <div style="font-size:11px; color:#94a3b8;">IP: \${u.ip || '不明'} (\${u.country || 'JP'}) | 登録: \${new Date(u.createdAt).toLocaleDateString()}</div>
                  </div>
                  <div style="display:flex; gap:4px;">
                    <button class="btn-sm \${u.isBanned ? 'read' : 'delete'} btn-usr-ban" data-user="\${u.nickname}" data-action="\${u.isBanned ? 'unban' : 'ban'}">\${u.isBanned ? '解除' : 'BAN'}</button>
                    <button class="btn-sm btn-usr-del" data-user="\${u.nickname}" style="background:#475569; color:#fff;"><i class="fa-solid fa-trash"></i></button>
                  </div>
                </div>
              \`).join('')}
            </div>
          \`;
        }).join('');

        c.querySelectorAll('.btn-usr-ban').forEach(b => {
          b.addEventListener('click', async () => {
            const token = localStorage.getItem('manga_admin_token') || '';
            await fetch('/api/admin/ban-user', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token },
              body: JSON.stringify({ nickname: b.getAttribute('data-user'), action: b.getAttribute('data-action') })
            });
            pollSystemStatus();
          });
        });

        c.querySelectorAll('.btn-usr-del').forEach(b => {
          b.addEventListener('click', async () => {
            if (confirm(b.getAttribute('data-user') + ' を完全に削除しますか？')) {
              const token = localStorage.getItem('manga_admin_token') || '';
              await fetch('/api/admin/ban-user', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token },
                body: JSON.stringify({ nickname: b.getAttribute('data-user'), action: 'delete' })
              });
              pollSystemStatus();
            }
          });
        });
      };

      window.renderAdminFailedLogins = (fails) => {
        const c = document.getElementById('admin-fail-list-container');
        if (!c) return;
        if (fails.length === 0) {
          c.innerHTML = '<p style="text-align:center;color:#94a3b8;padding:20px;">失敗ログはありません。</p>';
          return;
        }
        c.innerHTML = fails.map(f => {
          const d = new Date(f.timestamp).toLocaleTimeString();
          return \`
            <div class="item-card" style="border-left: 3px solid #ef4444; margin-bottom:6px;">
              <div class="item-card-info">
                <div style="color:#f87171; font-weight:700;"><i class="fa-solid fa-triangle-exclamation"></i> ログイン失敗: \${f.ip} (\${f.country || 'JP'})</div>
                <div style="font-size:11px; color:#94a3b8;">時刻: \${d} | 試行パスワード: <span style="color:#fde047;">\${f.attemptedPassword}</span></div>
              </div>
              <button class="btn-sm delete btn-action-ip" data-ip="\${f.ip}" data-action="ban"><i class="fa-solid fa-ban"></i> 即BAN</button>
            </div>
          \`;
        }).join('');

        c.querySelectorAll('.btn-action-ip').forEach(b => {
          b.addEventListener('click', async () => {
            const token = localStorage.getItem('manga_admin_token') || '';
            await fetch('/api/admin/ban-ip', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token },
              body: JSON.stringify({ ip: b.getAttribute('data-ip'), action: 'ban' })
            });
            pollSystemStatus();
          });
        });
      };

      // Modal Triggers
      document.getElementById('btn-open-reader').addEventListener('click', async () => {
        const imgs = Array.from(document.querySelectorAll('img')).map(i => i.src).filter(s => s && s.startsWith('data:'));
        if (imgs.length > 0) openReader(imgs, 0, document.title || 'マンガリーダー');
        else alert('マンガ画像を読み込み中です。しばらくしてから再度お試しください。');
      });

      document.getElementById('btn-download-menu').addEventListener('click', () => {
        document.getElementById('modal-download').classList.add('open');
      });

      document.getElementById('btn-history-menu').addEventListener('click', async () => {
        document.getElementById('modal-history').classList.add('open');
        const hList = await getReadingHistories();
        const hc = document.getElementById('history-container-view');
        hc.innerHTML = hList.length === 0 ? '<p style="color:#94a3b8; text-align:center; padding:20px;">履歴はありません。</p>' : hList.map(h => \`
          <div class="item-card">
            <div><div style="font-weight:600;">\${h.title}</div><div style="font-size:12px; color:#94a3b8;">\${h.pageIndex} / \${h.totalPages} ページ</div></div>
            <a href="\${h.url}" class="btn-sm read" style="text-decoration:none;">続きから</a>
          </div>
        \`).join('');
      });

      document.getElementById('btn-auth-trigger').addEventListener('click', () => {
        if (currentUser) {
          document.getElementById('auth-view-nickname').textContent = currentUser;
          document.getElementById('auth-logged-in-view').style.display = 'block';
          document.getElementById('auth-form-view').style.display = 'none';
        } else {
          document.getElementById('auth-logged-in-view').style.display = 'none';
          document.getElementById('auth-form-view').style.display = 'block';
        }
        document.getElementById('modal-auth').classList.add('open');
      });

      document.getElementById('btn-logout').addEventListener('click', () => {
        currentUser = null;
        localStorage.removeItem('manga_current_user');
        document.getElementById('auth-user-name').textContent = 'アカウント';
        document.getElementById('modal-auth').classList.remove('open');
      });

      document.getElementById('btn-auth-submit').addEventListener('click', async () => {
        const nick = document.getElementById('auth-input-nickname').value.trim();
        const pass = document.getElementById('auth-input-password').value.trim();
        const isReg = document.getElementById('tab-register').classList.contains('read');
        const errEl = document.getElementById('auth-error-msg');
        errEl.style.display = 'none';
        try {
          if (isReg) await registerUser(nick, pass);
          else await loginUser(nick, pass);
          document.getElementById('auth-user-name').textContent = nick;
          document.getElementById('modal-auth').classList.remove('open');
          alert('ログインしました: ' + nick);
        } catch (e) {
          errEl.textContent = e.message;
          errEl.style.display = 'block';
        }
      });

      document.getElementById('tab-login').addEventListener('click', () => {
        document.getElementById('tab-login').className = 'btn-sm read';
        document.getElementById('tab-register').className = 'btn-sm';
        document.getElementById('tab-register').style.background = 'rgba(255,255,255,0.08)';
        document.getElementById('tab-register').style.color = '#94a3b8';
        document.getElementById('btn-auth-submit').textContent = 'ログイン';
      });

      document.getElementById('tab-register').addEventListener('click', () => {
        document.getElementById('tab-register').className = 'btn-sm read';
        document.getElementById('tab-login').className = 'btn-sm';
        document.getElementById('tab-login').style.background = 'rgba(255,255,255,0.08)';
        document.getElementById('tab-login').style.color = '#94a3b8';
        document.getElementById('btn-auth-submit').textContent = '新規登録';
      });

      document.getElementById('btn-save-offline-db').addEventListener('click', async () => {
        const imgs = Array.from(document.querySelectorAll('img')).map(i => i.src).filter(s => s && s.startsWith('data:'));
        if (imgs.length === 0) return alert('保存可能な画像がありません');
        try {
          await saveOfflineChapter(document.title || 'マンガ', '第1話', window.location.href, imgs);
          alert('ブラウザ内に保存しました！通信なしでも閲覧可能です。');
          document.getElementById('modal-download').classList.remove('open');
        } catch (e) {
          alert(e.message);
        }
      });
    }

    // Lifecycle
    const convertImgElement = async (img) => {
      if (!img) return;
      const src = img.getAttribute('src');
      if (src && src.startsWith('data:')) return;
      const raw = img.getAttribute('data-raw-src') || img.dataset.src || img.dataset.original || img.dataset.lazySrc || src;
      if (!raw || raw.startsWith('data:')) return;
      if (!img.getAttribute('data-raw-src')) img.setAttribute('data-raw-src', raw);
      const b64 = await fetchBase64(raw);
      if (b64) img.src = b64;
    };

    const scanAll = () => {
      document.querySelectorAll('img').forEach(convertImgElement);
    };

    const init = () => {
      buildAppUI();
      detectChapterLinks();
      scanAll();
      setInterval(scanAll, 1500);

      new MutationObserver((mutations) => {
        mutations.forEach(m => {
          m.addedNodes.forEach(node => {
            if (node.nodeType === 1) {
              if (node.tagName === 'IMG') convertImgElement(node);
              else if (node.querySelectorAll) node.querySelectorAll('img').forEach(convertImgElement);
            }
          });
        });
      }).observe(document.body || document.documentElement, { childList: true, subtree: true });
    };

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
    else init();
  })();
</script>
\`;

// Proxy Handler
app.use(express.raw({ type: '*/*', limit: '50mb' }));

app.all('*', async (req, res) => {
    if (req.url === '/favicon.ico') return res.status(204).end();

    const targetUrl = TARGET_BASE + req.url;
    const currentHost = req.get('host');

    const h = { ...req.headers };
    delete h.host;
    delete h.connection;
    delete h['content-length'];
    h['origin'] = TARGET_BASE;
    h['referer'] = TARGET_BASE + '/';
    h['accept-encoding'] = 'gzip, deflate';
    if (!h['user-agent']) {
        h['user-agent'] = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36';
    }

    try {
        const response = await fetch(targetUrl, {
            method: req.method,
            headers: h,
            agent: proxyAgent,
            compress: false,
            redirect: 'manual',
            body: (req.method !== 'GET' && req.method !== 'HEAD') ? req.body : undefined,
            timeout: 15000
        });

        let resHeaders = {};
        response.headers.forEach((v, k) => {
            const key = k.toLowerCase();
            if (!['content-encoding', 'transfer-encoding', 'content-length', 'content-security-policy', 'x-frame-options', 'strict-transport-security'].includes(key)) {
                resHeaders[key] = v;
            }
        });

        if (resHeaders['location']) {
            resHeaders['location'] = resHeaders['location'].replace(new RegExp(\`https:\\\/\\\/[a-z0-9.-]*\${TARGET_HOST}\`, 'gi'), \`https://\${currentHost}\`);
        }

        const rawBuffer = await response.buffer();
        const contentEncoding = response.headers.get('content-encoding') || '';
        const decompressed = decompressBuffer(rawBuffer, contentEncoding);
        const contentType = response.headers.get("content-type") || "";

        res.set(resHeaders);

        if (contentType.includes("text/html")) {
            let text = decompressed.toString('utf-8');
            text = text.replace(new RegExp(\`https:\\\/\\\/[a-z0-9.-]*\${TARGET_HOST}\`, 'gi'), \`https://\${currentHost}\`);
            text = text.replace(new RegExp(\`\\\/\\\/\${TARGET_HOST}\`, 'g'), \`//\${currentHost}\`);
            text = text.replace(/<head>/i, '<head>' + INJECT_HEADER_CODE);
            text = text.replace(/<\/body>/i, INJECT_SCRIPT_CODE + '</body>');
            res.set("Content-Type", "text/html; charset=utf-8");
            return res.status(response.status).send(text);
        }

        if (contentType.includes("css")) {
            let cssText = decompressed.toString('utf-8');
            cssText = cssText.replace(/url\\(['"]?\\//g, \`url("https://\${currentHost}/\`);
            return res.status(response.status).send(cssText);
        }

        return res.status(response.status).send(decompressed);
    } catch (error) {
        if (!res.headersSent) res.status(502).send("Server Error: " + error.message);
    }
});

const PORT = process.env.PORT || 3000;
if (process.env.VERCEL !== '1' && (require.main === module || !process.env.VERCEL)) {
    app.listen(PORT, '0.0.0.0', () => console.log(\`Proxy Online on port \${PORT}\`));
}

module.exports = app;
