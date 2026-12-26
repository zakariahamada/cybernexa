// رابط السيرفر على Suga
const API_URL = window.CYBERNEXA_API_BASE;

const SCAN_TYPES = { url: 'رابط', file: 'ملف', password: 'كلمة مرور', ssl: 'SSL/TLS' };

// كلمة المرور: خطر لو > 50. باقي الفحوصات: مشبوه من 40 فأكثر
const isRisky = (type, score) => (type === 'password' ? Number(score) > 50 : Number(score) >= 40);

// طلب عام: يحوّل لصفحة الدخول لو الجلسة انتهت، ويرجّع { ok, data }
async function api(path, options = {}) {
    const response = await fetch(`${API_URL}${path}`, { credentials: 'include', ...options });
    if (response.status === 401) {
        window.location.href = 'login.html';
        throw new Error('unauthorized');
    }
    let body = {};
    try { body = await response.json(); } catch (_) { /* الرد مش JSON */ }
    return { ok: response.ok, status: response.status, body };
}

function postJSON(path, payload) {
    return api(path, {
        method: 'POST',
        headers: window.cnHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify(payload)
    });
}

// 1. جلب بيانات المستخدم
async function getUserProfile() {
    try {
        const { ok, body } = await api('/auth/me');
        const user = body && body.data && body.data.user;
        if (!ok || !user) return (window.location.href = 'login.html');

        document.getElementById('userName').textContent = user.name;
        if (user.role === 'admin') {
            document.getElementById('adminCard').style.display = 'flex';
        }
    } catch (error) {
        window.location.href = 'login.html';
    }
}

// صف في الجدول (textContent فقط عشان نمنع حقن HTML من المدخلات)
function historyRow(scan) {
    const tr = document.createElement('tr');
    const cells = [
        SCAN_TYPES[scan.type] || scan.type || '-',
        // مانعرضش كلمة المرور نفسها أبداً حتى لو السيرفر رجّعها
        scan.type === 'password' ? '••••••••' : (scan.target ?? '-'),
        scan.result ?? '-',
        scan.createdAt ? new Date(scan.createdAt).toLocaleDateString('ar-EG') : '-'
    ];
    cells.forEach((text, i) => {
        const td = document.createElement('td');
        td.textContent = text;
        if (i === 2) td.style.color = isRisky(scan.type, scan.riskScore) ? '#ff8a8a' : 'var(--accent)';
        tr.appendChild(td);
    });
    return tr;
}

function historyMessage(tbody, text) {
    const tr = document.createElement('tr');
    const td = document.createElement('td');
    td.colSpan = 4;
    td.style.textAlign = 'center';
    td.textContent = text;
    tr.appendChild(td);
    tbody.replaceChildren(tr);
}

// 2. جلب سجل الفحوصات
async function loadHistory() {
    const tbody = document.getElementById('historyBody');
    try {
        const { ok, body } = await api('/scans/history');
        if (!ok || !Array.isArray(body.data)) {
            historyMessage(tbody, 'تعذر تحميل السجل حالياً.');
            return;
        }
        if (body.data.length === 0) {
            historyMessage(tbody, 'لا يوجد سجل فحوصات حتى الآن.');
            return;
        }
        tbody.replaceChildren(...body.data.map(historyRow));
    } catch (error) {
        if (error.message !== 'unauthorized') historyMessage(tbody, 'تعذر الاتصال بالسيرفر.');
    }
}

// تشغيل فحص عام (يقفل الزرار أثناء الفحص ويعرض رسالة الخطأ الحقيقية)
async function runScan({ path, payload, resultId, busyText, type }) {
    const resultBox = document.getElementById(resultId);
    const btn = resultBox.previousElementSibling; // الزرار قبل صندوق النتيجة مباشرة

    resultBox.style.display = 'block';
    resultBox.className = 'result-box';
    resultBox.textContent = busyText;
    if (btn && btn.tagName === 'BUTTON') btn.disabled = true;

    try {
        const { ok, status, body } = await postJSON(path, payload);
        if (!ok || !body.data) {
            resultBox.className = 'result-box result-danger';
            resultBox.textContent = body.message || (status >= 500 ? 'حصلت مشكلة في السيرفر، حاول تاني.' : 'تعذر إتمام الفحص');
            return;
        }
        resultBox.className = `result-box ${isRisky(type, body.data.riskScore) ? 'result-danger' : 'result-safe'}`;
        // نعرض تفاصيل النتيجة سطر بسطر (textContent فقط لمنع XSS)
        const lines = Array.isArray(body.details) ? body.details.filter(d => d.points > 0 || d.severity === 'info').map(d => '• ' + d.message) : [];
        resultBox.style.whiteSpace = 'pre-line';
        resultBox.style.wordBreak = 'break-word';
        resultBox.textContent = [`درجة الخطورة: ${body.data.riskScore}/100`, ...lines].join('\n') || body.data.result;
        loadHistory();
    } catch (error) {
        if (error.message !== 'unauthorized') {
            resultBox.className = 'result-box result-danger';
            resultBox.textContent = 'تعذر الاتصال بالسيرفر.';
        }
    } finally {
        if (btn && btn.tagName === 'BUTTON') btn.disabled = false;
    }
}

function needInput(resultId, text) {
    const box = document.getElementById(resultId);
    box.style.display = 'block';
    box.className = 'result-box result-danger';
    box.textContent = text;
}

// 3. فحص الروابط
function scanUrl() {
    const url = document.getElementById('urlInput').value.trim();
    if (!url) return needInput('urlResult', 'الرجاء إدخال رابط');
    return runScan({ path: '/scans/url', payload: { url }, resultId: 'urlResult', busyText: 'جاري الفحص...', type: 'url' });
}

// 4. فحص كلمة المرور
function scanPassword() {
    const input = document.getElementById('passInput');
    const password = input.value;
    if (!password) return needInput('passResult', 'الرجاء إدخال كلمة المرور');

    // Privacy by design: analyze locally. The password is never sent to the server or stored.
    let score = 0;
    if (password.length >= 12) score += 35;
    else if (password.length >= 8) score += 25;
    if (/[a-z]/.test(password)) score += 10;
    if (/[A-Z]/.test(password)) score += 15;
    if (/\d/.test(password)) score += 15;
    if (/[^a-zA-Z0-9]/.test(password)) score += 20;
    if (/(.)\1{2,}/.test(password)) score -= 10;
    if (/password|123456|qwerty|admin/i.test(password)) score -= 25;
    score = Math.max(0, Math.min(100, score));
    const label = score >= 80 ? 'قوية جداً' : score >= 60 ? 'قوية' : score >= 35 ? 'متوسطة' : 'ضعيفة';
    const box = document.getElementById('passResult');
    box.style.display = 'block';
    box.className = `result-box ${score >= 60 ? 'result-safe' : 'result-danger'}`;
    box.textContent = `تقييم القوة: ${label} (${score}/100)\nتم التحليل داخل متصفحك فقط؛ لم يتم إرسال كلمة المرور أو حفظها.`;
    input.value = '';
}

// 5. فحص الملفات: الملف ما بيترفعش. بنحسب SHA-256 وأول 16 بايت في المتصفح ونبعتهم مع الاسم والحجم
const bufHex = (buf) => Array.from(new Uint8Array(buf), b => b.toString(16).padStart(2, '0')).join('');
async function scanFile() {
    const input = document.getElementById('fileInput');
    const file = input.files && input.files[0];
    if (!file) return needInput('fileResult', 'اختر ملفاً أولاً');
    if (file.size > 100 * 1024 * 1024) return needInput('fileResult', 'الحد الأقصى لحجم الفحص 100 ميجا');
    let sha256 = '', headHex = '';
    try {
        sha256 = bufHex(await crypto.subtle.digest('SHA-256', await file.arrayBuffer()));
        headHex = bufHex(await file.slice(0, 16).arrayBuffer());
    } catch (_) { /* نكمل بالاسم فقط لو المتصفح ما دعمش */ }
    const payload = { fileName: file.name, fileSize: file.size };
    if (sha256) payload.sha256 = sha256;
    if (headHex) payload.headHex = headHex;
    return runScan({ path: '/scans/file', payload, resultId: 'fileResult', busyText: 'جاري فحص الملف...', type: 'file' });
}

// 6. فحص SSL/TLS
function scanSsl() {
    const host = document.getElementById('sslInput').value.trim();
    if (!host) return needInput('sslResult', 'الرجاء إدخال اسم الدومين');
    return runScan({ path: '/scans/ssl', payload: { host }, resultId: 'sslResult', busyText: 'جاري فحص الشهادة...', type: 'ssl' });
}

// تسجيل الخروج (يحوّل لصفحة الدخول حتى لو الطلب فشل)
document.getElementById('logoutBtn').addEventListener('click', async () => {
    try {
        await fetch(`${API_URL}/auth/logout`, { method: 'POST', headers: window.cnHeaders(), credentials: 'include' });
    } catch (_) { /* نكمل على أي حال */ }
    window.location.href = 'login.html';
});

// تشغيل الدوال أول ما الصفحة تفتح
getUserProfile();
loadHistory();
