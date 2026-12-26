// لوحة SOC: أحداث حقيقية من سجل التدقيق في السيرفر (للمديرين فقط)
const API_BASE = window.CYBERNEXA_API_BASE;
const REFRESH_MS = 10000;

const ACTION_AR = {
    login_failed: 'محاولة دخول فاشلة', login_success: 'تسجيل دخول ناجح', logout: 'تسجيل خروج', register: 'تسجيل حساب جديد',
    scan_url: 'فحص رابط', scan_file: 'فحص ملف', scan_ssl: 'فحص SSL', ssrf_blocked: 'محاولة فحص عنوان داخلي (محظورة)',
    user_deleted: 'حذف مستخدم', ticket_created: 'تذكرة جديدة', ticket_replied: 'رد على تذكرة', intel_sync: 'مزامنة التهديدات',
    account_locked: 'قفل حساب بعد محاولات فاشلة', login_blocked_locked: 'محاولة دخول على حساب مقفول'
};

function setText(id, v) { const el = document.getElementById(id); if (el) el.textContent = v; }

function logEntry(ev) {
    const type = ev.severity === 'critical' ? 'danger' : ev.severity === 'warning' ? 'warning' : 'success';
    const div = document.createElement('div');
    div.className = `log-entry log-${type}`;
    const who = ev.user && (ev.user.email || ev.user.name) ? ` | ${ev.user.email || ev.user.name}` : '';
    const detail = ev.details ? ` | ${String(ev.details).slice(0, 120)}` : '';
    div.textContent = `[${new Date(ev.createdAt).toLocaleString('ar-EG')}] ${ACTION_AR[ev.action] || ev.action}${who}${ev.ipAddress ? ' | IP: ' + ev.ipAddress : ''}${detail}`;
    return div;
}

function note(text) {
    const box = document.getElementById('logContainer');
    const div = document.createElement('div');
    div.className = 'log-entry';
    div.textContent = text;
    box.replaceChildren(div);
}

async function refresh() {
    try {
        const [sum, logs] = await Promise.all([
            fetch(`${API_BASE}/admin/soc-summary`, { credentials: 'include' }),
            fetch(`${API_BASE}/admin/audit-logs?limit=50`, { credentials: 'include' })
        ]);
        if (sum.status === 401 || logs.status === 401) { window.location.href = 'login.html'; return; }
        if (sum.status === 403 || logs.status === 403) { stop(); note('هذه اللوحة متاحة لمديري النظام فقط.'); return; }
        const s = (await sum.json().catch(() => ({}))).data;
        const l = (await logs.json().catch(() => ({}))).data;
        if (s) {
            setText('statBlocked', s.failedLogins24h);
            setText('statThreats', s.warnings24h);
            setText('statDevices', s.openTickets);
        }
        if (Array.isArray(l)) {
            if (l.length === 0) note('لا توجد أحداث مسجلة بعد.');
            else document.getElementById('logContainer').replaceChildren(...l.map(logEntry));
        }
    } catch (_) { note('تعذر الاتصال بالسيرفر.'); }
}

let timer = null;
function start() { if (!timer) timer = setInterval(refresh, REFRESH_MS); }
function stop() { clearInterval(timer); timer = null; }
document.addEventListener('visibilitychange', () => { if (document.hidden) stop(); else { refresh(); start(); } });

refresh();
start();
