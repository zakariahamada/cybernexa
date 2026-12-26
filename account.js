document.getElementById('deleteAccount').onclick = () => { document.getElementById('deleteForm').hidden = false; };
document.getElementById('deleteForm').onsubmit = async (e) => {
  e.preventDefault();
  const msg = document.getElementById('deleteMsg');
  try {
    const r = await fetch(window.CYBERNEXA_API_BASE + '/auth/me', { method: 'DELETE', credentials: 'include',
      headers: window.cnHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ password: document.getElementById('deletePass').value }) });
    if (r.ok) { location.href = 'index.html'; return; }
    msg.textContent = (await r.json()).message;
  } catch (_) { msg.textContent = 'تعذر الاتصال بالخادم'; }
};
document.getElementById('verifyEmail').onclick = async () => {
  const out = document.getElementById('verifyMsg');
  try {
    const r = await fetch(window.CYBERNEXA_API_BASE + '/auth/send-verification', { method: 'POST', credentials: 'include', headers: window.cnHeaders() });
    out.textContent = (await r.json()).message;
  } catch (_) { out.textContent = 'تعذر الاتصال بالخادم'; }
};
