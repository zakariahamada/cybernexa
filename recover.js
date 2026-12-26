const msg = document.getElementById('msg');
async function send(path, body) {
  try {
    const r = await fetch(window.CYBERNEXA_API_BASE + '/auth/' + path, { method: 'POST', credentials: 'include',
      headers: window.cnHeaders({ 'Content-Type': 'application/json' }), body: JSON.stringify(body) });
    msg.textContent = (await r.json()).message;
  } catch (_) { msg.textContent = 'تعذر الاتصال بالخادم'; }
}
const [kind, token] = location.hash.slice(1).split('=');
const forgot = document.getElementById('forgot'), reset = document.getElementById('reset');
if (forgot) forgot.onsubmit = e => { e.preventDefault(); send('forgot', { email: document.getElementById('email').value }); };
if (reset && kind === 'reset') {
  reset.hidden = false;
  reset.onsubmit = e => { e.preventDefault(); send('reset', { token, password: document.getElementById('password').value }); };
}
if (reset && kind === 'verify') send('verify', { token });
