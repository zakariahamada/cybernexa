'use strict';
// إرسال البريد عبر Brevo. من غير المفاتيح دي الخاصية بتبقى متوقفة.
const enabled = () => Boolean(process.env.BREVO_API_KEY && process.env.MAIL_FROM && process.env.APP_URL);
async function sendLink(to, subject, page, fragment) {
  const link = `${process.env.APP_URL.replace(/\/$/, '')}/${page}#${fragment}`;
  const r = await fetch('https://api.brevo.com/v3/smtp/email', {
    method: 'POST', signal: AbortSignal.timeout(10000),
    headers: { 'api-key': process.env.BREVO_API_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify({ sender: { email: process.env.MAIL_FROM, name: 'CYBERNEXA' }, to: [{ email: to }], subject,
      textContent: `${subject}\n\n${link}\n\nلو مش أنت اللي طلبت، تجاهل الرسالة.` })
  });
  if (!r.ok) throw new Error(`Mail error ${r.status}`);
}
module.exports = { enabled, sendLink };
