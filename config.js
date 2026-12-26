// إعداد عنوان الـ API في مكان واحد. عند تغيير الاستضافة عدّل السطر ده فقط.
window.CYBERNEXA_API_BASE = '/api';
// هيدر حماية CSRF مطلوب في كل طلب POST/PUT/DELETE (السيرفر بيرفض الطلب من غيره)
window.cnHeaders = (extra) => Object.assign({ 'X-Requested-With': 'cybernexa' }, extra || {});
