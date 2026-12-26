const dotenv = require('dotenv');
dotenv.config();
const connectDB = require('./config/db');
const { createApp } = require('./app');

const PORT = process.env.PORT || 5000;

function scheduleIntelSync() {
  if (process.env.INTEL_SYNC === 'off') return;
  const ThreatIntel = require('./models/ThreatIntel');
  const { syncIntel } = require('./lib/intelSync');
  const run = () => syncIntel(ThreatIntel).then(r => console.log('Threat intel sync:', JSON.stringify(r))).catch(e => console.warn('Threat intel sync failed:', e.message));
  run();
  setInterval(run, 6 * 60 * 60 * 1000).unref();
}

async function startServer() {
  try {
    if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) throw new Error('JWT_SECRET لازم يكون 32 حرف على الأقل');
    await connectDB();
    createApp().listen(PORT, () => console.log(`Server running on port ${PORT}`));
    scheduleIntelSync();
  } catch (error) {
    console.error('❌ فشل التشغيل:', error.message);
    process.exit(1);
  }
}
startServer();
