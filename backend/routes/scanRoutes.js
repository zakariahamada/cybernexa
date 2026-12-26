const router = require('express').Router();
const controller = require('../controllers/scanController');
const { protect } = require('../middleware/authMiddleware');
router.use(protect);
router.post('/url', controller.scanUrl);
router.post('/file', controller.scanFile);
router.post('/ssl', controller.scanSsl);
router.get('/history', controller.getHistory);
module.exports = router;
