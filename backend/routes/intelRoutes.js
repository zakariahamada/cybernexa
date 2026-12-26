const router = require('express').Router();
const controller = require('../controllers/intelController');
const { protect, restrictTo } = require('../middleware/authMiddleware');
router.get('/', protect, controller.getFeed);
router.post('/sync', protect, restrictTo('admin'), controller.sync);
module.exports = router;
