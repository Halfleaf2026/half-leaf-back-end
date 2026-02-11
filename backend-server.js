// =============================================
// BACKEND API - Node.js + Express + MongoDB
// =============================================

const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const multer = require('multer');
const path = require('path');

const app = express();

// Middleware
app.use(cors());
app.use(express.json());
app.use('/uploads', express.static('uploads'));

// JWT Secret (In production, use environment variable)
const JWT_SECRET = 'your-secret-key-change-in-production';

// =============================================
// DATABASE SCHEMAS
// =============================================

// User Schema
const userSchema = new mongoose.Schema({
  phone: { type: String, required: true, unique: true },
  name: { type: String, required: true },
  email: { type: String },
  role: { type: String, enum: ['customer', 'shop', 'admin'], default: 'customer' },
  address: { type: String },
  location: {
    lat: Number,
    lng: Number,
    area: String
  },
  createdAt: { type: Date, default: Date.now }
});

// Shop Schema
const shopSchema = new mongoose.Schema({
  ownerId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  name: { type: String, required: true },
  description: { type: String },
  category: { type: String }, // fruits, vegetables, grocery, etc.
  address: { type: String, required: true },
  location: {
    lat: { type: Number, required: true },
    lng: { type: Number, required: true },
    area: { type: String, required: true }
  },
  phone: { type: String, required: true },
  email: { type: String },
  logo: { type: String },
  rating: { type: Number, default: 0 },
  totalOrders: { type: Number, default: 0 },
  isOpen: { type: Boolean, default: true },
  openingHours: {
    monday: { open: String, close: String },
    tuesday: { open: String, close: String },
    wednesday: { open: String, close: String },
    thursday: { open: String, close: String },
    friday: { open: String, close: String },
    saturday: { open: String, close: String },
    sunday: { open: String, close: String }
  },
  subscriptionStatus: { type: String, enum: ['active', 'inactive', 'trial'], default: 'trial' },
  subscriptionEndDate: { type: Date },
  createdAt: { type: Date, default: Date.now }
});

// Product Schema
const productSchema = new mongoose.Schema({
  shopId: { type: mongoose.Schema.Types.ObjectId, ref: 'Shop', required: true },
  name: { type: String, required: true },
  nameKannada: { type: String },
  description: { type: String },
  category: { type: String, required: true },
  price: { type: Number, required: true },
  unit: { type: String, required: true }, // kg, litre, packet, piece, etc.
  stock: { type: Number, default: 0 },
  image: { type: String },
  isAvailable: { type: Boolean, default: true },
  createdAt: { type: Date, default: Date.now },
  updatedAt: { type: Date, default: Date.now }
});

// Order Schema
const orderSchema = new mongoose.Schema({
  customerId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  shopId: { type: mongoose.Schema.Types.ObjectId, ref: 'Shop', required: true },
  items: [{
    productId: { type: mongoose.Schema.Types.ObjectId, ref: 'Product' },
    name: String,
    price: Number,
    quantity: Number,
    unit: String
  }],
  totalAmount: { type: Number, required: true },
  deliveryAddress: { type: String, required: true },
  customerPhone: { type: String, required: true },
  customerName: { type: String, required: true },
  status: { 
    type: String, 
    enum: ['pending', 'accepted', 'preparing', 'out_for_delivery', 'delivered', 'rejected', 'cancelled'],
    default: 'pending'
  },
  paymentMethod: { type: String, enum: ['cod', 'upi', 'online'], default: 'cod' },
  paymentStatus: { type: String, enum: ['pending', 'paid'], default: 'pending' },
  deliveryBoyName: { type: String },
  deliveryBoyPhone: { type: String },
  notes: { type: String },
  createdAt: { type: Date, default: Date.now },
  updatedAt: { type: Date, default: Date.now }
});

// OTP Schema (for authentication)
const otpSchema = new mongoose.Schema({
  phone: { type: String, required: true },
  otp: { type: String, required: true },
  expiresAt: { type: Date, required: true },
  createdAt: { type: Date, default: Date.now }
});

// Models
const User = mongoose.model('User', userSchema);
const Shop = mongoose.model('Shop', shopSchema);
const Product = mongoose.model('Product', productSchema);
const Order = mongoose.model('Order', orderSchema);
const OTP = mongoose.model('OTP', otpSchema);

// =============================================
// FILE UPLOAD CONFIGURATION
// =============================================

const storage = multer.diskStorage({
  destination: function (req, file, cb) {
    cb(null, 'uploads/');
  },
  filename: function (req, file, cb) {
    cb(null, Date.now() + path.extname(file.originalname));
  }
});

const upload = multer({ 
  storage: storage,
  limits: { fileSize: 5 * 1024 * 1024 }, // 5MB limit
  fileFilter: function (req, file, cb) {
    const allowedTypes = /jpeg|jpg|png|webp/;
    const extname = allowedTypes.test(path.extname(file.originalname).toLowerCase());
    const mimetype = allowedTypes.test(file.mimetype);
    
    if (mimetype && extname) {
      return cb(null, true);
    } else {
      cb('Error: Images only!');
    }
  }
});

// =============================================
// AUTHENTICATION MIDDLEWARE
// =============================================

const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ error: 'Access denied. No token provided.' });
  }

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) {
      return res.status(403).json({ error: 'Invalid token' });
    }
    req.user = user;
    next();
  });
};

// Role-based middleware
const requireRole = (roles) => {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) {
      return res.status(403).json({ error: 'Access denied' });
    }
    next();
  };
};

// =============================================
// HELPER FUNCTIONS
// =============================================

// Generate OTP
function generateOTP() {
  return Math.floor(1000 + Math.random() * 9000).toString();
}

// Send SMS (Mock function - integrate with SMS provider)
async function sendSMS(phone, message) {
  console.log(`Sending SMS to ${phone}: ${message}`);
  // In production, integrate with SMS provider like Twilio, MSG91, Fast2SMS
  // Example with MSG91:
  // const axios = require('axios');
  // await axios.get(`https://api.msg91.com/api/v5/otp?authkey=YOUR_KEY&mobile=${phone}&otp=${otp}`);
  return true;
}

// =============================================
// AUTHENTICATION ROUTES
// =============================================

// Send OTP
app.post('/api/auth/send-otp', async (req, res) => {
  try {
    const { phone } = req.body;

    if (!phone || phone.length !== 10) {
      return res.status(400).json({ error: 'Invalid phone number' });
    }

    // Generate OTP
    const otp = generateOTP();
    const expiresAt = new Date(Date.now() + 10 * 60 * 1000); // 10 minutes

    // Delete old OTPs for this phone
    await OTP.deleteMany({ phone });

    // Save new OTP
    await OTP.create({ phone, otp, expiresAt });

    // Send SMS
    await sendSMS(phone, `Your OTP for Local Shop is: ${otp}. Valid for 10 minutes.`);

    res.json({ success: true, message: 'OTP sent successfully' });
  } catch (error) {
    console.error('Send OTP error:', error);
    res.status(500).json({ error: 'Failed to send OTP' });
  }
});

// Verify OTP and Login
app.post('/api/auth/verify-otp', async (req, res) => {
  try {
    const { phone, otp, role = 'customer', name } = req.body;

    // Find OTP
    const otpRecord = await OTP.findOne({ phone, otp });

    if (!otpRecord) {
      return res.status(400).json({ error: 'Invalid OTP' });
    }

    if (new Date() > otpRecord.expiresAt) {
      return res.status(400).json({ error: 'OTP expired' });
    }

    // Delete used OTP
    await OTP.deleteOne({ _id: otpRecord._id });

    // Find or create user
    let user = await User.findOne({ phone });

    if (!user) {
      user = await User.create({
        phone,
        name: name || 'User',
        role
      });
    }

    // Generate JWT token
    const token = jwt.sign(
      { userId: user._id, phone: user.phone, role: user.role },
      JWT_SECRET,
      { expiresIn: '30d' }
    );

    res.json({
      success: true,
      token,
      user: {
        id: user._id,
        phone: user.phone,
        name: user.name,
        role: user.role
      }
    });
  } catch (error) {
    console.error('Verify OTP error:', error);
    res.status(500).json({ error: 'Failed to verify OTP' });
  }
});

// =============================================
// USER ROUTES
// =============================================

// Get user profile
app.get('/api/user/profile', authenticateToken, async (req, res) => {
  try {
    const user = await User.findById(req.user.userId).select('-__v');
    res.json({ success: true, user });
  } catch (error) {
    console.error('Get profile error:', error);
    res.status(500).json({ error: 'Failed to get profile' });
  }
});

// Update user profile
app.put('/api/user/profile', authenticateToken, async (req, res) => {
  try {
    const { name, email, address, location } = req.body;
    
    const user = await User.findByIdAndUpdate(
      req.user.userId,
      { name, email, address, location, updatedAt: Date.now() },
      { new: true }
    ).select('-__v');

    res.json({ success: true, user });
  } catch (error) {
    console.error('Update profile error:', error);
    res.status(500).json({ error: 'Failed to update profile' });
  }
});

// =============================================
// SHOP ROUTES
// =============================================

// Get all shops (with optional location filter)
app.get('/api/shops', async (req, res) => {
  try {
    const { lat, lng, radius = 5 } = req.query; // radius in km

    let shops = await Shop.find({ subscriptionStatus: 'active' })
      .populate('ownerId', 'name phone')
      .select('-__v');

    // Filter by location if provided
    if (lat && lng) {
      shops = shops.filter(shop => {
        const distance = calculateDistance(
          parseFloat(lat),
          parseFloat(lng),
          shop.location.lat,
          shop.location.lng
        );
        return distance <= parseFloat(radius);
      });
    }

    res.json({ success: true, shops });
  } catch (error) {
    console.error('Get shops error:', error);
    res.status(500).json({ error: 'Failed to get shops' });
  }
});

// Get shop by ID
app.get('/api/shops/:id', async (req, res) => {
  try {
    const shop = await Shop.findById(req.params.id)
      .populate('ownerId', 'name phone email')
      .select('-__v');

    if (!shop) {
      return res.status(404).json({ error: 'Shop not found' });
    }

    res.json({ success: true, shop });
  } catch (error) {
    console.error('Get shop error:', error);
    res.status(500).json({ error: 'Failed to get shop' });
  }
});

// Create shop (shop owner only)
app.post('/api/shops', authenticateToken, requireRole(['shop', 'admin']), async (req, res) => {
  try {
    const shopData = {
      ...req.body,
      ownerId: req.user.userId
    };

    const shop = await Shop.create(shopData);
    res.status(201).json({ success: true, shop });
  } catch (error) {
    console.error('Create shop error:', error);
    res.status(500).json({ error: 'Failed to create shop' });
  }
});

// Update shop
app.put('/api/shops/:id', authenticateToken, requireRole(['shop', 'admin']), async (req, res) => {
  try {
    const shop = await Shop.findById(req.params.id);

    if (!shop) {
      return res.status(404).json({ error: 'Shop not found' });
    }

    // Check ownership (unless admin)
    if (req.user.role !== 'admin' && shop.ownerId.toString() !== req.user.userId) {
      return res.status(403).json({ error: 'Not authorized' });
    }

    const updatedShop = await Shop.findByIdAndUpdate(
      req.params.id,
      req.body,
      { new: true }
    );

    res.json({ success: true, shop: updatedShop });
  } catch (error) {
    console.error('Update shop error:', error);
    res.status(500).json({ error: 'Failed to update shop' });
  }
});

// =============================================
// PRODUCT ROUTES
// =============================================

// Get products by shop
app.get('/api/products/shop/:shopId', async (req, res) => {
  try {
    const { category, search } = req.query;
    
    let query = { shopId: req.params.shopId, isAvailable: true };
    
    if (category) {
      query.category = category;
    }
    
    if (search) {
      query.$or = [
        { name: { $regex: search, $options: 'i' } },
        { nameKannada: { $regex: search, $options: 'i' } }
      ];
    }

    const products = await Product.find(query).select('-__v');
    res.json({ success: true, products });
  } catch (error) {
    console.error('Get products error:', error);
    res.status(500).json({ error: 'Failed to get products' });
  }
});

// Add product
app.post('/api/products', authenticateToken, requireRole(['shop', 'admin']), upload.single('image'), async (req, res) => {
  try {
    const productData = {
      ...req.body,
      image: req.file ? `/uploads/${req.file.filename}` : null
    };

    const product = await Product.create(productData);
    res.status(201).json({ success: true, product });
  } catch (error) {
    console.error('Add product error:', error);
    res.status(500).json({ error: 'Failed to add product' });
  }
});

// Update product
app.put('/api/products/:id', authenticateToken, requireRole(['shop', 'admin']), upload.single('image'), async (req, res) => {
  try {
    const updateData = {
      ...req.body,
      updatedAt: Date.now()
    };

    if (req.file) {
      updateData.image = `/uploads/${req.file.filename}`;
    }

    const product = await Product.findByIdAndUpdate(
      req.params.id,
      updateData,
      { new: true }
    );

    res.json({ success: true, product });
  } catch (error) {
    console.error('Update product error:', error);
    res.status(500).json({ error: 'Failed to update product' });
  }
});

// Delete product
app.delete('/api/products/:id', authenticateToken, requireRole(['shop', 'admin']), async (req, res) => {
  try {
    await Product.findByIdAndDelete(req.params.id);
    res.json({ success: true, message: 'Product deleted' });
  } catch (error) {
    console.error('Delete product error:', error);
    res.status(500).json({ error: 'Failed to delete product' });
  }
});

// =============================================
// ORDER ROUTES
// =============================================

// Create order
app.post('/api/orders', authenticateToken, async (req, res) => {
  try {
    const orderData = {
      ...req.body,
      customerId: req.user.userId
    };

    const order = await Order.create(orderData);

    // Update shop's total orders
    await Shop.findByIdAndUpdate(orderData.shopId, {
      $inc: { totalOrders: 1 }
    });

    // Send notification to shop owner (implement push notification or SMS)
    // sendOrderNotification(order);

    res.status(201).json({ success: true, order });
  } catch (error) {
    console.error('Create order error:', error);
    res.status(500).json({ error: 'Failed to create order' });
  }
});

// Get customer orders
app.get('/api/orders/customer', authenticateToken, async (req, res) => {
  try {
    const orders = await Order.find({ customerId: req.user.userId })
      .populate('shopId', 'name address phone')
      .sort({ createdAt: -1 })
      .select('-__v');

    res.json({ success: true, orders });
  } catch (error) {
    console.error('Get customer orders error:', error);
    res.status(500).json({ error: 'Failed to get orders' });
  }
});

// Get shop orders
app.get('/api/orders/shop/:shopId', authenticateToken, requireRole(['shop', 'admin']), async (req, res) => {
  try {
    const { status } = req.query;
    
    let query = { shopId: req.params.shopId };
    if (status) {
      query.status = status;
    }

    const orders = await Order.find(query)
      .populate('customerId', 'name phone')
      .sort({ createdAt: -1 })
      .select('-__v');

    res.json({ success: true, orders });
  } catch (error) {
    console.error('Get shop orders error:', error);
    res.status(500).json({ error: 'Failed to get orders' });
  }
});

// Update order status
app.put('/api/orders/:id/status', authenticateToken, async (req, res) => {
  try {
    const { status } = req.body;

    const order = await Order.findByIdAndUpdate(
      req.params.id,
      { status, updatedAt: Date.now() },
      { new: true }
    );

    // Send notification to customer
    // sendOrderStatusUpdate(order);

    res.json({ success: true, order });
  } catch (error) {
    console.error('Update order status error:', error);
    res.status(500).json({ error: 'Failed to update order' });
  }
});

// =============================================
// ANALYTICS ROUTES
// =============================================

// Shop analytics
app.get('/api/analytics/shop/:shopId', authenticateToken, requireRole(['shop', 'admin']), async (req, res) => {
  try {
    const { startDate, endDate } = req.query;
    
    const dateFilter = {};
    if (startDate) dateFilter.$gte = new Date(startDate);
    if (endDate) dateFilter.$lte = new Date(endDate);

    const totalOrders = await Order.countDocuments({
      shopId: req.params.shopId,
      ...(Object.keys(dateFilter).length && { createdAt: dateFilter })
    });

    const revenue = await Order.aggregate([
      {
        $match: {
          shopId: mongoose.Types.ObjectId(req.params.shopId),
          status: 'delivered',
          ...(Object.keys(dateFilter).length && { createdAt: dateFilter })
        }
      },
      {
        $group: {
          _id: null,
          total: { $sum: '$totalAmount' }
        }
      }
    ]);

    const totalRevenue = revenue.length > 0 ? revenue[0].total : 0;

    res.json({
      success: true,
      analytics: {
        totalOrders,
        totalRevenue,
        averageOrderValue: totalOrders > 0 ? totalRevenue / totalOrders : 0
      }
    });
  } catch (error) {
    console.error('Get analytics error:', error);
    res.status(500).json({ error: 'Failed to get analytics' });
  }
});

// =============================================
// UTILITY FUNCTIONS
// =============================================

// Calculate distance between two coordinates (Haversine formula)
function calculateDistance(lat1, lon1, lat2, lon2) {
  const R = 6371; // Radius of Earth in km
  const dLat = (lat2 - lat1) * Math.PI / 180;
  const dLon = (lon2 - lon1) * Math.PI / 180;
  const a = 
    Math.sin(dLat/2) * Math.sin(dLat/2) +
    Math.cos(lat1 * Math.PI / 180) * Math.cos(lat2 * Math.PI / 180) *
    Math.sin(dLon/2) * Math.sin(dLon/2);
  const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1-a));
  return R * c;
}

// =============================================
// DATABASE CONNECTION & SERVER START
// =============================================

const PORT = process.env.PORT || 5000;
const MONGODB_URI = process.env.MONGODB_URI || 'mongodb://localhost:27017/local-shop';

mongoose.connect(MONGODB_URI, {
  useNewUrlParser: true,
  useUnifiedTopology: true
})
.then(() => {
  console.log('Connected to MongoDB');
  app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
  });
})
.catch(err => {
  console.error('MongoDB connection error:', err);
});

module.exports = app;