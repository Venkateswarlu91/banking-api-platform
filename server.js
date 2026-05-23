const mongoose = require('mongoose');
const express = require('express');
const app = express();
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');
require("dotenv").config();

app.use(express.json());

mongoose.connect('mongodb://localhost/bankingApiManagement')
  .then(() => console.log("MongoDB Connected"))
  .catch((err) => console.log(err));


// ─── SCHEMAS ────────────────────────────────────────────────────────────────

const userSchema = new mongoose.Schema({
  name:         { type: String, required: true },
  username:     { type: String, required: true, unique: true },
  password:     { type: String, required: true },
  dateofbirth:  Date,
  mobilenumber: String,
  balance:      { type: Number, default: 1000 }
});
const User = mongoose.model("User", userSchema);


const transactionSchema = new mongoose.Schema({
  sender:     { type: String, required: true },
  receiver:   { type: String, required: true },
  amount:     { type: Number, required: true },
  status:     { type: String, enum: ['completed', 'flagged', 'blocked'], default: 'completed' },
  suspicious: { type: Boolean, default: false },
  reason:     { type: String, default: '' }       // reason if flagged/blocked
}, { timestamps: true });                          // adds createdAt + updatedAt
const Transaction = mongoose.model("Transaction", transactionSchema);


// ─── AUTH MIDDLEWARE ─────────────────────────────────────────────────────────

const authMiddleware = (req, res, next) => {
  try {
    const authHeader = req.header("Authorization");
    if (!authHeader) return res.status(401).json({ message: "No token provided" });

    // Support both raw token and "Bearer <token>"
    const token = authHeader.startsWith("Bearer ")
      ? authHeader.slice(7)
      : authHeader;

    const verified = jwt.verify(token, process.env.JWT_SECRET);
    req.user = verified;
    next();
  } catch (err) {
    return res.status(401).json({ message: "Invalid or expired token" });
  }
};


// ─── SUSPICIOUS ACTIVITY DETECTION ──────────────────────────────────────────

const LARGE_TRANSFER_THRESHOLD = 10000;
const RAPID_TRANSFER_LIMIT     = 5;     // more than 5 transactions
const RAPID_TRANSFER_WINDOW_MS = 60000; // within 60 seconds = suspicious

async function detectSuspiciousActivity(senderUsername, amount) {
  // Rule 1: Large transfer
  if (amount >= LARGE_TRANSFER_THRESHOLD) {
    return { suspicious: true, reason: `Large transfer: $${amount}` };
  }

  // Rule 2: Rapid successive transfers within the time window
  const windowStart = new Date(Date.now() - RAPID_TRANSFER_WINDOW_MS);
  const recentCount = await Transaction.countDocuments({
    sender:    senderUsername,
    createdAt: { $gte: windowStart }
  });

  if (recentCount >= RAPID_TRANSFER_LIMIT) {
    return {
      suspicious: true,
      reason: `Rapid transfers: ${recentCount + 1} transactions in 60 seconds`
    };
  }

  return { suspicious: false, reason: '' };
}


// ─── REGISTER ────────────────────────────────────────────────────────────────

app.post('/register', async (req, res) => {
  try {
    const { name, username, password, dateofbirth, mobilenumber } = req.body;

    // Input validation
    if (!name || !username || !password) {
      return res.status(400).json({ message: "Name, username, and password are required" });
    }
    if (password.length < 6) {
      return res.status(400).json({ message: "Password must be at least 6 characters" });
    }

    // Duplicate username check
    const existing = await User.findOne({ username });
    if (existing) {
      return res.status(409).json({ message: "Username already taken" });
    }

    // Hash password
    const hashedPassword = await bcrypt.hash(password, 10);

    const newUser = new User({ name, username, password: hashedPassword, dateofbirth, mobilenumber });
    await newUser.save();

    res.status(201).json({ message: "User registered successfully" });
  } catch (err) {
    res.status(500).json({ message: "Registration failed", error: err.message });
  }
});


// ─── LOGIN ───────────────────────────────────────────────────────────────────

app.post("/login", async (req, res) => {
  try {
    const { username, password } = req.body;
    if (!username || !password) {
      return res.status(400).json({ message: "Username and password are required" });
    }

    const user = await User.findOne({ username });
    if (!user) {
      return res.status(401).json({ message: "Invalid credentials" });
    }

    // Compare hashed password
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) {
      return res.status(401).json({ message: "Invalid credentials" });
    }

    // Token expires in 1 hour
    const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET, { expiresIn: '1h' });

    res.json({ token });
  } catch (err) {
    res.status(500).json({ message: "Login failed", error: err.message });
  }
});


// ─── PROFILES (protected, no password exposed) ───────────────────────────────

app.get("/profiles", authMiddleware, async (req, res) => {
  try {
    const users = await User.find().select('-password');   // exclude password
    res.json(users);
  } catch (err) {
    res.status(500).json({ message: "Could not fetch profiles" });
  }
});


// ─── SEND MONEY ──────────────────────────────────────────────────────────────

app.post("/send", authMiddleware, async (req, res) => {
  try {
    const { receiver, amount } = req.body;

    // Validate amount
    if (!amount || amount <= 0) {
      return res.status(400).json({ message: "Amount must be greater than zero" });
    }

    const senderUser = await User.findById(req.user.id);
    if (!senderUser) {
      return res.status(404).json({ message: "Sender not found" });
    }

    // Prevent self-transfer
    if (senderUser.username === receiver) {
      return res.status(400).json({ message: "Cannot send money to yourself" });
    }

    const receiverUser = await User.findOne({ username: receiver });
    if (!receiverUser) {
      return res.status(404).json({ message: "Receiver not found" });
    }

    // Balance check
    if (senderUser.balance < amount) {
      return res.status(400).json({ message: "Insufficient balance" });
    }

    // Suspicious activity check
    const { suspicious, reason } = await detectSuspiciousActivity(senderUser.username, amount);

    if (suspicious) {
      await Transaction.create({
        sender:     senderUser.username,
        receiver,
        amount,
        status:     'blocked',
        suspicious: true,
        reason
      });

      return res.status(403).json({
        message: "Transaction blocked due to suspicious activity",
        reason
      });
    }

    // Atomic balance update using $inc (no replica set needed)
    await User.findByIdAndUpdate(senderUser._id,   { $inc: { balance: -amount } });
    await User.findByIdAndUpdate(receiverUser._id, { $inc: { balance: +amount } });

    // Save transaction record
    await Transaction.create({
      sender:     senderUser.username,
      receiver,
      amount,
      status:     'completed',
      suspicious: false
    });

    res.json({
      message:    "Money sent successfully",
      newBalance: senderUser.balance - amount
    });

  } catch (err) {
    res.status(500).json({ message: "Transaction failed", error: err.message });
  }
});


// ─── TRANSACTION HISTORY (with pagination) ───────────────────────────────────

app.get("/history", authMiddleware, async (req, res) => {
  try {
    const currentUser = await User.findById(req.user.id);
    if (!currentUser) return res.status(404).json({ message: "User not found" });

    const page  = parseInt(req.query.page)  || 1;
    const limit = parseInt(req.query.limit) || 10;
    const skip  = (page - 1) * limit;

    const transactions = await Transaction.find({
      $or: [
        { sender:   currentUser.username },
        { receiver: currentUser.username }
      ]
    })
    .sort({ createdAt: -1 })   // newest first
    .skip(skip)
    .limit(limit);

    const total = await Transaction.countDocuments({
      $or: [
        { sender:   currentUser.username },
        { receiver: currentUser.username }
      ]
    });

    res.json({
      message: "Transaction history",
      page,
      totalPages: Math.ceil(total / limit),
      total,
      transactions
    });
  } catch (err) {
    res.status(500).json({ message: "Error fetching history" });
  }
});


app.listen(5000, () => {
  console.log("Server running on http://localhost:5000");
});