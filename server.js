require('dotenv').config();
const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const path = require('path');
const Razorpay = require('razorpay');
const nodemailer = require('nodemailer');

const app = express();
app.use(cors());
app.use(express.json());
app.use(express.static(__dirname));

const PORT = process.env.PORT || 3000;

// In-memory OTP store (use Redis/MongoDB in multi-instance production)
const otpStore = new Map();
const OTP_TTL_MS = 5 * 60 * 1000;

const razorpay = process.env.RAZORPAY_KEY_ID && process.env.RAZORPAY_KEY_SECRET
    ? new Razorpay({
        key_id: process.env.RAZORPAY_KEY_ID,
        key_secret: process.env.RAZORPAY_KEY_SECRET
    })
    : null;

const mailTransporter = process.env.SMTP_USER && process.env.SMTP_PASS
    ? nodemailer.createTransport({
        host: process.env.SMTP_HOST || 'smtp.gmail.com',
        port: Number(process.env.SMTP_PORT || 587),
        secure: false,
        auth: {
            user: process.env.SMTP_USER,
            pass: process.env.SMTP_PASS
        }
    })
    : null;

// Expose public Razorpay Key ID to frontend
app.get('/api/config', (req, res) => {
    res.json({
        razorpayKeyId: process.env.RAZORPAY_KEY_ID || ''
    });
});

// 1. Live OTP Generation & Delivery (Email or SMS)
app.post('/api/send-otp', async (req, res) => {
    try {
        const identifier = String(req.body.identifier || '').trim();
        if (!identifier) {
            return res.status(400).json({ ok: false, error: 'Phone number or email is required.' });
        }

        const otp = String(crypto.randomInt(100000, 1000000));
        const otpHash = crypto.createHash('sha256').update(otp).digest('hex');
        otpStore.set(identifier, { otpHash, expiresAt: Date.now() + OTP_TTL_MS, attempts: 0 });

        const isEmail = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(identifier);
        const isIndianMobile = /^[6-9]\d{9}$/.test(identifier.replace(/^\+91/, ''));

        if (isEmail) {
            if (!mailTransporter) {
                return res.status(500).json({ ok: false, error: 'Email SMTP is not configured on the server.' });
            }
            await mailTransporter.sendMail({
                from: `"Rajalakshmi Pickles" <${process.env.SMTP_USER}>`,
                to: identifier,
                subject: 'Your Rajalakshmi Pickles Login OTP',
                text: `Your verification OTP is ${otp}. It is valid for 5 minutes.`,
                html: `<p>Your <strong>Rajalakshmi Pickles</strong> verification OTP is:</p><h2 style="letter-spacing:4px;color:#2b4927;">${otp}</h2><p>Valid for 5 minutes. Do not share this code with anyone.</p>`
            });
            return res.json({ ok: true, channel: 'email' });
        }

        if (isIndianMobile) {
            const mobile10 = identifier.replace(/^\+91/, '');
            if (!process.env.FAST2SMS_API_KEY) {
                return res.status(500).json({ ok: false, error: 'SMS gateway (FAST2SMS_API_KEY) is not configured on the server.' });
            }
            const smsRes = await fetch('https://www.fast2sms.com/dev/bulkV2', {
                method: 'POST',
                headers: {
                    'authorization': process.env.FAST2SMS_API_KEY,
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({
                    route: 'otp',
                    variables_values: otp,
                    numbers: mobile10
                })
            });
            const smsData = await smsRes.json();
            if (!smsRes.ok || smsData.return === false) {
                return res.status(502).json({ ok: false, error: smsData.message || 'Failed to send SMS OTP.' });
            }
            return res.json({ ok: true, channel: 'sms' });
        }

        return res.status(400).json({ ok: false, error: 'Enter a valid 10-digit Indian mobile number or email address.' });
    } catch (err) {
        console.error('send-otp error:', err);
        res.status(500).json({ ok: false, error: 'Failed to send OTP.' });
    }
});

// 2. Live OTP Verification
app.post('/api/verify-otp', (req, res) => {
    const identifier = String(req.body.identifier || '').trim();
    const otp = String(req.body.otp || '').trim();
    const record = otpStore.get(identifier);

    if (!record) {
        return res.status(400).json({ ok: false, error: 'No active OTP found. Please request a new OTP.' });
    }
    if (Date.now() > record.expiresAt) {
        otpStore.delete(identifier);
        return res.status(400).json({ ok: false, error: 'OTP has expired. Please request a new one.' });
    }
    if (record.attempts >= 5) {
        otpStore.delete(identifier);
        return res.status(429).json({ ok: false, error: 'Too many failed attempts. Request a new OTP.' });
    }

    const enteredHash = crypto.createHash('sha256').update(otp).digest('hex');
    if (enteredHash !== record.otpHash) {
        record.attempts += 1;
        return res.status(400).json({ ok: false, error: 'Incorrect OTP. Please try again.' });
    }

    otpStore.delete(identifier);
    res.json({ ok: true, verified: true });
});

// 3. Create Official Razorpay Order
app.post('/api/create-razorpay-order', async (req, res) => {
    try {
        if (!razorpay) {
            return res.status(500).json({ ok: false, error: 'Razorpay keys are not configured on the server.' });
        }
        const amountRupees = Number(req.body.amount);
        if (!amountRupees || amountRupees <= 0) {
            return res.status(400).json({ ok: false, error: 'Invalid order amount.' });
        }
        const order = await razorpay.orders.create({
            amount: Math.round(amountRupees * 100),
            currency: 'INR',
            receipt: 'rcpt_' + Date.now()
        });
        res.json({ ok: true, order, keyId: process.env.RAZORPAY_KEY_ID });
    } catch (err) {
        console.error('create-razorpay-order error:', err);
        res.status(500).json({ ok: false, error: 'Could not initialize Razorpay order.' });
    }
});

// 4. Verify Razorpay Transaction Signature (HMAC-SHA256)
app.post('/api/verify-razorpay-payment', (req, res) => {
    try {
        const { razorpay_order_id, razorpay_payment_id, razorpay_signature } = req.body;
        if (!razorpay_order_id || !razorpay_payment_id || !razorpay_signature) {
            return res.status(400).json({ ok: false, error: 'Missing Razorpay transaction fields.' });
        }
        if (!process.env.RAZORPAY_KEY_SECRET) {
            return res.status(500).json({ ok: false, error: 'RAZORPAY_KEY_SECRET not configured.' });
        }

        const expectedSignature = crypto
            .createHmac('sha256', process.env.RAZORPAY_KEY_SECRET)
            .update(`${razorpay_order_id}|${razorpay_payment_id}`)
            .digest('hex');

        const isValid = expectedSignature === razorpay_signature;
        if (!isValid) {
            return res.status(400).json({ ok: false, verified: false, error: 'Invalid Razorpay signature.' });
        }
        res.json({ ok: true, verified: true, paymentId: razorpay_payment_id });
    } catch (err) {
        console.error('verify-razorpay-payment error:', err);
        res.status(500).json({ ok: false, error: 'Payment verification failed.' });
    }
});

app.get('*', (req, res) => {
    res.sendFile(path.join(__dirname, 'rajalakhshmipickles.html'));
});

if (require.main === module) {
    app.listen(PORT, () => {
        console.log(`Rajalakshmi Pickles server running on http://localhost:${PORT}`);
    });
}

module.exports = app;
