const express = require('express');
const cors = require('cors');
const dotenv = require('dotenv');
const mysql = require('mysql2');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const path = require('path');
const fs = require('fs');

// Load env
dotenv.config();

const app = express();
const PORT = process.env.PORT || 5000;

app.use(cors({
    origin: '*',
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization']
}));
app.use(express.json());

// ✅ Serve static files (HTML, CSS, JS)
app.use(express.static(path.join(__dirname)));

// ✅ Admin page on root route
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'admin.html'));
});

// ✅ Admin page on /admin route
app.get('/admin', (req, res) => {
    res.sendFile(path.join(__dirname, 'admin.html'));
});

// ✅ Student page on /student route
app.get('/student', (req, res) => {
    res.sendFile(path.join(__dirname, 'student.html'));
});
// Create uploads folder
const uploadDir = './uploads';
if (!fs.existsSync(uploadDir)) {
    fs.mkdirSync(uploadDir);
}
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

// ... rest of your code stays the same

// Multer setup for file uploads
const storage = multer.diskStorage({
    destination: function (req, file, cb) {
        cb(null, 'uploads/');
    },
    filename: function (req, file, cb) {
        const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1E9);
        cb(null, 'payment-' + uniqueSuffix + path.extname(file.originalname));
    }
});

const upload = multer({ 
    storage: storage,
    limits: { fileSize: 5 * 1024 * 1024 },
    fileFilter: (req, file, cb) => {
        if (file.mimetype.startsWith('image/')) {
            cb(null, true);
        } else {
            cb(new Error('Only images are allowed'));
        }
    }
});

// Database connection
const pool = mysql.createPool({
    host: process.env.DB_HOST || 'localhost',
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD || '123456',
    database: process.env.DB_NAME || 'campusconnect',
    waitForConnections: true,
    connectionLimit: 10
});

const promisePool = pool.promise();
const JWT_SECRET = process.env.JWT_SECRET || 'student_secret_2025';

// ============ STUDENT PROTECT MIDDLEWARE ============
const protectStudent = async (req, res, next) => {
    let token;
    if (req.headers.authorization && req.headers.authorization.startsWith('Bearer')) {
        token = req.headers.authorization.split(' ')[1];
    }
    if (!token) {
        return res.status(401).json({ success: false, message: 'Not authorized' });
    }
    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        req.user = { id: decoded.id };
        next();
    } catch (error) {
        return res.status(401).json({ success: false, message: 'Invalid token' });
    }
};

// ============ ORGANIZER PROTECT MIDDLEWARE ============
const protectOrganizer = async (req, res, next) => {
    let token;
    if (req.headers.authorization && req.headers.authorization.startsWith('Bearer')) {
        token = req.headers.authorization.split(' ')[1];
    }
    if (!token) {
        return res.status(401).json({ success: false, message: 'Not authorized' });
    }
    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        if (decoded.role !== 'organizer') {
            return res.status(403).json({ success: false, message: 'Access denied. Organizer only.' });
        }
        req.organizer = { id: decoded.id };
        next();
    } catch (error) {
        return res.status(401).json({ success: false, message: 'Invalid token' });
    }
};
// ============ STAFF PROTECT MIDDLEWARE ============
const protectStaff = async (req, res, next) => {
    let token;
    if (req.headers.authorization && req.headers.authorization.startsWith('Bearer')) {
        token = req.headers.authorization.split(' ')[1];
    }
    if (!token) {
        return res.status(401).json({ success: false, message: 'Not authorized' });
    }
    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        if (decoded.role !== 'staff') {
            return res.status(403).json({ success: false, message: 'Access denied. Staff only.' });
        }
        req.staff = { id: decoded.id };
        next();
    } catch (error) {
        return res.status(401).json({ success: false, message: 'Invalid token' });
    }
};

// ============ HEALTH CHECK ============
app.get('/health', (req, res) => {
    res.json({ status: 'OK', message: 'Server is running' });
});

// ============================================
// STUDENT ROUTES
// ============================================

// ============ STUDENT REGISTRATION ============
app.post('/api/student/auth/register', async (req, res) => {
    try {
        const { name, email, password, university, roll, phone, department, program } = req.body;
        
        console.log('📝 New Registration:', name, email);
        
        const [existing] = await promisePool.execute(
            'SELECT * FROM users WHERE email = ?',
            [email]
        );
        
        if (existing.length > 0) {
            return res.status(400).json({
                success: false,
                message: 'Email already registered'
            });
        }
        
        const [result] = await promisePool.execute(
            `INSERT INTO users (name, email, password, university, roll, phone, department, program, status) 
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active')`,
            [name, email, password, university, roll, phone, department, program]
        );
        
        res.json({
            success: true,
            message: 'Account created successfully! Please login.',
            student: { id: result.insertId, name, email }
        });
    } catch (error) {
        console.error('Registration error:', error);
        res.status(500).json({ success: false, message: error.message });
    }
});

// ============ STUDENT LOGIN ============
app.post('/api/student/auth/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        console.log('📝 Login:', email);
        
        const [students] = await promisePool.execute(
            'SELECT * FROM users WHERE email = ?',
            [email]
        );
        
        if (students.length === 0) {
            return res.status(401).json({ success: false, message: 'Student not found' });
        }
        
        const student = students[0];
        
        if (password === student.password) {
            const token = jwt.sign(
                { id: student.id, role: 'student' },
                JWT_SECRET,
                { expiresIn: '7d' }
            );
            
            // ✅ FIX: Return correct university name
            let university = student.university || '';
            // ✅ If university is 'UOG', change to 'UoG'
            if (university === 'University of Gujrat (UOG)') {
                university = 'University of Gujrat (UoG)';
            }
            
            return res.json({
                success: true,
                token: token,
                student: {
                    id: student.id,
                    name: student.name,
                    email: student.email,
                    university: university,  // ✅ NOW USING THE FIXED VALUE!
                    roll: student.roll || '',
                    phone: student.phone || '',
                    department: student.department || ''
                }
            });
        }
        
        return res.status(401).json({ success: false, message: 'Invalid credentials' });
    } catch (error) {
        console.error('Login error:', error);
        res.status(500).json({ success: false, message: error.message });
    }
});
// ============ GET EVENTS (Student's University Only) ============
app.get('/api/student/events', protectStudent, async (req, res) => {
    try {
        // Get student's university from database
        const [studentData] = await promisePool.execute(
            'SELECT university FROM users WHERE id = ?',
            [req.user.id]
        );
        
        if (studentData.length === 0) {
            return res.status(404).json({
                success: false,
                message: 'Student not found'
            });
        }
        
        const studentUniversity = studentData[0].university;
        
        // If student has no university, show all events
        let query = `
            SELECT id, title, category, organizer, university, venue, event_date, event_time, 
             fee, ticket_type, description, image_url, status, seats 
            FROM events 
            WHERE status = 'approved' 
        `;
        let params = [];
        
        if (studentUniversity) {
            query += ` AND university = ?`;
            params.push(studentUniversity);
        }
        
        query += ` AND event_date >= CURDATE() ORDER BY event_date ASC`;
        
        const [events] = await promisePool.execute(query, params);
        
        console.log(`📊 Student ${req.user.id} - University: ${studentUniversity || 'None'} - Events: ${events.length}`);
        
        res.json({ 
            success: true, 
            events,
            university: studentUniversity || 'All',
            total: events.length
        });
    } catch (error) {
        console.error('Get events error:', error);
        res.json({ success: true, events: [] });
    }
});
// ============ REGISTER FOR EVENT ============
app.post('/api/student/events/:id/register', protectStudent, async (req, res) => {
    try {
        const userId = req.user.id;
        const eventId = req.params.id;
        
        console.log(`📝 Registering user ${userId} for event ${eventId}`);
        
        const [existing] = await promisePool.execute(
            'SELECT * FROM registrations WHERE user_id = ? AND event_id = ?',
            [userId, eventId]
        );
        
        if (existing.length > 0) {
            return res.status(400).json({
                success: false,
                message: 'Already registered for this event'
            });
        }
        
        const [eventData] = await promisePool.execute(
            'SELECT id, title, fee, ticket_type, event_date FROM events WHERE id = ?',
            [eventId]
        );
        
        if (eventData.length === 0) {
            return res.status(404).json({
                success: false,
                message: 'Event not found'
            });
        }
        
        const fee = parseFloat(eventData[0].fee) || 0;
        const isFree = fee === 0;
        const paymentStatus = isFree ? 'free' : 'pending';
        const regStatus = isFree ? 'approved' : 'pending';
        
        const qrData = isFree ? JSON.stringify({
            registration_id: 0,
            event_id: eventId,
            user_id: userId,
            event_title: eventData[0].title || 'Event',
            generated_at: new Date().toISOString()
        }) : null;
        
        const qrGenerated = isFree ? 1 : 0;
        
        const [result] = await promisePool.execute(
            `INSERT INTO registrations 
             (user_id, event_id, status, payment_status, qr_code, qr_generated, registered_at) 
             VALUES (?, ?, ?, ?, ?, ?, NOW())`,
            [userId, eventId, regStatus, paymentStatus, qrData, qrGenerated]
        );
        
        const registrationId = result.insertId;
        
        if (isFree && qrData) {
            const updatedQrData = JSON.stringify({
                registration_id: registrationId,
                event_id: eventId,
                user_id: userId,
                event_title: eventData[0].title || 'Event',
                generated_at: new Date().toISOString()
            });
            
            await promisePool.execute(
                'UPDATE registrations SET qr_code = ? WHERE id = ?',
                [updatedQrData, registrationId]
            );
        }
        
        const notifTitle = isFree ? '✅ Registration Approved!' : '⏳ Payment Required';
        const notifMessage = isFree ? 
            'Your registration for ' + eventData[0].title + ' is confirmed! QR ticket is ready.' :
            'Please complete your payment to receive your QR ticket.';
        
        await promisePool.execute(
            `INSERT INTO notifications (user_id, title, message, type, is_read) 
             VALUES (?, ?, ?, ?, ?)`,
            [userId, notifTitle, notifMessage, isFree ? 'registration' : 'payment', false]
        );
        
        res.json({
            success: true,
            message: isFree ? 
                '✅ Registration successful! QR ticket generated.' : 
                '✅ Registered for ' + eventData[0].title + '! Please complete your payment to receive your QR ticket.',
            registration_id: registrationId,
            is_free: isFree,
            qr_generated: qrGenerated,
            payment_status: paymentStatus,
            event_title: eventData[0].title,
            event_fee: fee
        });
        
    } catch (error) {
        console.error('Registration error:', error);
        res.status(500).json({ success: false, message: error.message });
    }
});

// ============ GET REGISTRATION BY ID ============
app.get('/api/student/registration/:id', protectStudent, async (req, res) => {
    try {
        const userId = req.user.id;
        const registrationId = req.params.id;
        
        const [registration] = await promisePool.execute(
            `SELECT 
                r.id,
                r.event_id,
                r.status,
                r.payment_status,
                r.qr_generated,
                r.qr_code,
                e.title as event_title,
                e.fee,
                e.event_date
             FROM registrations r
             JOIN events e ON r.event_id = e.id
             WHERE r.id = ? AND r.user_id = ?`,
            [registrationId, userId]
        );
        
        if (registration.length === 0) {
            return res.status(404).json({
                success: false,
                message: 'Registration not found'
            });
        }
        
        res.json({ success: true, registration: registration[0] });
    } catch (error) {
        console.error('Get registration error:', error);
        res.status(500).json({ success: false, message: error.message });
    }
});

// ============ UPLOAD PAYMENT SCREENSHOT ============
app.post('/api/student/payment/upload', protectStudent, upload.single('screenshot'), async (req, res) => {
    try {
        const userId = req.user.id;
        const { registration_id, method, transaction_id, amount } = req.body;
        
        console.log(`💰 Payment upload for registration: ${registration_id}`);
        console.log(`📷 File:`, req.file ? 'Uploaded' : 'No file');
        
        if (!req.file) {
            return res.status(400).json({
                success: false,
                message: 'Please upload a payment screenshot'
            });
        }
        
        const screenshotUrl = '/uploads/' + req.file.filename;
        
        await promisePool.execute(
            `UPDATE registrations 
             SET payment_status = 'pending', 
                 payment_screenshot = ? 
             WHERE id = ? AND user_id = ?`,
            [screenshotUrl, registration_id, userId]
        );
        
        await promisePool.execute(
            `INSERT INTO payments 
             (registration_id, user_id, event_id, amount, method, transaction_id, screenshot_url, status) 
             SELECT ?, ?, event_id, ?, ?, ?, ?, 'pending'
             FROM registrations WHERE id = ?`,
            [registration_id, userId, amount || 0, method || 'EasyPaisa', transaction_id || 'N/A', screenshotUrl, registration_id]
        );
        
        await promisePool.execute(
            `INSERT INTO notifications (user_id, title, message, type, is_read) 
             VALUES (?, ?, ?, ?, ?)`,
            [
                userId,
                '💳 Payment Submitted',
                'Your payment screenshot has been submitted. Waiting for organizer verification.',
                'payment',
                false
            ]
        );
        
        await promisePool.execute(
            `INSERT INTO notifications (user_id, title, message, type, is_read) 
             VALUES (?, ?, ?, ?, ?)`,
            [
                2,
                '💰 New Payment Received',
                'Student has submitted payment for registration #' + registration_id + '. Please verify.',
                'payment',
                false
            ]
        );
        
        res.json({
            success: true,
            message: 'Payment screenshot uploaded successfully! Waiting for verification.',
            screenshot: screenshotUrl
        });
        
    } catch (error) {
        console.error('Payment upload error:', error);
        res.status(500).json({ success: false, message: error.message });
    }
});

// ============ GET STUDENT REGISTRATIONS ============
app.get('/api/student/registrations', protectStudent, async (req, res) => {
    try {
        const userId = req.user.id;
        
        const [registrations] = await promisePool.execute(
            `SELECT 
                r.id,
                r.event_id,
                r.status,
                r.payment_status,
                r.payment_screenshot,
                r.qr_code,
                r.qr_generated,
                r.registered_at,
                e.title as event_title,
                e.event_date,
                e.university,
                e.venue,
                e.fee,
                e.ticket_type
             FROM registrations r
             JOIN events e ON r.event_id = e.id
             WHERE r.user_id = ?
             ORDER BY r.registered_at DESC`,
            [userId]
        );
        
        // ✅ FIX: QR code only show for approved payments
        const formattedRegistrations = registrations.map(reg => {
            // ✅ Paid events ke liye - payment_status 'paid' hona chahiye
            // ✅ Free events ke liye - always show
            const isFree = parseFloat(reg.fee) === 0;
            const isPaid = reg.payment_status === 'paid';
            const isApproved = reg.status === 'approved';
            
            // ✅ QR show only if:
            // 1. Free event OR (Paid event AND payment_status = 'paid')
            // 2. status = 'approved'
            // 3. qr_generated = 1
            // 4. qr_code is not null
            const showQR = isApproved && 
                           (isFree || (isPaid && reg.qr_generated === 1)) &&
                           reg.qr_code !== null;
            
            // ✅ If paid and not approved, hide QR
            if (!isFree && !isPaid) {
                reg.qr_code = null;
                reg.qr_generated = 0;
            }
            
            return {
                ...reg,
                show_qr: showQR,
                is_paid: !isFree,
                payment_verified: isPaid
            };
        });
        
        res.json({ 
            success: true, 
            registrations: formattedRegistrations 
        });
    } catch (error) {
        console.error('Get registrations error:', error);
        res.json({ success: true, registrations: [] });
    }
});

// ============ GET QR TICKETS ============
app.get('/api/student/tickets', protectStudent, async (req, res) => {
    try {
        const userId = req.user.id;
        
        const [tickets] = await promisePool.execute(
            `SELECT 
                r.id as registration_id,
                r.event_id,
                r.status,
                r.payment_status,
                r.qr_code,
                r.qr_generated,
                r.registered_at,
                e.title as event_title,
                e.event_date,
                e.venue,
                e.fee,
                e.ticket_type
             FROM registrations r
             JOIN events e ON r.event_id = e.id
             WHERE r.user_id = ? 
             AND r.status = 'approved'
             AND r.qr_generated = 1
             AND r.qr_code IS NOT NULL
             AND r.payment_status != 'pending'  -- ✅ Pending payments ko exclude karo
             ORDER BY r.registered_at DESC`,
            [userId]
        );
        
        res.json({ success: true, tickets });
    } catch (error) {
        console.error('Get tickets error:', error);
        res.json({ success: true, tickets: [] });
    }
});
// ============ GET UPCOMING EVENTS ============
app.get('/api/student/upcoming-events', protectStudent, async (req, res) => {
    try {
        const userId = req.user.id;
        
        const [upcoming] = await promisePool.execute(
            `SELECT 
                r.id as registration_id,
                r.event_id,
                e.title,
                e.event_date,
                e.venue,
                e.event_time,
                r.status,
                r.qr_generated
             FROM registrations r
             JOIN events e ON r.event_id = e.id
             WHERE r.user_id = ? 
             AND r.status = 'approved'
             AND e.event_date >= CURDATE()
             ORDER BY e.event_date ASC
             LIMIT 5`,
            [userId]
        );
        
        res.json({ success: true, upcoming });
    } catch (error) {
        console.error('Get upcoming events error:', error);
        res.json({ success: true, upcoming: [] });
    }
});

// ============ GET STUDENT NOTIFICATIONS ============
app.get('/api/student/notifications', protectStudent, async (req, res) => {
    try {
        const userId = req.user.id;
        
        const [notifications] = await promisePool.execute(
            `SELECT id, title, message, type, is_read, created_at 
             FROM notifications 
             WHERE user_id = ? OR user_id = 0
             ORDER BY created_at DESC 
             LIMIT 20`,
            [userId]
        );
        
        res.json({ success: true, notifications });
    } catch (error) {
        console.error('Get notifications error:', error);
        res.json({ success: true, notifications: [] });
    }
});

// ============ MARK NOTIFICATION AS READ ============
app.put('/api/student/notifications/:id/read', protectStudent, async (req, res) => {
    try {
        const userId = req.user.id;
        const notificationId = req.params.id;
        
        await promisePool.execute(
            'UPDATE notifications SET is_read = true WHERE id = ? AND (user_id = ? OR user_id = 0)',
            [notificationId, userId]
        );
        
        res.json({
            success: true,
            message: 'Notification marked as read'
        });
    } catch (error) {
        console.error('Mark notification read error:', error);
        res.status(500).json({
            success: false,
            message: error.message
        });
    }
});

// ============ STUDENT PROFILE ============
app.get('/api/student/profile', protectStudent, async (req, res) => {
    try {
        const userId = req.user.id;
        console.log(`👤 Fetching profile for user: ${userId}`);
        
        const [students] = await promisePool.execute(
            'SELECT id, name, email, university, roll, phone, department, program, status, created_at FROM users WHERE id = ?',
            [userId]
        );
        
        if (students.length === 0) {
            return res.status(404).json({
                success: false,
                message: 'Student not found'
            });
        }
        
        res.json({
            success: true,
            student: students[0]
        });
    } catch (error) {
        console.error('❌ Get profile error:', error);
        res.status(500).json({
            success: false,
            message: error.message
        });
    }
});

// ============ STUDENT ATTENDANCE ============
app.get('/api/student/attendance', protectStudent, async (req, res) => {
    try {
        const userId = req.user.id;
        console.log(`📊 Fetching attendance for student: ${userId}`);
        
        const [registrations] = await promisePool.execute(
            `SELECT 
                r.id as registration_id,
                r.event_id,
                r.status as registration_status,
                r.registered_at,
                r.payment_status,
                r.attendance_status,
                r.attendance_verified_by,
                r.attendance_verified_at,
                r.attendance_method,
                e.title as event_title,
                e.event_date,
                e.university,
                e.venue,
                e.fee
             FROM registrations r
             LEFT JOIN events e ON r.event_id = e.id
             WHERE r.user_id = ?
             ORDER BY r.registered_at DESC`,
            [userId]
        );
        
        const attendance = registrations.map(reg => ({
            id: reg.registration_id,
            event_id: reg.event_id,
            event_title: reg.event_title || 'Event',
            event_date: reg.event_date,
            university: reg.university || 'N/A',
            status: reg.attendance_status || reg.registration_status || 'pending',
            verified_by: reg.attendance_verified_by || null,
            verified_at: reg.attendance_verified_at || null,
            method: reg.attendance_method || null,
            payment_status: reg.payment_status || 'pending'
        }));
        
        const total = attendance.length;
        const present = attendance.filter(a => a.status === 'present').length;
        const absent = attendance.filter(a => a.status === 'absent' || a.status === 'cancelled').length;
        const rate = total > 0 ? Math.round((present / total) * 100) : 0;
        
        res.json({
            success: true,
            attendance: attendance,
            stats: { total, present, absent, rate }
        });
        
    } catch (error) {
        console.error('Attendance error:', error);
        res.json({ success: true, attendance: [], stats: { total: 0, present: 0, absent: 0, rate: 0 } });
    }
});

// ============ VERIFY ATTENDANCE ============
app.post('/api/student/attendance/verify', protectStudent, async (req, res) => {
    try {
        const userId = req.user.id;
        const { registration_id, biometric_method } = req.body;
        
        console.log(`🔍 Student ${userId} verifying attendance for registration ${registration_id}`);
        
        if (!registration_id) {
            return res.status(400).json({ success: false, message: 'Registration ID required' });
        }
        
        const [existing] = await promisePool.execute(
            'SELECT * FROM registrations WHERE id = ? AND user_id = ?',
            [registration_id, userId]
        );
        
        if (existing.length === 0) {
            return res.status(404).json({ success: false, message: 'Registration not found' });
        }
        
        if (existing[0].attendance_status === 'present') {
            return res.status(400).json({ success: false, message: 'Attendance already verified' });
        }
        
        await promisePool.execute(
            `UPDATE registrations 
             SET attendance_status = 'present',
                 attendance_verified_by = ?,
                 attendance_verified_at = NOW(),
                 attendance_method = ?,
                 status = 'approved'
             WHERE id = ? AND user_id = ?`,
            [userId, biometric_method || 'QR Scan + Biometric', registration_id, userId]
        );
        
        res.json({ success: true, message: '✅ Attendance verified successfully!' });
        
    } catch (error) {
        console.error('Verification error:', error);
        res.status(500).json({ success: false, message: error.message });
    }
});

// ============================================
// ORGANIZER ROUTES
// ============================================

// ============ ORGANIZER AUTH LOGIN ============
app.post('/api/organizer/auth/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        console.log('📝 Organizer Login attempt:', email);
        
        const organizerEmail = 'organizer@campusconnect.com';
        const organizerPassword = 'organizer123';
        
        if (email === organizerEmail && password === organizerPassword) {
            const token = jwt.sign(
                { id: 1, role: 'organizer' },
                JWT_SECRET,
                { expiresIn: '7d' }
            );
            
            return res.json({
                success: true,
                token: token,
                organizer: {
                    id: 1,
                    name: 'Event Organizer',
                    email: organizerEmail,
                    role: 'organizer'
                }
            });
        }
        
        return res.status(401).json({
            success: false,
            message: 'Invalid organizer credentials'
        });
    } catch (error) {
        console.error('Organizer login error:', error);
        res.status(500).json({ success: false, message: error.message });
    }
});

// ============ GET ALL PENDING PAYMENTS (Organizer) ============
app.get('/api/organizer/payments/pending', protectOrganizer, async (req, res) => {
    try {
        console.log('📊 Fetching pending payments for organizer...');
        
        const [payments] = await promisePool.execute(
            `SELECT 
                p.id,
                p.registration_id,
                p.user_id,
                p.event_id,
                p.amount,
                p.method,
                p.transaction_id,
                p.screenshot_url,
                p.status,
                p.created_at,
                u.name as student_name,
                u.email as student_email,
                u.roll as student_roll,
                e.title as event_title,
                e.event_date,
                e.university
             FROM payments p
             JOIN users u ON p.user_id = u.id
             JOIN events e ON p.event_id = e.id
             WHERE p.status = 'pending'
             ORDER BY p.created_at DESC`
        );
        
        console.log(`📊 Found ${payments.length} pending payments`);
        
        res.json({
            success: true,
            payments: payments
        });
        
    } catch (error) {
        console.error('Get pending payments error:', error);
        res.status(500).json({
            success: false,
            message: error.message
        });
    }
});

// ============ GET ALL PAYMENTS (Organizer) ============
app.get('/api/organizer/payments/all', protectOrganizer, async (req, res) => {
    try {
        console.log('📊 Fetching all payments for organizer...');
        
        const [payments] = await promisePool.execute(
            `SELECT 
                p.id,
                p.registration_id,
                p.user_id,
                p.event_id,
                p.amount,
                p.method,
                p.transaction_id,
                p.screenshot_url,
                p.status,
                p.verified_by,
                p.verification_date,
                p.rejection_reason,
                p.created_at,
                u.name as student_name,
                u.email as student_email,
                e.title as event_title,
                e.university
             FROM payments p
             JOIN users u ON p.user_id = u.id
             JOIN events e ON p.event_id = e.id
             ORDER BY p.created_at DESC`
        );
        
        res.json({
            success: true,
            payments: payments
        });
        
    } catch (error) {
        console.error('Get all payments error:', error);
        res.status(500).json({
            success: false,
            message: error.message
        });
    }
});

// ============ GET PAYMENT DETAILS (Organizer) ============
app.get('/api/organizer/payments/:id', protectOrganizer, async (req, res) => {
    try {
        const paymentId = req.params.id;
        
        const [payments] = await promisePool.execute(
            `SELECT 
                p.*,
                u.name as student_name,
                u.email as student_email,
                u.roll as student_roll,
                u.phone as student_phone,
                e.title as event_title,
                e.event_date,
                e.venue,
                e.university
             FROM payments p
             JOIN users u ON p.user_id = u.id
             JOIN events e ON p.event_id = e.id
             WHERE p.id = ?`,
            [paymentId]
        );
        
        if (payments.length === 0) {
            return res.status(404).json({
                success: false,
                message: 'Payment not found'
            });
        }
        
        res.json({
            success: true,
            payment: payments[0]
        });
        
    } catch (error) {
        console.error('Get payment details error:', error);
        res.status(500).json({
            success: false,
            message: error.message
        });
    }
});

// ============ VERIFY PAYMENT (Organizer) - QR GENERATED HERE ============
app.put('/api/organizer/payment/verify/:registration_id', protectOrganizer, async (req, res) => {
    try {
        const registrationId = req.params.registration_id;
        const { status, rejection_reason } = req.body;
        const organizerId = req.organizer.id;
        
        console.log(`🔍 Organizer ${organizerId} verifying payment for registration: ${registrationId}`);
        console.log(`📝 Status: ${status}`);
        
        const [regData] = await promisePool.execute(
            'SELECT user_id, event_id FROM registrations WHERE id = ?',
            [registrationId]
        );
        
        if (regData.length === 0) {
            return res.status(404).json({
                success: false,
                message: 'Registration not found'
            });
        }
        
        if (status === 'approved') {
            // ✅ QR CODE GENERATED HERE - ONLY AFTER PAYMENT APPROVAL
            const qrData = JSON.stringify({
                registration_id: registrationId,
                event_id: regData[0].event_id,
                user_id: regData[0].user_id,
                verified_at: new Date().toISOString(),
                verified_by: organizerId || 'Organizer'
            });
            
            await promisePool.execute(
                `UPDATE registrations 
                 SET payment_status = 'paid',
                     status = 'approved',
                     qr_code = ?,
                     qr_generated = 1,
                     payment_verified_by = ?,
                     payment_verified_at = NOW()
                 WHERE id = ?`,
                [qrData, organizerId || 'Organizer', registrationId]
            );
            
            await promisePool.execute(
                `UPDATE payments 
                 SET status = 'approved', 
                     verified_by = ?, 
                     verification_date = NOW() 
                 WHERE registration_id = ?`,
                [organizerId || 'Organizer', registrationId]
            );
            
            await promisePool.execute(
                `INSERT INTO notifications (user_id, title, message, type, is_read) 
                 VALUES (?, ?, ?, ?, ?)`,
                [
                    regData[0].user_id,
                    '✅ Payment Approved! QR Ready',
                    'Your payment has been verified by Organizer. Your QR ticket is now available in "My QR Tickets".',
                    'payment',
                    false
                ]
            );
            
            res.json({
                success: true,
                message: '✅ Payment approved! QR ticket generated.',
                qr_generated: true,
                registration_id: registrationId
            });
            
        } else if (status === 'rejected') {
            await promisePool.execute(
                `UPDATE registrations 
                 SET payment_status = 'rejected',
                     status = 'pending',
                     qr_code = NULL,
                     qr_generated = 0
                 WHERE id = ?`,
                [registrationId]
            );
            
            await promisePool.execute(
                `UPDATE payments 
                 SET status = 'rejected', 
                     rejection_reason = ?,
                     verified_by = ?,
                     verification_date = NOW() 
                 WHERE registration_id = ?`,
                [rejection_reason || 'Payment rejected - Please upload a valid screenshot', organizerId || 'Organizer', registrationId]
            );
            
            await promisePool.execute(
                `INSERT INTO notifications (user_id, title, message, type, is_read) 
                 VALUES (?, ?, ?, ?, ?)`,
                [
                    regData[0].user_id,
                    '❌ Payment Rejected',
                    'Your payment was rejected. Reason: ' + (rejection_reason || 'Please upload a valid screenshot.'),
                    'payment',
                    false
                ]
            );
            
            res.json({
                success: true,
                message: '❌ Payment rejected',
                qr_generated: false
            });
        }
        
    } catch (error) {
        console.error('Payment verification error:', error);
        res.status(500).json({
            success: false,
            message: error.message
        });
    }
});

// ============ GET REGISTRATION DETAILS (Organizer) ============
app.get('/api/organizer/registration/:id', protectOrganizer, async (req, res) => {
    try {
        const registrationId = req.params.id;
        
        const [registration] = await promisePool.execute(
            `SELECT 
                r.id,
                r.user_id,
                r.event_id,
                r.status,
                r.payment_status,
                r.payment_screenshot,
                r.qr_code,
                r.qr_generated,
                r.registered_at,
                r.payment_verified_by,
                r.payment_verified_at,
                u.name as student_name,
                u.email as student_email,
                u.roll as student_roll,
                u.phone as student_phone,
                e.title as event_title,
                e.event_date,
                e.venue,
                e.university,
                e.fee
             FROM registrations r
             JOIN users u ON r.user_id = u.id
             JOIN events e ON r.event_id = e.id
             WHERE r.id = ?`,
            [registrationId]
        );
        
        if (registration.length === 0) {
            return res.status(404).json({
                success: false,
                message: 'Registration not found'
            });
        }
        
        res.json({
            success: true,
            registration: registration[0]
        });
        
    } catch (error) {
        console.error('Get registration error:', error);
        res.status(500).json({
            success: false,
            message: error.message
        });
    }
});

// ============ GET ALL REGISTRATIONS (Organizer) ============
app.get('/api/organizer/registrations', protectOrganizer, async (req, res) => {
    try {
        const [registrations] = await promisePool.execute(
            `SELECT 
                r.id,
                r.user_id,
                r.event_id,
                r.status,
                r.payment_status,
                r.qr_generated,
                r.registered_at,
                u.name as student_name,
                u.email as student_email,
                e.title as event_title,
                e.event_date,
                e.university,
                e.fee
             FROM registrations r
             JOIN users u ON r.user_id = u.id
             JOIN events e ON r.event_id = e.id
             ORDER BY r.registered_at DESC`
        );
        
        res.json({
            success: true,
            registrations: registrations
        });
        
    } catch (error) {
        console.error('Get all registrations error:', error);
        res.status(500).json({
            success: false,
            message: error.message
        });
    }
});

// ============ GET DASHBOARD STATS (Organizer) ============
app.get('/api/organizer/stats', protectOrganizer, async (req, res) => {
    try {
        const [totalStudents] = await promisePool.execute('SELECT COUNT(*) as count FROM users');
        const [totalEvents] = await promisePool.execute('SELECT COUNT(*) as count FROM events');
        const [totalRegistrations] = await promisePool.execute('SELECT COUNT(*) as count FROM registrations');
        const [pendingPayments] = await promisePool.execute('SELECT COUNT(*) as count FROM payments WHERE status = "pending"');
        const [totalPayments] = await promisePool.execute('SELECT COUNT(*) as count FROM payments');
        const [totalRevenue] = await promisePool.execute('SELECT SUM(amount) as total FROM payments WHERE status = "approved"');
        
        res.json({
            success: true,
            stats: {
                totalStudents: totalStudents[0].count || 0,
                totalEvents: totalEvents[0].count || 0,
                totalRegistrations: totalRegistrations[0].count || 0,
                pendingPayments: pendingPayments[0].count || 0,
                totalPayments: totalPayments[0].count || 0,
                totalRevenue: totalRevenue[0].total || 0
            }
        });
        
    } catch (error) {
        console.error('Get organizer stats error:', error);
        res.status(500).json({
            success: false,
            message: error.message
        });
    }
});

// ============ CHECK DATABASE TABLES ============
app.get('/api/student/check-tables', protectStudent, async (req, res) => {
    try {
        const [tables] = await promisePool.execute("SHOW TABLES");
        const tableNames = tables.map(t => Object.values(t)[0]);
        
        res.json({
            success: true,
            tables: tableNames,
            hasRegistrations: tableNames.includes('registrations'),
            hasEvents: tableNames.includes('events'),
            hasUsers: tableNames.includes('users')
        });
    } catch (error) {
        res.json({ success: false, error: error.message });
    }
});

// ============ STAFF - GET EVENTS ============
app.get('/api/staff/events', protectStaff, async (req, res) => {
    try {
        const staffId = req.staff.id;
        
        // Get staff's university
        const [staffData] = await promisePool.execute(
            'SELECT university FROM staff WHERE id = ?',
            [staffId]
        );
        
        if (staffData.length === 0) {
            return res.status(404).json({
                success: false,
                message: 'Staff not found'
            });
        }
        
        const staffUniversity = staffData[0].university;
        
        console.log(`📡 Staff ${staffId} - University: ${staffUniversity}`);
        
        // ✅ ONLY GET EVENTS FOR STAFF'S UNIVERSITY
        let query = `
            SELECT 
                e.id,
                e.title,
                e.category,
                e.organizer,
                e.university,
                e.venue,
                e.event_date,
                e.event_time,
                e.fee,
                e.ticket_type,
                e.description,
                e.image_url,
                e.status,
                e.seats,
                (SELECT COUNT(*) FROM registrations WHERE event_id = e.id) as registered_count,
                (SELECT COUNT(*) FROM registrations WHERE event_id = e.id AND attendance_status = 'present') as checked_in_count
            FROM events e
            WHERE e.status != 'rejected'
        `;
        
        let params = [];
        
        // ✅ ONLY STAFF'S UNIVERSITY
        if (staffUniversity) {
            query += ` AND e.university = ?`;
            params.push(staffUniversity);
        }
        
        query += ` ORDER BY e.event_date DESC`;
        
        const [events] = await promisePool.execute(query, params);
        
        console.log(`✅ Found ${events.length} events for ${staffUniversity}`);
        
        res.json({
            success: true,
            events: events,
            university: staffUniversity || 'All'
        });
        
    } catch (error) {
        console.error('❌ Get staff events error:', error);
        res.status(500).json({
            success: false,
            message: error.message
        });
    }
});
// ============ STAFF - GET PARTICIPANTS ============
app.get('/api/staff/participants', protectStaff, async (req, res) => {
    try {
        const staffId = req.staff.id;
        
        const [staffData] = await promisePool.execute(
            'SELECT university FROM staff WHERE id = ?',
            [staffId]
        );
        
        if (staffData.length === 0) {
            return res.status(404).json({
                success: false,
                message: 'Staff not found'
            });
        }
        
        const staffUniversity = staffData[0].university;
        
        console.log(`📡 Staff ${staffId} - University: ${staffUniversity}`);
        
        // ✅ ONLY GET PARTICIPANTS FOR STAFF'S UNIVERSITY
        let query = `
            SELECT 
                r.id,
                r.user_id as student_id,
                r.event_id,
                r.status as registration_status,
                r.attendance_status,
                r.payment_status,
                r.qr_code as ticket,
                u.name as student_name,
                u.email,
                u.roll,
                u.phone,
                e.title as event_title,
                e.university as event_university
            FROM registrations r
            JOIN users u ON r.user_id = u.id
            JOIN events e ON r.event_id = e.id
            WHERE e.status != 'rejected'
        `;
        
        let params = [];
        
        // ✅ ONLY STAFF'S UNIVERSITY
        if (staffUniversity) {
            query += ` AND e.university = ?`;
            params.push(staffUniversity);
        }
        
        query += ` ORDER BY r.registered_at DESC`;
        
        const [participants] = await promisePool.execute(query, params);
        
        console.log(`✅ Found ${participants.length} participants for ${staffUniversity}`);
        
        res.json({
            success: true,
            participants: participants
        });
        
    } catch (error) {
        console.error('❌ Get staff participants error:', error);
        res.status(500).json({
            success: false,
            message: error.message
        });
    }
});
// ============ STAFF - FIND STUDENT ============
app.post('/api/staff/find-student', protectStaff, async (req, res) => {
    try {
        const { name, email, ticket } = req.body;
        
        let query = 'SELECT * FROM users WHERE';
        let params = [];
        
        if (email) {
            query += ' email = ?';
            params.push(email);
        } else if (name) {
            query += ' name LIKE ?';
            params.push('%' + name + '%');
        } else if (ticket) {
            // Search in registrations
            const [reg] = await promisePool.execute(
                'SELECT user_id FROM registrations WHERE qr_code LIKE ?',
                ['%' + ticket + '%']
            );
            if (reg.length > 0) {
                const [user] = await promisePool.execute(
                    'SELECT * FROM users WHERE id = ?',
                    [reg[0].user_id]
                );
                return res.json({ success: true, student: user[0] });
            }
            return res.status(404).json({ success: false, message: 'Student not found' });
        }
        
        const [students] = await promisePool.execute(query, params);
        
        if (students.length === 0) {
            return res.status(404).json({ success: false, message: 'Student not found' });
        }
        
        res.json({ success: true, student: students[0] });
        
    } catch (error) {
        console.error('Find student error:', error);
        res.status(500).json({ success: false, message: error.message });
    }
});

// ============ STUDENT - VERIFY ATTENDANCE ============
app.post('/api/student/verify-attendance', async (req, res) => {
    try {
        const { student_id, event_id, staff_id, ticket, registration_id, student_name, event_name } = req.body;
        
        console.log(`🔍 Student ${student_id} verifying attendance`);
        console.log(`📅 Event name received from frontend: ${event_name}`);
        console.log(`📝 Registration ID: ${registration_id}`);
        
        // ✅ STEP 1: Get CORRECT event name from database
        let correctEventName = event_name || 'Event';
        let correctEventId = event_id;
        let correctStudentId = student_id;
        let correctRegistrationId = registration_id;
        
        if (registration_id) {
            // ✅ Fetch event name from registration
            const [regData] = await promisePool.execute(
                `SELECT 
                    r.user_id,
                    r.event_id,
                    e.title as event_title
                 FROM registrations r 
                 JOIN events e ON r.event_id = e.id 
                 WHERE r.id = ?`,
                [registration_id]
            );
            
            if (regData.length > 0) {
                correctEventId = regData[0].event_id;
                correctEventName = regData[0].event_title;  // ✅ FROM DATABASE
                correctStudentId = regData[0].user_id;
                console.log(`✅ Found registration: "${correctEventName}" (Event ID: ${correctEventId})`);
            } else {
                console.warn(`⚠️ Registration ID ${registration_id} not found`);
            }
        } else if (event_id) {
            // ✅ Fallback: Get event name from events table
            const [eventData] = await promisePool.execute(
                'SELECT title FROM events WHERE id = ?',
                [event_id]
            );
            if (eventData.length > 0) {
                correctEventName = eventData[0].title;
                console.log(`✅ Found event: "${correctEventName}"`);
            }
        }
        
        // ✅ STEP 2: Get registration ID if not provided
        let regId = correctRegistrationId;
        if (!regId && correctStudentId && correctEventId) {
            const [reg] = await promisePool.execute(
                'SELECT id FROM registrations WHERE user_id = ? AND event_id = ?',
                [correctStudentId, correctEventId]
            );
            if (reg.length > 0) {
                regId = reg[0].id;
            } else {
                return res.status(404).json({
                    success: false,
                    message: 'Registration not found'
                });
            }
        }
        
        // ✅ STEP 3: Create verification request
        const requestId = 'VR-' + Date.now() + '-' + Math.random().toString(36).substring(2, 7).toUpperCase();
        
        await promisePool.execute(
            `INSERT INTO attendance_verification_requests 
             (request_id, student_id, event_id, registration_id, staff_id, status, created_at) 
             VALUES (?, ?, ?, ?, ?, 'pending', NOW())`,
            [requestId, correctStudentId, correctEventId, regId, staff_id || 1]
        );
        
        // ✅ STEP 4: Send notification with CORRECT event name
        const notifMessage = `Staff has scanned your QR code for "${correctEventName}". Please verify your identity using Fingerprint or Face ID on your device.`;
        
        await promisePool.execute(
            `INSERT INTO notifications (user_id, title, message, type, is_read) 
             VALUES (?, ?, ?, ?, ?)`,
            [
                correctStudentId,
                '🪪 Attendance Verification Required',
                notifMessage,
                'attendance',
                false
            ]
        );
        
        console.log(`✅ Verification request created: ${requestId}`);
        console.log(`📧 Notification sent for: "${correctEventName}"`);
        
        res.json({
            success: true,
            message: 'Verification request sent to student',
            request_id: requestId,
            student_id: correctStudentId,
            event_name: correctEventName,
            registration_id: regId
        });
        
    } catch (error) {
        console.error('❌ Verification request error:', error);
        res.status(500).json({
            success: false,
            message: error.message
        });
    }
});
// ============ STAFF - CHECK VERIFICATION STATUS ============
app.get('/api/staff/verification-status/:request_id', protectStaff, async (req, res) => {
    try {
        const { request_id } = req.params;
        
        const [request] = await promisePool.execute(
            'SELECT * FROM attendance_verification_requests WHERE request_id = ?',
            [request_id]
        );
        
        if (request.length === 0) {
            return res.status(404).json({
                success: false,
                message: 'Request not found'
            });
        }
        
        res.json({
            success: true,
            status: request[0].status,
            verified_at: request[0].verified_at,
            request: request[0]
        });
        
    } catch (error) {
        console.error('Check status error:', error);
        res.status(500).json({ success: false, message: error.message });
    }
});

// ============ STUDENT - VERIFY WITH WEBAUTHN ============
app.post('/api/student/verify-webauthn', async (req, res) => {
    try {
        const { student_id, request_id, credential_id, method } = req.body;
        
        console.log(`🔐 WebAuthn verification for student ${student_id}, request ${request_id}`);
        
        // ✅ Check if request exists
        const [request] = await promisePool.execute(
            'SELECT * FROM attendance_verification_requests WHERE request_id = ? AND student_id = ? AND status = "pending"',
            [request_id, student_id]
        );
        
        if (request.length === 0) {
            return res.status(404).json({
                success: false,
                message: 'Verification request not found or already processed'
            });
        }
        
        // ✅ Check WebAuthn credential (if provided)
        if (credential_id) {
            const [credential] = await promisePool.execute(
                'SELECT * FROM webauthn_credentials WHERE user_id = ? AND credential_id = ?',
                [student_id, credential_id]
            );
            
            if (credential.length === 0) {
                return res.status(401).json({
                    success: false,
                    message: 'WebAuthn credential not found. Please register fingerprint/face first.'
                });
            }
        }
        
        // ✅ Update registration attendance
        await promisePool.execute(
            `UPDATE registrations 
             SET attendance_status = 'present',
                 attendance_method = ?,
                 attendance_verified_by = ?,
                 attendance_verified_at = NOW()
             WHERE id = ?`,
            [method || 'WebAuthn', request[0].staff_id, request[0].registration_id]
        );
        
        // ✅ Update verification request status
        await promisePool.execute(
            'UPDATE attendance_verification_requests SET status = "verified", verified_at = NOW() WHERE request_id = ?',
            [request_id]
        );
        
        // ✅ Send success notification to student
        await promisePool.execute(
            `INSERT INTO notifications (user_id, title, message, type, is_read) 
             VALUES (?, ?, ?, ?, ?)`,
            [
                student_id,
                '✅ Attendance Verified!',
                `Your attendance has been successfully verified via ${method || 'Biometric'}!`,
                'attendance',
                false
            ]
        );
        
        console.log(`✅ Attendance verified for student ${student_id} with ${method || 'WebAuthn'}`);
        
        res.json({
            success: true,
            message: 'Attendance verified successfully!',
            student_id: student_id,
            request_id: request_id,
            method: method || 'WebAuthn'
        });
        
    } catch (error) {
        console.error('❌ WebAuthn verification error:', error);
        res.status(500).json({
            success: false,
            message: error.message
        });
    }
});
// ============ STAFF - GET COMPLAINTS ============
app.get('/api/staff/complaints', protectStaff, async (req, res) => {
    try {
        console.log('📡 Fetching complaints...');
        
        // ✅ Check if table exists
        const [tables] = await promisePool.execute("SHOW TABLES LIKE 'complaints'");
        if (tables.length === 0) {
            console.log('ℹ️ Complaints table does not exist');
            return res.json({ success: true, complaints: [] });
        }
        
        // ✅ Get all complaints (simple query)
        const [complaints] = await promisePool.execute(`
            SELECT 
                id,
                student_name as student,
                student_id as studentId,
                event,
                type,
                description,
                priority,
                status,
                resolution,
                created_at,
                updated_at
            FROM complaints
            ORDER BY created_at DESC
        `);
        
        console.log(`✅ Found ${complaints.length} complaints`);
        res.json({ success: true, complaints });
        
    } catch (error) {
        console.error('❌ Get complaints error:', error);
        res.json({ success: true, complaints: [] });
    }
});

// ============ CREATE COMPLAINT ============
app.post('/api/staff/complaints', protectStaff, async (req, res) => {
    try {
        const { student, studentId, event, type, description, priority } = req.body;
        
        console.log(`📝 Creating complaint for ${student}`);
        
        const [result] = await promisePool.execute(
            `INSERT INTO complaints 
             (student_name, student_id, event, type, description, priority, status) 
             VALUES (?, ?, ?, ?, ?, ?, 'pending')`,
            [student, studentId, event, type, description, priority || 'medium']
        );
        
        res.json({
            success: true,
            message: 'Complaint logged successfully',
            complaint: {
                id: result.insertId,
                student,
                studentId,
                event,
                type,
                description,
                priority,
                status: 'pending',
                created_at: new Date().toISOString()
            }
        });
        
    } catch (error) {
        console.error('❌ Create complaint error:', error);
        res.status(500).json({ 
            success: false, 
            message: error.message 
        });
    }
});

// ============ STAFF - UPDATE COMPLAINT STATUS ============
app.put('/api/staff/complaints/:id/status', protectStaff, async (req, res) => {
    try {
        const staffId = req.staff.id;
        const complaintId = req.params.id;
        const { status } = req.body;
        
        const validStatuses = ['pending', 'processing', 'resolved', 'rejected'];
        if (!validStatuses.includes(status)) {
            return res.status(400).json({
                success: false,
                message: 'Invalid status. Must be: pending, processing, resolved, or rejected'
            });
        }
        
        // ✅ Verify complaint belongs to this staff
        const [check] = await promisePool.execute(
            'SELECT id, assigned_to FROM complaints WHERE id = ?',
            [complaintId]
        );
        
        if (check.length === 0) {
            return res.status(404).json({
                success: false,
                message: 'Complaint not found'
            });
        }
        
        if (check[0].assigned_to !== staffId) {
            return res.status(403).json({
                success: false,
                message: 'You are not authorized to update this complaint'
            });
        }
        
        // ✅ Update status
        await promisePool.execute(
            'UPDATE complaints SET status = ?, updated_at = NOW() WHERE id = ?',
            [status, complaintId]
        );
        
        res.json({
            success: true,
            message: `Complaint status updated to ${status}`,
            status: status
        });
        
    } catch (error) {
        console.error('❌ Update complaint status error:', error);
        res.status(500).json({
            success: false,
            message: error.message
        });
    }
});

// ============ DELETE COMPLAINT ============
app.delete('/api/staff/complaints/:id', protectStaff, async (req, res) => {
    try {
        const { id } = req.params;
        await promisePool.execute('DELETE FROM complaints WHERE id = ?', [id]);
        res.json({ success: true, message: 'Complaint deleted successfully' });
    } catch (error) {
        console.error('❌ Delete complaint error:', error);
        res.status(500).json({ 
            success: false, 
            message: error.message 
        });
    }
});


// ============================================
// ADMIN ROUTES - ADD THIS ENTIRE SECTION
// ============================================

// ============ ADMIN LOGIN ============
app.post('/api/admin/auth/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        console.log('🔑 Admin Login attempt:', email);
        
        if (email === 'admin@campusconnect.pk' && password === 'Admin@123456') {
            const token = jwt.sign(
                { id: 1, role: 'admin' },
                'admin_secret_2025',
                { expiresIn: '7d' }
            );
            
            console.log('✅ Admin login successful!');
            res.json({
                success: true,
                token: token,
                admin: {
                    id: 1,
                    name: 'Super Admin',
                    email: email,
                    role: 'super_admin'
                }
            });
        } else {
            console.log('❌ Invalid admin credentials');
            res.status(401).json({ 
                success: false, 
                message: 'Invalid credentials' 
            });
        }
    } catch (error) {
        console.error('Admin login error:', error);
        res.status(500).json({ success: false, message: error.message });
    }
});

// ============ ADMIN PROTECT MIDDLEWARE ============
const protectAdmin = async (req, res, next) => {
    let token;
    if (req.headers.authorization && req.headers.authorization.startsWith('Bearer')) {
        token = req.headers.authorization.split(' ')[1];
    }
    if (!token) {
        return res.status(401).json({ success: false, message: 'Not authorized' });
    }
    try {
        const decoded = jwt.verify(token, 'admin_secret_2025');
        req.admin = { id: decoded.id };
        next();
    } catch (error) {
        return res.status(401).json({ success: false, message: 'Invalid token' });
    }
};

// ============ ADMIN - GET ALL DATA ============
app.get('/api/admin/universities', protectAdmin, async (req, res) => {
    try {
        const [universities] = await promisePool.execute('SELECT * FROM universities ORDER BY id DESC');
        res.json({ success: true, universities });
    } catch (error) {
        res.json({ success: true, universities: [] });
    }
});

app.get('/api/admin/organizers', protectAdmin, async (req, res) => {
    try {
        const [organizers] = await promisePool.execute('SELECT * FROM organizers ORDER BY id DESC');
        res.json({ success: true, organizers });
    } catch (error) {
        res.json({ success: true, organizers: [] });
    }
});

app.get('/api/admin/staff', protectAdmin, async (req, res) => {
    try {
        const [staff] = await promisePool.execute('SELECT * FROM staff ORDER BY id DESC');
        res.json({ success: true, staff });
    } catch (error) {
        res.json({ success: true, staff: [] });
    }
});

app.get('/api/admin/students', protectAdmin, async (req, res) => {
    try {
        const [students] = await promisePool.execute('SELECT * FROM users WHERE email NOT LIKE "admin@%" ORDER BY id DESC');
        res.json({ success: true, students });
    } catch (error) {
        res.json({ success: true, students: [] });
    }
});

app.get('/api/admin/events', protectAdmin, async (req, res) => {
    try {
        const [events] = await promisePool.execute('SELECT * FROM events ORDER BY id DESC');
        res.json({ success: true, events });
    } catch (error) {
        res.json({ success: true, events: [] });
    }
});

app.get('/api/admin/payments', protectAdmin, async (req, res) => {
    try {
        const [payments] = await promisePool.execute('SELECT * FROM payments ORDER BY id DESC');
        res.json({ success: true, payments });
    } catch (error) {
        res.json({ success: true, payments: [] });
    }
});

app.get('/api/admin/qr', protectAdmin, async (req, res) => {
    try {
        const [tickets] = await promisePool.execute('SELECT * FROM qr_tickets ORDER BY id DESC');
        res.json({ success: true, tickets });
    } catch (error) {
        res.json({ success: true, tickets: [] });
    }
});

app.get('/api/admin/notifications', protectAdmin, async (req, res) => {
    try {
        const [notifications] = await promisePool.execute('SELECT * FROM notifications ORDER BY id DESC');
        res.json({ success: true, notifications });
    } catch (error) {
        res.json({ success: true, notifications: [] });
    }
});

app.get('/api/admin/audit', protectAdmin, async (req, res) => {
    try {
        const [logs] = await promisePool.execute('SELECT * FROM audit_logs ORDER BY id DESC');
        res.json({ success: true, logs });
    } catch (error) {
        res.json({ success: true, logs: [] });
    }
});

app.get('/api/admin/settings', protectAdmin, async (req, res) => {
    try {
        const [settings] = await promisePool.execute('SELECT * FROM admin_settings');
        const settingsObj = {};
        settings.forEach(s => {
            settingsObj[s.setting_key] = s.setting_value;
        });
        res.json({ success: true, settings: settingsObj });
    } catch (error) {
        res.json({ success: true, settings: {} });
    }
});

// ============ ADMIN - CREATE OPERATIONS ============
app.post('/api/admin/universities', protectAdmin, async (req, res) => {
    try {
        const { name, code, abbr, location, email, contact, website, status, color } = req.body;
        const [result] = await promisePool.execute(
            'INSERT INTO universities (name, code, abbr, location, email, contact, website, status, color, bg) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [name, code, abbr, location, email, contact, website, status || 'active', color || '#2563eb', '#dbeafe']
        );
        res.json({ success: true, id: result.insertId, message: 'University created' });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.put('/api/admin/universities/:id', protectAdmin, async (req, res) => {
    try {
        const { name, code, abbr, location, email, contact, website, status, color } = req.body;
        await promisePool.execute(
            'UPDATE universities SET name=?, code=?, abbr=?, location=?, email=?, contact=?, website=?, status=?, color=? WHERE id=?',
            [name, code, abbr, location, email, contact, website, status, color, req.params.id]
        );
        res.json({ success: true, message: 'University updated' });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.delete('/api/admin/universities/:id', protectAdmin, async (req, res) => {
    try {
        await promisePool.execute('DELETE FROM universities WHERE id = ?', [req.params.id]);
        res.json({ success: true, message: 'University deleted' });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.patch('/api/admin/universities/:id/status', protectAdmin, async (req, res) => {
    try {
        const [uni] = await promisePool.execute('SELECT status FROM universities WHERE id = ?', [req.params.id]);
        const newStatus = uni[0]?.status === 'active' ? 'inactive' : 'active';
        await promisePool.execute('UPDATE universities SET status = ? WHERE id = ?', [newStatus, req.params.id]);
        res.json({ success: true, message: `University ${newStatus}`, status: newStatus });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// ============ ADMIN - ORGANIZER OPERATIONS ============
app.post('/api/admin/organizers', protectAdmin, async (req, res) => {
    try {
        const { name, university, email, phone, cnic, status, bio } = req.body;
        const [result] = await promisePool.execute(
            'INSERT INTO organizers (name, university, email, phone, cnic, status, bio) VALUES (?, ?, ?, ?, ?, ?, ?)',
            [name, university, email, phone, cnic, status || 'pending', bio || '']
        );
        res.json({ success: true, id: result.insertId, message: 'Organizer created' });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.put('/api/admin/organizers/:id', protectAdmin, async (req, res) => {
    try {
        const { name, university, email, phone, cnic, status, bio } = req.body;
        await promisePool.execute(
            'UPDATE organizers SET name=?, university=?, email=?, phone=?, cnic=?, status=?, bio=? WHERE id=?',
            [name, university, email, phone, cnic, status, bio, req.params.id]
        );
        res.json({ success: true, message: 'Organizer updated' });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.patch('/api/admin/organizers/:id/status', protectAdmin, async (req, res) => {
    try {
        const { status } = req.body;
        await promisePool.execute('UPDATE organizers SET status = ? WHERE id = ?', [status, req.params.id]);
        res.json({ success: true, message: `Organizer ${status}` });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.delete('/api/admin/organizers/:id', protectAdmin, async (req, res) => {
    try {
        await promisePool.execute('DELETE FROM organizers WHERE id = ?', [req.params.id]);
        res.json({ success: true, message: 'Organizer deleted' });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// ============ ADMIN - STAFF OPERATIONS ============
app.post('/api/admin/staff', protectAdmin, async (req, res) => {
    try {
        const { name, email, role, university, phone, cnic, status } = req.body;
        const [result] = await promisePool.execute(
            'INSERT INTO staff (name, email, role, university, phone, cnic, status) VALUES (?, ?, ?, ?, ?, ?, ?)',
            [name, email, role || 'Staff', university, phone, cnic, status || 'active']
        );
        res.json({ success: true, id: result.insertId, message: 'Staff created' });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.put('/api/admin/staff/:id', protectAdmin, async (req, res) => {
    try {
        const { name, email, role, university, phone, cnic, status } = req.body;
        await promisePool.execute(
            'UPDATE staff SET name=?, email=?, role=?, university=?, phone=?, cnic=?, status=? WHERE id=?',
            [name, email, role, university, phone, cnic, status, req.params.id]
        );
        res.json({ success: true, message: 'Staff updated' });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.delete('/api/admin/staff/:id', protectAdmin, async (req, res) => {
    try {
        await promisePool.execute('DELETE FROM staff WHERE id = ?', [req.params.id]);
        res.json({ success: true, message: 'Staff deleted' });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// ============ ADMIN - NOTIFICATIONS ============
app.post('/api/admin/notifications', protectAdmin, async (req, res) => {
    try {
        const { title, message, type, audience } = req.body;
        const [result] = await promisePool.execute(
            'INSERT INTO notifications (user_id, title, message, type, audience, is_read) VALUES (?, ?, ?, ?, ?, ?)',
            [0, title, message, type || 'general', audience || 'All Users', 0]
        );
        res.json({ success: true, id: result.insertId, message: 'Notification sent' });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.delete('/api/admin/notifications/:id', protectAdmin, async (req, res) => {
    try {
        await promisePool.execute('DELETE FROM notifications WHERE id = ?', [req.params.id]);
        res.json({ success: true, message: 'Notification deleted' });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

app.delete('/api/admin/notifications/all', protectAdmin, async (req, res) => {
    try {
        await promisePool.execute('DELETE FROM notifications');
        res.json({ success: true, message: 'All notifications deleted' });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// ============ ADMIN - AUDIT LOGS ============
app.delete('/api/admin/audit/clear', protectAdmin, async (req, res) => {
    try {
        await promisePool.execute('DELETE FROM audit_logs');
        res.json({ success: true, message: 'Audit logs cleared' });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// ============ ADMIN - SETTINGS ============
app.put('/api/admin/settings', protectAdmin, async (req, res) => {
    try {
        const { key, value } = req.body;
        await promisePool.execute(
            'INSERT INTO admin_settings (setting_key, setting_value) VALUES (?, ?) ON DUPLICATE KEY UPDATE setting_value = ?',
            [key, value, value]
        );
        res.json({ success: true, message: 'Setting updated' });
    } catch (error) {
        res.status(500).json({ success: false, message: error.message });
    }
});

// ✅ Staff page route
app.get('/staff', (req, res) => {
    res.sendFile(path.join(__dirname, 'staff.html'));
});
// ============ STAFF REGISTER ============
app.post('/api/staff/register', async (req, res) => {
    try {
        const { name, email, password, university, phone, staffId, designation } = req.body;
        
        console.log('📝 Staff Registration:', name, email);
        
        // Check if staff already exists
        const [existing] = await promisePool.execute(
            'SELECT * FROM staff WHERE email = ?',
            [email]
        );
        
        if (existing.length > 0) {
            return res.status(400).json({
                success: false,
                error: 'Email already registered'
            });
        }
        
        // ✅ FIXED: Sirf existing columns use karein
        const [result] = await promisePool.execute(
            `INSERT INTO staff 
             (name, email, password, phone, university, role, status) 
             VALUES (?, ?, ?, ?, ?, 'staff', 'active')`,
            [name, email, password, phone, university]
        );
        
        const token = jwt.sign(
            { id: result.insertId, email: email, role: 'staff' },
            JWT_SECRET,
            { expiresIn: '7d' }
        );
        
        res.json({
            success: true,
            message: 'Staff account created successfully!',
            token: token,
            user: {
                id: result.insertId,
                name: name,
                email: email,
                phone: phone,
                university: university,
                staffId: 'STF-' + result.insertId,
                designation: 'Event Coordinator',
                role: 'staff'
            }
        });
        
    } catch (error) {
        console.error('❌ Staff registration error:', error);
        res.status(500).json({
            success: false,
            error: error.message
        });
    }
});
// ============ STAFF LOGIN ============
app.post('/api/staff/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        console.log('📝 Staff Login:', email);
        
        const [staff] = await promisePool.execute(
            'SELECT * FROM staff WHERE email = ?',
            [email]
        );
        
        if (staff.length === 0) {
            return res.status(401).json({
                success: false,
                error: 'Staff not found'
            });
        }
        
        const staffMember = staff[0];
        
        if (password === staffMember.password) {
            const token = jwt.sign(
                { id: staffMember.id, email: staffMember.email, role: 'staff' },
                JWT_SECRET,
                { expiresIn: '7d' }
            );
            
            return res.json({
                success: true,
                token: token,
                user: {
                    id: staffMember.id,
                    name: staffMember.name,
                    email: staffMember.email,
                    phone: staffMember.phone,
                    university: staffMember.university,
                    staffId: 'STF-' + staffMember.id,
                    designation: 'Event Coordinator',
                    role: staffMember.role || 'staff'
                }
            });
        }
        
        return res.status(401).json({
            success: false,
            error: 'Invalid credentials'
        });
        
    } catch (error) {
        console.error('❌ Staff login error:', error);
        res.status(500).json({
            success: false,
            error: error.message
        });
    }
});

// ============================================
// STAFF COMPLAINTS ROUTES - ADD THIS SECTION
// ============================================


// ============ STAFF - UPDATE COMPLAINT STATUS ============
app.put('/api/staff/complaints/:id/status', protectStaff, async (req, res) => {
    try {
        const staffId = req.staff.id;
        const complaintId = req.params.id;
        const { status } = req.body;
        
        const validStatuses = ['pending', 'in_process', 'resolved'];
        if (!validStatuses.includes(status)) {
            return res.status(400).json({
                success: false,
                message: 'Invalid status. Must be: pending, in_process, or resolved'
            });
        }
        
        // ✅ Verify complaint belongs to this staff
        const [check] = await promisePool.execute(
            'SELECT id, assigned_to, student_id, title FROM complaints WHERE id = ?',
            [complaintId]
        );
        
        if (check.length === 0) {
            return res.status(404).json({
                success: false,
                message: 'Complaint not found'
            });
        }
        
        if (check[0].assigned_to !== staffId) {
            return res.status(403).json({
                success: false,
                message: 'You are not authorized to update this complaint'
            });
        }
        
        // ✅ Update status
        await promisePool.execute(
            'UPDATE complaints SET status = ?, updated_at = NOW() WHERE id = ?',
            [status, complaintId]
        );
        
        // ✅ Send notification to student
        if (check[0].student_id) {
            const statusMessages = {
                'pending': '⏳ Your complaint is pending review',
                'in_process': '🔄 Your complaint is being processed',
                'resolved': '✅ Your complaint has been resolved'
            };
            
            await promisePool.execute(
                `INSERT INTO notifications (user_id, title, message, type, is_read) 
                 VALUES (?, ?, ?, ?, ?)`,
                [
                    check[0].student_id,
                    '📋 Complaint Status Updated',
                    `Your complaint "${check[0].title}" is now ${status.replace('_', ' ')}. ${statusMessages[status] || ''}`,
                    'complaint',
                    false
                ]
            );
        }
        
        res.json({
            success: true,
            message: `Complaint status updated to ${status}`,
            status: status
        });
        
    } catch (error) {
        console.error('❌ Update complaint status error:', error);
        res.status(500).json({
            success: false,
            message: error.message
        });
    }
});

// ============ STAFF - RESOLVE COMPLAINT ============
app.put('/api/staff/complaints/:id/resolve', protectStaff, async (req, res) => {
    try {
        const staffId = req.staff.id;
        const complaintId = req.params.id;
        const { resolution } = req.body;
        
        // ✅ Verify complaint belongs to this staff
        const [check] = await promisePool.execute(
            'SELECT id, assigned_to, student_name FROM complaints WHERE id = ?',
            [complaintId]
        );
        
        if (check.length === 0) {
            return res.status(404).json({
                success: false,
                message: 'Complaint not found'
            });
        }
        
        if (check[0].assigned_to !== staffId) {
            return res.status(403).json({
                success: false,
                message: 'You are not authorized to resolve this complaint'
            });
        }
        
        // ✅ Update to resolved
        await promisePool.execute(
            'UPDATE complaints SET status = "resolved", resolution = ?, updated_at = NOW() WHERE id = ?',
            [resolution || 'Resolved by staff', complaintId]
        );
        
        res.json({
            success: true,
            message: 'Complaint resolved successfully',
            status: 'resolved'
        });
        
    } catch (error) {
        console.error('❌ Resolve complaint error:', error);
        res.status(500).json({
            success: false,
            message: error.message
        });
    }
});
// ============ STAFF - ADD COMMENT TO COMPLAINT ============
app.post('/api/staff/complaints/:id/comment', protectStaff, async (req, res) => {
    try {
        const staffId = req.staff.id;
        const complaintId = req.params.id;
        const { comment } = req.body;
        
        if (!comment || comment.trim() === '') {
            return res.status(400).json({
                success: false,
                message: 'Comment is required'
            });
        }
        
        // ✅ Verify complaint belongs to this staff
        const [check] = await promisePool.execute(
            'SELECT id, assigned_to, student_id FROM complaints WHERE id = ?',
            [complaintId]
        );
        
        if (check.length === 0) {
            return res.status(404).json({
                success: false,
                message: 'Complaint not found'
            });
        }
        
        if (check[0].assigned_to !== staffId) {
            return res.status(403).json({
                success: false,
                message: 'You are not authorized to comment on this complaint'
            });
        }
        
        // ✅ Create comments table if not exists
        await promisePool.execute(`
            CREATE TABLE IF NOT EXISTS complaint_comments (
                id INT PRIMARY KEY AUTO_INCREMENT,
                complaint_id INT,
                staff_id INT,
                comment TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (complaint_id) REFERENCES complaints(id) ON DELETE CASCADE,
                FOREIGN KEY (staff_id) REFERENCES staff(id) ON DELETE SET NULL
            )
        `);
        
        // ✅ Add comment
        await promisePool.execute(
            'INSERT INTO complaint_comments (complaint_id, staff_id, comment) VALUES (?, ?, ?)',
            [complaintId, staffId, comment.trim()]
        );
        
        // ✅ Send notification to student
        if (check[0].student_id) {
            await promisePool.execute(
                `INSERT INTO notifications (user_id, title, message, type, is_read) 
                 VALUES (?, ?, ?, ?, ?)`,
                [
                    check[0].student_id,
                    '💬 New Comment on Your Complaint',
                    `Staff has added a comment to your complaint: "${comment.substring(0, 100)}..."`,
                    'complaint',
                    false
                ]
            );
        }
        
        res.json({
            success: true,
            message: 'Comment added successfully'
        });
        
    } catch (error) {
        console.error('❌ Add comment error:', error);
        res.status(500).json({
            success: false,
            message: error.message
        });
    }
});


// ============ STAFF - GET COMPLAINT STATS (Dashboard) ============
app.get('/api/staff/complaints/stats', protectStaff, async (req, res) => {
    try {
        const staffId = req.staff.id;
        
        console.log(`📊 Fetching stats for staff ${staffId}`);
        
        // ✅ Check if complaints table exists
        const [tables] = await promisePool.execute("SHOW TABLES LIKE 'complaints'");
        if (tables.length === 0) {
            return res.json({
                success: true,
                stats: { total: 0, pending: 0, in_process: 0, resolved: 0, rejected: 0, resolved_rate: 0 }
            });
        }
        
        // ✅ Get stats for this staff
        const [stats] = await promisePool.execute(
            `SELECT 
                COUNT(*) as total,
                SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) as pending,
                SUM(CASE WHEN status = 'processing' THEN 1 ELSE 0 END) as in_process,
                SUM(CASE WHEN status = 'resolved' THEN 1 ELSE 0 END) as resolved,
                SUM(CASE WHEN status = 'rejected' THEN 1 ELSE 0 END) as rejected,
                ROUND(
                    (SUM(CASE WHEN status = 'resolved' THEN 1 ELSE 0 END) / NULLIF(COUNT(*), 0)) * 100, 1
                ) as resolved_rate
            FROM complaints
            WHERE assigned_to = ?`,
            [staffId]
        );
        
        console.log(`✅ Stats for staff ${staffId}:`, stats[0]);
        
        res.json({
            success: true,
            stats: stats[0] || { 
                total: 0, 
                pending: 0, 
                in_process: 0, 
                resolved: 0, 
                rejected: 0, 
                resolved_rate: 0 
            }
        });
        
    } catch (error) {
        console.error('❌ Get stats error:', error);
        res.status(500).json({
            success: false,
            message: error.message
        });
    }
});
// ============ STAFF - RECENT COMPLAINTS (Dashboard) ============
app.get('/api/staff/complaints/recent', protectStaff, async (req, res) => {
    try {
        const staffId = req.staff.id;
        const limit = parseInt(req.query.limit) || 5;
        
        const [complaints] = await promisePool.execute(
            `SELECT 
                id,
                student_name,
                title,
                status,
                priority,
                created_at,
                TIMESTAMPDIFF(HOUR, created_at, NOW()) as hours_ago
            FROM complaints
            WHERE assigned_to = ?
            ORDER BY created_at DESC
            LIMIT ?`,
            [staffId, limit]
        );
        
        res.json({
            success: true,
            complaints: complaints
        });
        
    } catch (error) {
        console.error('❌ Get recent complaints error:', error);
        res.status(500).json({
            success: false,
            message: error.message
        });
    }
});

console.log('✅ Staff Complaint Routes Loaded Successfully!');

// ============================================
// CONTACT FORM API
// ============================================

// ============ SUBMIT CONTACT FORM ============
app.post('/api/contact/submit', async (req, res) => {
    try {
        const { name, email, subject, message } = req.body;
        
        console.log('📧 New Contact Message:', { name, email, subject });
        
        if (!name || !email || !subject || !message) {
            return res.status(400).json({
                success: false,
                error: 'All fields are required'
            });
        }
        
        // ✅ Create table if not exists
        await promisePool.execute(`
            CREATE TABLE IF NOT EXISTS contact_messages (
                id INT PRIMARY KEY AUTO_INCREMENT,
                name VARCHAR(255) NOT NULL,
                email VARCHAR(255) NOT NULL,
                subject VARCHAR(255) NOT NULL,
                message TEXT NOT NULL,
                status ENUM('pending', 'read', 'replied') DEFAULT 'pending',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        `);
        
        // ✅ Insert message
        const [result] = await promisePool.execute(
            `INSERT INTO contact_messages (name, email, subject, message, status) 
             VALUES (?, ?, ?, ?, 'pending')`,
            [name, email, subject, message]
        );
        
        // ✅ Send notification to admin (FIXED: user_id = NULL)
        await promisePool.execute(
            `INSERT INTO notifications (user_id, title, message, type, is_read) 
             VALUES (?, ?, ?, ?, ?)`,
            [null, '📧 New Contact Message', `New message from ${name}: ${subject}`, 'contact', false]
        );
        
        res.json({
            success: true,
            message: 'Message sent successfully! We will contact you soon.',
            id: result.insertId
        });
        
    } catch (error) {
        console.error('❌ Contact error:', error);
        res.status(500).json({
            success: false,
            error: error.message
        });
    }
});
// ============ GET ALL CONTACT MESSAGES (Admin) ============
app.get('/api/admin/contact-messages', protectAdmin, async (req, res) => {
    try {
        const [messages] = await promisePool.execute(
            `SELECT * FROM contact_messages ORDER BY created_at DESC`
        );
        
        res.json({
            success: true,
            messages: messages
        });
        
    } catch (error) {
        console.error('❌ Get messages error:', error);
        res.status(500).json({
            success: false,
            error: error.message
        });
    }
});

// ============ UPDATE CONTACT MESSAGE STATUS (Admin) ============
app.put('/api/admin/contact-messages/:id/status', protectAdmin, async (req, res) => {
    try {
        const { id } = req.params;
        const { status } = req.body;
        
        await promisePool.execute(
            `UPDATE contact_messages SET status = ? WHERE id = ?`,
            [status, id]
        );
        
        res.json({
            success: true,
            message: 'Message status updated'
        });
        
    } catch (error) {
        console.error('❌ Update message error:', error);
        res.status(500).json({
            success: false,
            error: error.message
        });
    }
});
// ============================================
// STUDENT COMPLAINT ROUTES
// ============================================

// ============ STUDENT - SUBMIT COMPLAINT ============
app.post('/api/student/complaints', protectStudent, async (req, res) => {
    try {
        const userId = req.user.id;
        const { student_name, student_id, event, type, description, priority } = req.body;
        
        console.log(`📝 New complaint from ${student_name}: ${type}`);
        
        // ✅ Get student's name and roll from database
        const [userData] = await promisePool.execute(
            'SELECT name, roll, university FROM users WHERE id = ?',
            [userId]
        );
        
        const name = student_name || userData[0]?.name || 'Unknown';
        const roll = student_id || userData[0]?.roll || 'N/A';
        const university = userData[0]?.university || '';
        
        const [result] = await promisePool.execute(
            `INSERT INTO complaints 
             (student_name, student_id, event, type, description, priority, status, created_at) 
             VALUES (?, ?, ?, ?, ?, ?, 'pending', NOW())`,
            [name, roll, event, type, description, priority || 'medium']
        );
        
        // ✅ Send notification to staff (user_id = 0 means all staff)
        await promisePool.execute(
            `INSERT INTO notifications (user_id, title, message, type, is_read, created_at) 
             VALUES (?, ?, ?, ?, ?, NOW())`,
            [
                0,
                '📢 New Complaint from ' + name,
                `New complaint: "${type}" for ${event}`,
                'complaint',
                false
            ]
        );
        
        res.json({
            success: true,
            message: 'Complaint submitted successfully! Staff will review it.',
            id: result.insertId,
            complaint: {
                id: result.insertId,
                student_name: name,
                student_id: roll,
                event: event,
                type: type,
                description: description,
                priority: priority || 'medium',
                status: 'pending',
                created_at: new Date().toISOString()
            }
        });
        
    } catch (error) {
        console.error('❌ Student complaint error:', error);
        res.status(500).json({ 
            success: false, 
            message: error.message 
        });
    }
});

// ============ STUDENT - GET MY COMPLAINTS ============
app.get('/api/student/complaints', protectStudent, async (req, res) => {
    try {
        const userId = req.user.id;
        
        const [userData] = await promisePool.execute(
            'SELECT roll FROM users WHERE id = ?',
            [userId]
        );
        
        const roll = userData[0]?.roll || '';
        
        const [complaints] = await promisePool.execute(
            `SELECT 
                id,
                student_name,
                student_id,
                event,
                type,
                description,
                priority,
                status,
                resolution,
                created_at,
                updated_at
             FROM complaints 
             WHERE student_id = ?
             ORDER BY created_at DESC`,
            [roll]
        );
        
        res.json({
            success: true,
            complaints: complaints
        });
        
    } catch (error) {
        console.error('❌ Get student complaints error:', error);
        res.json({ success: true, complaints: [] });
    }
});
// ============ START SERVER ============


app.listen(PORT, () => {
    console.log(`\n🎓 Student Server running on http://localhost:${PORT}`);
    console.log(`📍 Student API URL: http://localhost:${PORT}/api/student`);
    console.log(`📍 Organizer API URL: http://localhost:${PORT}/api/organizer`);
    console.log(`📍 Admin API URL: http://localhost:${PORT}/api/admin`);  
    console.log(`\n✅ Ready to accept requests!\n`);
    console.log(`\n🌐 Open in browser: http://localhost:${PORT}`);
});

module.exports = app;