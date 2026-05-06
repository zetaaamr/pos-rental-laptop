const express = require('express');
const session = require('express-session');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');
const crypto = require('crypto');
const qrcode = require('qrcode');
const puppeteer = require('puppeteer');
const path = require('path');
const ejs = require('ejs');
const fs = require('fs');

const app = express();
const db = new sqlite3.Database('./database.db');

// Konfigurasi Express
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.urlencoded({ extended: true }));
app.use('/static', express.static(path.join(__dirname, 'static')));

// Konfigurasi Session Aman
app.use(session({
    secret: 'S3cur3_N0d3_K3y_!@#',
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, secure: false } // Set secure: true jika pakai HTTPS
}));

// Middleware Notifikasi (Flash message manual)
app.use((req, res, next) => {
    res.locals.user = req.session.user || null;
    res.locals.message = req.session.message;
    delete req.session.message;
    next();
});

// --- MIDDLEWARE RBAC (Secure-by-Design) ---
const requireLogin = (req, res, next) => {
    if (!req.session.user) {
        req.session.message = { type: 'warning', text: 'Silakan login terlebih dahulu.' };
        return res.redirect('/');
    }
    next();
};

const requireRole = (role) => {
    return (req, res, next) => {
        if (req.session.user.role !== role) {
            req.session.message = { type: 'danger', text: 'Akses ditolak (Broken Access Control Prevention).' };
            return res.redirect('/dashboard');
        }
        next();
    };
};

// --- ROUTES ---

// 1. LOGIN
app.get('/', (req, res) => res.render('login'));

app.post('/login', (req, res) => {
    const { username, password } = req.body;
    // Prepared Statement Anti SQL-Injection
    db.get(`SELECT * FROM USERS WHERE username = ?`, [username], (err, user) => {
        if (user && bcrypt.compareSync(password, user.password)) {
            req.session.user = { id: user.id_user, username: user.username, role: user.role };
            res.redirect('/dashboard');
        } else {
            req.session.message = { type: 'danger', text: 'Username atau Password salah!' };
            res.redirect('/');
        }
    });
});

// 2. LOGOUT
app.get('/logout', (req, res) => {
    req.session.destroy();
    res.redirect('/');
});

// 3. DASHBOARD
app.get('/dashboard', requireLogin, (req, res) => {
    db.all(`SELECT * FROM LAPTOP`, [], (err, laptops) => {
        if (req.session.user.role === 'admin') {
            db.all(`
                SELECT T.id_transaksi, T.nama_penyewa, L.merk_tipe, T.total_bayar, T.tgl_sewa, K.file_path 
                FROM TRANSAKSI T
                JOIN LAPTOP L ON T.id_laptop = L.id_laptop
                LEFT JOIN KONTRAK_DIGITAL K ON T.id_transaksi = K.id_transaksi
                ORDER BY T.id_transaksi DESC
            `, [], (err, laporan) => {
                res.render('dashboard', { laptops, laporan });
            });
        } else {
            res.render('dashboard', { laptops, laporan: [] });
        }
    });
});

// 4. KEMBALIKAN LAPTOP (KASIR ONLY)
app.get('/kembalikan/:id', requireLogin, requireRole('kasir'), (req, res) => {
    db.run(`UPDATE LAPTOP SET status = 'Tersedia' WHERE id_laptop = ?`, [req.params.id], function(err) {
        req.session.message = { type: 'success', text: 'Laptop berhasil dikembalikan!' };
        res.redirect('/dashboard');
    });
});

// 5. TRANSAKSI (KASIR ONLY)
app.get('/transaksi', requireLogin, requireRole('kasir'), (req, res) => {
    db.all(`SELECT * FROM LAPTOP WHERE status = 'Tersedia'`, [], (err, laptops) => {
        res.render('transaksi', { laptops });
    });
});

// ... (Kode sebelumnya tetap sama, cari bagian ini lalu timpa) ...

app.post('/transaksi', requireLogin, requireRole('kasir'), (req, res) => {
    const { id_laptop, nama, nik, no_hp, alamat, durasi, metode_pembayaran, no_seri_uang } = req.body;
    
    // 1. SIMULASI DETEKSI UANG PALSU (Sesuai Permintaan Dosen)
    if (metode_pembayaran === 'Cash' && no_seri_uang.toUpperCase() === 'PALSU100K') {
        // Catat ke Log Keamanan sebagai "Fraud Attempt"
        db.run(`INSERT INTO SECURITY_LOGS (jenis_ancaman, deskripsi) VALUES (?, ?)`, 
            ['Counterfeit Money', `Terdeteksi percobaan pembayaran dengan uang palsu (No Seri: ${no_seri_uang}) oleh kasir ${req.session.user.username}`]);
        
        req.session.message = { type: 'danger', text: '🚨 TRANSAKSI DITOLAK: Sensor mendeteksi Uang Kertas Rp 100.000 PALSU!' };
        return res.redirect('/transaksi');
    }

    // 2. SIMULASI BUG BOUNTY (Deteksi XSS di input Nama)
    if (nama.includes('<script>') || nama.includes('SELECT *')) {
        db.run(`INSERT INTO SECURITY_LOGS (jenis_ancaman, deskripsi) VALUES (?, ?)`, 
            ['Injection Attempt (XSS/SQLi)', `Terdeteksi payload berbahaya: ${nama}`]);
    }

    if (!/^\d{16}$/.test(nik)) {
        req.session.message = { type: 'danger', text: 'NIK harus 16 digit angka!' };
        return res.redirect('/transaksi');
    }

    db.get(`SELECT harga_sewa, merk_tipe FROM LAPTOP WHERE id_laptop = ?`, [id_laptop], (err, laptop) => {
        const total_bayar = laptop.harga_sewa * parseInt(durasi);
        const tgl_sewa = new Date().toISOString().split('T')[0];
        const status_bayar = metode_pembayaran === 'Cash' ? 'Lunas' : 'Menunggu Konfirmasi';

        // Insert Transaksi (Ditambah metode pembayaran)
        db.run(`INSERT INTO TRANSAKSI (id_user, id_laptop, nama_penyewa, nik, no_hp, alamat, durasi, total_bayar, tgl_sewa, metode_pembayaran, status_bayar) 
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, 
                [req.session.user.id, id_laptop, nama, nik, no_hp, alamat, durasi, total_bayar, tgl_sewa, metode_pembayaran, status_bayar], 
                async function(err) {
            
            const id_transaksi = this.lastID;
            db.run(`UPDATE LAPTOP SET status = 'Disewa' WHERE id_laptop = ?`, [id_laptop]);

            await generatePDFKontrak({ id_transaksi, nama, nik, no_hp, alamat, durasi, total_bayar, merk_tipe: laptop.merk_tipe, tgl_sewa });

            req.session.message = { type: 'success', text: `Transaksi Berhasil! (${metode_pembayaran} - ${status_bayar}). PDF Kontrak Dibuat!` };
            res.redirect('/dashboard');
        });
    });
});

// 6. DOWNLOAD PDF
app.get('/download/:id', requireLogin, (req, res) => {
    db.get(`SELECT file_path FROM KONTRAK_DIGITAL WHERE id_transaksi = ?`, [req.params.id], (err, row) => {
        if (row && fs.existsSync(row.file_path)) {
            res.download(row.file_path);
        } else {
            res.status(404).send('File tidak ditemukan');
        }
    });
});

// --- FUNGSI GENERATOR PDF & HASHING ---
async function generatePDFKontrak(data) {
    // 1. Render template awal untuk di-hash
    const htmlString = await ejs.renderFile(path.join(__dirname, 'views/kontrak.ejs'), { data, hash: null, qrPath: null });
    
    // 2. Generate SHA-256 Hash
    const hash = crypto.createHash('sha256').update(htmlString).digest('hex');
    
    // 3. Generate QR Code
    const qrFilename = `qr_${data.id_transaksi}.png`;
    const qrPath = path.join(__dirname, `static/qrcode/${qrFilename}`);
    await qrcode.toFile(qrPath, hash);

    // 4. Render ulang dengan Hash & QR
    const finalHtml = await ejs.renderFile(path.join(__dirname, 'views/kontrak.ejs'), { 
        data, hash, qrPath: `http://localhost:3000/static/qrcode/${qrFilename}` 
    });

    // 5. Cetak PDF dengan Puppeteer
    const pdfPath = path.join(__dirname, `contracts/Kontrak_TRX${data.id_transaksi}.pdf`);
    const browser = await puppeteer.launch();
    const page = await browser.newPage();
    await page.setContent(finalHtml, { waitUntil: 'networkidle0' });
    await page.pdf({ path: pdfPath, format: 'A4', margin: { top: '20px', bottom: '20px' } });
    await browser.close();

    // 6. Simpan ke Database
    db.run(`INSERT INTO KONTRAK_DIGITAL (id_transaksi, file_path, digital_hash) VALUES (?, ?, ?)`, 
            [data.id_transaksi, pdfPath, hash]);
}

// Jalankan Server
app.listen(3000, () => {
    console.log('🚀 Server berjalan di http://localhost:3000');
});