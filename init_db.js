const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');
const fs = require('fs');

if (!fs.existsSync('./static/qrcode')) fs.mkdirSync('./static/qrcode', { recursive: true });
if (!fs.existsSync('./contracts')) fs.mkdirSync('./contracts', { recursive: true });

const db = new sqlite3.Database('./database.db');

db.serialize(() => {
    db.run(`CREATE TABLE IF NOT EXISTS USERS (
        id_user INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, password TEXT NOT NULL, role TEXT NOT NULL
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS LAPTOP (
        id_laptop INTEGER PRIMARY KEY AUTOINCREMENT, merk_tipe TEXT NOT NULL, harga_sewa DECIMAL NOT NULL, status TEXT NOT NULL
    )`);

    // TABEL TRANSAKSI DIUPDATE (Ada Metode Pembayaran)
    db.run(`CREATE TABLE IF NOT EXISTS TRANSAKSI (
        id_transaksi INTEGER PRIMARY KEY AUTOINCREMENT,
        id_user INTEGER, id_laptop INTEGER, nama_penyewa TEXT NOT NULL,
        nik TEXT NOT NULL, no_hp TEXT NOT NULL, alamat TEXT NOT NULL,
        durasi INTEGER NOT NULL, tgl_sewa DATE DEFAULT CURRENT_DATE,
        total_bayar DECIMAL NOT NULL,
        metode_pembayaran TEXT NOT NULL, /* BARU: Cash/VA/QRIS */
        status_bayar TEXT NOT NULL, /* BARU: Lunas/Pending */
        FOREIGN KEY(id_user) REFERENCES USERS(id_user), FOREIGN KEY(id_laptop) REFERENCES LAPTOP(id_laptop)
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS KONTRAK_DIGITAL (
        id_kontrak INTEGER PRIMARY KEY AUTOINCREMENT, id_transaksi INTEGER, file_path TEXT NOT NULL, digital_hash TEXT NOT NULL,
        FOREIGN KEY(id_transaksi) REFERENCES TRANSAKSI(id_transaksi)
    )`);

    // TABEL BARU: LOG KEAMANAN (Untuk Simulasi Bug Bounty / Pentest)
    db.run(`CREATE TABLE IF NOT EXISTS SECURITY_LOGS (
        id_log INTEGER PRIMARY KEY AUTOINCREMENT,
        waktu DATETIME DEFAULT CURRENT_TIMESTAMP,
        jenis_ancaman TEXT,
        deskripsi TEXT
    )`);

    const adminPw = bcrypt.hashSync('admin123', 10);
    const kasirPw = bcrypt.hashSync('kasir123', 10);
    db.run(`INSERT OR IGNORE INTO USERS (username, password, role) VALUES (?, ?, ?)`, ['admin', adminPw, 'admin']);
    db.run(`INSERT OR IGNORE INTO USERS (username, password, role) VALUES (?, ?, ?)`, ['kasir', kasirPw, 'kasir']);
    db.run(`INSERT OR IGNORE INTO LAPTOP (merk_tipe, harga_sewa, status) VALUES (?, ?, ?)`, ['Lenovo ThinkPad T490', 150000, 'Tersedia']);
    db.run(`INSERT OR IGNORE INTO LAPTOP (merk_tipe, harga_sewa, status) VALUES (?, ?, ?)`, ['MacBook Pro M1', 300000, 'Tersedia']);

    console.log("Database Diperbarui: Mendukung Multi-Payment & Security Log ✅");
});
db.close();