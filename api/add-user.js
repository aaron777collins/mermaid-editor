const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const path = require('path');

const db = new Database(path.join(__dirname, 'data', 'mermaid.db'));

// Initialize users table if not exists
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );
`);

const username = process.argv[2];
const password = process.argv[3];

if (!username || !password) {
  console.log('Usage: node add-user.js <username> <password>');
  process.exit(1);
}

// Check if user exists
const existing = db.prepare('SELECT id FROM users WHERE username = ?').get(username);
if (existing) {
  // Update password
  const hash = bcrypt.hashSync(password, 10);
  db.prepare('UPDATE users SET password_hash = ? WHERE username = ?').run(hash, username);
  console.log(`Updated password for user: ${username}`);
} else {
  // Create user
  const hash = bcrypt.hashSync(password, 10);
  db.prepare('INSERT INTO users (username, password_hash) VALUES (?, ?)').run(username, hash);
  console.log(`Created user: ${username}`);
}

db.close();
