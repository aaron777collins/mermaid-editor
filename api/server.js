const express = require('express');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const cors = require('cors');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3456;

// Middleware
app.use(cors());
app.use(express.json());

// Database setup
const db = new Database(path.join(__dirname, 'data', 'mermaid.db'));

// Initialize tables
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    token TEXT UNIQUE NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    expires_at DATETIME NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id)
  );

  CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
  );

  CREATE TABLE IF NOT EXISTS versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    code TEXT NOT NULL,
    branch TEXT DEFAULT 'main',
    parent_id INTEGER,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects(id),
    FOREIGN KEY (parent_id) REFERENCES versions(id)
  );
`);

// Auth middleware
function authenticate(req, res, next) {
  const token = req.headers.authorization?.replace('Bearer ', '');
  if (!token) {
    return res.status(401).json({ error: 'No token provided' });
  }

  const session = db.prepare(`
    SELECT s.*, u.id as user_id, u.username
    FROM sessions s
    JOIN users u ON s.user_id = u.id
    WHERE s.token = ? AND s.expires_at > datetime('now')
  `).get(token);

  if (!session) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }

  req.user = { id: session.user_id, username: session.username };
  next();
}

// ============ AUTH ROUTES ============

// Login
app.post('/api/login', (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.status(400).json({ error: 'Username and password required' });
  }

  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);

  if (!user || !bcrypt.compareSync(password, user.password_hash)) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  // Create session token
  const token = crypto.randomBytes(32).toString('hex');
  const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000); // 30 days

  db.prepare('INSERT INTO sessions (user_id, token, expires_at) VALUES (?, ?, ?)').run(
    user.id, token, expiresAt.toISOString()
  );

  res.json({ token, username: user.username, userId: user.id });
});

// Logout
app.post('/api/logout', authenticate, (req, res) => {
  const token = req.headers.authorization?.replace('Bearer ', '');
  db.prepare('DELETE FROM sessions WHERE token = ?').run(token);
  res.json({ success: true });
});

// Get current user
app.get('/api/me', authenticate, (req, res) => {
  res.json({ userId: req.user.id, username: req.user.username });
});

// ============ PROJECT ROUTES ============

// List projects
app.get('/api/projects', authenticate, (req, res) => {
  const projects = db.prepare(`
    SELECT p.*,
      (SELECT COUNT(*) FROM versions WHERE project_id = p.id) as version_count,
      (SELECT code FROM versions WHERE project_id = p.id ORDER BY created_at DESC LIMIT 1) as latest_code
    FROM projects p
    WHERE p.user_id = ?
    ORDER BY p.updated_at DESC
  `).all(req.user.id);

  res.json(projects);
});

// Create project
app.post('/api/projects', authenticate, (req, res) => {
  const { name, code } = req.body;

  if (!name) {
    return res.status(400).json({ error: 'Project name required' });
  }

  const result = db.prepare('INSERT INTO projects (user_id, name) VALUES (?, ?)').run(req.user.id, name);
  const projectId = result.lastInsertRowid;

  // Create initial version
  const initialCode = code || 'graph TD\n    A[Start] --> B[End]';
  db.prepare('INSERT INTO versions (project_id, code, branch) VALUES (?, ?, ?)').run(projectId, initialCode, 'main');

  const project = db.prepare('SELECT * FROM projects WHERE id = ?').get(projectId);
  res.json(project);
});

// Get project with versions
app.get('/api/projects/:id', authenticate, (req, res) => {
  const project = db.prepare('SELECT * FROM projects WHERE id = ? AND user_id = ?').get(req.params.id, req.user.id);

  if (!project) {
    return res.status(404).json({ error: 'Project not found' });
  }

  const versions = db.prepare('SELECT * FROM versions WHERE project_id = ? ORDER BY created_at ASC').all(project.id);

  res.json({ ...project, versions });
});

// Update project name
app.put('/api/projects/:id', authenticate, (req, res) => {
  const { name } = req.body;
  const project = db.prepare('SELECT * FROM projects WHERE id = ? AND user_id = ?').get(req.params.id, req.user.id);

  if (!project) {
    return res.status(404).json({ error: 'Project not found' });
  }

  db.prepare('UPDATE projects SET name = ?, updated_at = datetime("now") WHERE id = ?').run(name, project.id);
  res.json({ success: true });
});

// Delete project
app.delete('/api/projects/:id', authenticate, (req, res) => {
  const project = db.prepare('SELECT * FROM projects WHERE id = ? AND user_id = ?').get(req.params.id, req.user.id);

  if (!project) {
    return res.status(404).json({ error: 'Project not found' });
  }

  db.prepare('DELETE FROM versions WHERE project_id = ?').run(project.id);
  db.prepare('DELETE FROM projects WHERE id = ?').run(project.id);

  res.json({ success: true });
});

// ============ VERSION ROUTES ============

// Add version to project
app.post('/api/projects/:id/versions', authenticate, (req, res) => {
  const { code, branch, parentId } = req.body;
  const project = db.prepare('SELECT * FROM projects WHERE id = ? AND user_id = ?').get(req.params.id, req.user.id);

  if (!project) {
    return res.status(404).json({ error: 'Project not found' });
  }

  // Check if code has changed from latest version
  const latest = db.prepare('SELECT code FROM versions WHERE project_id = ? ORDER BY created_at DESC LIMIT 1').get(project.id);
  if (latest && latest.code === code) {
    return res.json({ skipped: true, message: 'No changes detected' });
  }

  const result = db.prepare('INSERT INTO versions (project_id, code, branch, parent_id) VALUES (?, ?, ?, ?)').run(
    project.id, code, branch || 'main', parentId || null
  );

  db.prepare("UPDATE projects SET updated_at = datetime('now') WHERE id = ?").run(project.id);

  const version = db.prepare('SELECT * FROM versions WHERE id = ?').get(result.lastInsertRowid);
  res.json(version);
});

// Create branch from version
app.post('/api/versions/:id/branch', authenticate, (req, res) => {
  const { branchName } = req.body;
  const version = db.prepare(`
    SELECT v.*, p.user_id
    FROM versions v
    JOIN projects p ON v.project_id = p.id
    WHERE v.id = ? AND p.user_id = ?
  `).get(req.params.id, req.user.id);

  if (!version) {
    return res.status(404).json({ error: 'Version not found' });
  }

  const result = db.prepare('INSERT INTO versions (project_id, code, branch, parent_id) VALUES (?, ?, ?, ?)').run(
    version.project_id, version.code, branchName, version.id
  );

  const newVersion = db.prepare('SELECT * FROM versions WHERE id = ?').get(result.lastInsertRowid);
  res.json(newVersion);
});

// Health check
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', timestamp: new Date().toISOString() });
});

// Start server
app.listen(PORT, () => {
  console.log(`Mermaid API running on port ${PORT}`);
});
