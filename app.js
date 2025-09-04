const express = require('express')
const {open} = require('sqlite')
const sqlite3 = require('sqlite3')
const path = require('path')
const bcrypt = require('bcrypt')
const jwt = require('jsonwebtoken')

const app = express()
app.use(express.json())

const JWT_SECRET = 'MY_SECRET_KEY' // secret key for JWT
const DB_PATH = path.join(__dirname, 'twitterClone.db')
let db = null

// Initialize DB and Server
const initDbAndServer = async () => {
  try {
    db = await open({filename: DB_PATH, driver: sqlite3.Database})
    app.listen(3000, '0.0.0.0', () => {
      console.log('Server running at http://localhost:3000')
    })
  } catch (error) {
    console.error('DB connection failed:', error)
    process.exit(1)
  }
}
initDbAndServer()

// -------------------- Health Check --------------------
app.get('/ping', (req, res) => res.send('pong'))

// -------------------- API 1: Register User --------------------
app.post('/register/', async (req, res) => {
  try {
    const {username, password, name, gender} = req.body
    if (!username || !password || !name || !gender)
      return res.status(400).send('Missing fields')

    if (password.length < 6)
      return res.status(400).send('Password is too short')

    const existingUser = await db.get(
      `SELECT * FROM user WHERE username = ?`,
      username,
    )
    if (existingUser) return res.status(400).send('User already exists')

    const hashedPassword = await bcrypt.hash(password, 10)
    await db.run(
      `INSERT INTO user (username, password, name, gender) VALUES (?, ?, ?, ?)`,
      username,
      hashedPassword,
      name,
      gender,
    )

    res.status(200).send('User created successfully')
  } catch (err) {
    console.error('Register API error:', err)
    res.status(500).send('Server error')
  }
})

// -------------------- API 2: Login User --------------------
app.post('/login/', async (req, res) => {
  try {
    const {username, password} = req.body
    if (!username || !password) return res.status(400).send('Missing fields')

    const user = await db.get(`SELECT * FROM user WHERE username = ?`, username)
    if (!user) return res.status(400).send('Invalid user')

    const isPasswordValid = await bcrypt.compare(password, user.password)
    if (!isPasswordValid) return res.status(400).send('Invalid password')

    const payload = {userId: user.user_id, username: user.username}
    const token = jwt.sign(payload, JWT_SECRET)

    res.status(200).send({jwtToken: token})
  } catch (err) {
    console.error('Login API error:', err)
    res.status(500).send('Server error')
  }
})

// -------------------- JWT Authentication Middleware --------------------
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization']
  if (!authHeader) return res.status(401).send('Invalid JWT Token')

  const token = authHeader.split(' ')[1] // Authorization: Bearer <token>
  if (!token) return res.status(401).send('Invalid JWT Token')

  try {
    const payload = jwt.verify(token, JWT_SECRET)
    req.user = payload // attach user info to request
    next()
  } catch (err) {
    return res.status(401).send('Invalid JWT Token')
  }
}
