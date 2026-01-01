import express from 'express'
import db from './db.js'

const app = express()
app.use(express.json())

app.use(async (req, res, next) => {
  const userId = req.headers['x-user-id']

  if (!userId) return next()

  const [rows] = await db.query(
    'SELECT * FROM users WHERE id = ?',
    [userId]
  )

  if (rows.length === 0) {
    return res.status(401).json({ message: 'User not found' })
  }

  const user = rows[0]
  req.user = user

  // ❌ BLOCK REVOKED
  if (user.status === 'revoked') {
    return res.status(403).json({
      ui_state: 'revoked',
      ui_message: 'You need a new invite to rejoin'
    })
  }

  // ⏳ WAITING: hanya boleh akses /me
  if (
    user.status === 'waiting_approval' &&
    req.path !== '/me'
  ) {
    return res.status(403).json({
      ui_state: 'waiting',
      ui_message: 'Waiting for approval from inviter'
    })
  }

  next()
})

/* ======================
   HEALTH CHECK
====================== */
app.get('/', async (req, res) => {
  try {
    await db.query('SELECT 1')
    res.send('Server + DB connected 🚀')
  } catch (err) {
    res.status(500).send('DB error')
  }
})

/* ======================
   MIDDLEWARE
====================== */
const requireActiveUser = async (req, res, next) => {
  const userId = req.headers['x-user-id']

  if (!userId) {
    return res.status(401).json({ message: 'Unauthorized' })
  }

  const [users] = await db.query(
    'SELECT status FROM users WHERE id = ?',
    [userId]
  )

  if (users.length === 0) {
    return res.status(401).json({ message: 'User not found' })
  }

  if (users[0].status !== 'active') {
    return res.status(403).json({
      message: 'Access denied',
      status: users[0].status
    })
  }

  req.userId = userId
  next()
}

/* ======================
   INVITE RESPOND
   (ACCEPT / REJECT)
====================== */
app.post('/invite/respond', requireActiveUser, async (req, res) => {
  const { code, action } = req.body

  if (!code || !['accept', 'reject'].includes(action)) {
    return res.status(400).json({ message: 'Invalid request' })
  }

  const [invites] = await db.query(
    'SELECT * FROM invite_codes WHERE code = ?',
    [code]
  )

  if (invites.length === 0) {
    return res.status(404).json({ message: 'Invite not found' })
  }

  const invite = invites[0]

  if (invite.status !== 'pending') {
    return res.status(400).json({ message: 'Invite not pending' })
  }

  if (!invite.used_by_user_id) {
    return res.status(400).json({ message: 'Invite not used yet' })
  }

  const [users] = await db.query(
    'SELECT * FROM users WHERE id = ?',
    [invite.used_by_user_id]
  )

  if (users.length === 0) {
    return res.status(404).json({ message: 'User not found' })
  }

  const user = users[0]

  if (user.status !== 'waiting_approval') {
    return res.status(400).json({ message: 'User not eligible' })
  }

  // ACCEPT
  if (action === 'accept') {
    await db.query(
      "UPDATE users SET status = 'active' WHERE id = ?",
      [user.id]
    )

    await db.query(
      "UPDATE invite_codes SET status = 'used' WHERE id = ?",
      [invite.id]
    )

    return res.json({ message: 'Invite accepted' })
  }

  // REJECT
  await db.query(
    "UPDATE users SET status = 'rejected' WHERE id = ?",
    [user.id]
  )

  await db.query(
    `UPDATE invite_codes
     SET status = 'unused',
         used_by_user_id = NULL
     WHERE id = ?`,
    [invite.id]
  )

  res.json({ message: 'Invite rejected' })
})

app.get('/me', async (req, res) => {
  const userId = req.headers['x-user-id']

  if (!userId) {
    return res.status(401).json({ message: 'Unauthorized' })
  }

  const [users] = await db.query(
    `SELECT 
      id,
      email,
      phone,
      status,
      email_verified_at,
      phone_verified_at,
      created_at
     FROM users
     WHERE id = ?`,
    [userId]
  )

  if (users.length === 0) {
    return res.status(404).json({ message: 'User not found' })
  }

  const user = users[0]

  let ui_state = 'blocked'
  let ui_message = ''

  switch (user.status) {
    case 'pending_verification':
      ui_state = 'verify'
      ui_message = 'Please verify your email and phone'
      break

    case 'waiting_approval':
      ui_state = 'waiting'
      ui_message = 'Waiting for approval from inviter'
      break

    case 'active':
      ui_state = 'active'
      ui_message = 'Welcome'
      break

    case 'rejected':
      ui_state = 'rejected'
      ui_message = 'Your invite was rejected'
      break

    case 'revoked':
      ui_state = 'revoked'
      ui_message = 'You need a new invite to rejoin'
      break
  }

  res.json({
    user,
    ui_state,
    ui_message
  })
})

app.post('/invite/revoke', requireActiveUser, async (req, res) => {
  const { code } = req.body

  if (!code) {
    return res.status(400).json({ message: 'Invite code required' })
  }

  const [invites] = await db.query(
    'SELECT * FROM invite_codes WHERE code = ?',
    [code]
  )

  if (invites.length === 0) {
    return res.status(404).json({ message: 'Invite not found' })
  }

  const invite = invites[0]

  // pastikan yang revoke adalah owner invite
  if (invite.owner_user_id != req.userId) {
    return res.status(403).json({ message: 'Not your invite' })
  }

  if (invite.status !== 'used') {
    return res.status(400).json({ message: 'Invite not active' })
  }

  // revoke user
  await db.query(
    "UPDATE users SET status = 'revoked' WHERE id = ?",
    [invite.used_by_user_id]
  )

  // reset invite
  await db.query(
    `UPDATE invite_codes
     SET status = 'unused',
         used_by_user_id = NULL
     WHERE id = ?`,
    [invite.id]
  )

  res.json({ message: 'User revoked successfully' })
})


/* ======================
   LIST PENDING INVITES
====================== */
app.get('/invites/pending', requireActiveUser, async (req, res) => {
  const inviterId = req.userId

  const [rows] = await db.query(`
    SELECT 
      i.code,
      u.id AS user_id,
      u.email,
      u.phone,
      u.status
    FROM invite_codes i
    JOIN users u ON u.id = i.used_by_user_id
    WHERE 
      i.owner_user_id = ?
      AND i.status = 'pending'
      AND u.status = 'waiting_approval'
  `, [inviterId])

  res.json({ pending: rows })
})

app.post('/invite/use', async (req, res) => {
  const { code, email, phone } = req.body

  if (!code || !email || !phone) {
    return res.status(400).json({ message: 'Missing data' })
  }

  // 1. cek invite
  const [invites] = await db.query(
    `SELECT * FROM invite_codes WHERE code = ?`,
    [code]
  )

  if (invites.length === 0) {
    return res.status(404).json({ message: 'Invalid invite code' })
  }

  const invite = invites[0]

  if (invite.status !== 'unused') {
    return res.status(400).json({ message: 'Invite already used' })
  }

  if (invite.expires_at && new Date(invite.expires_at) < new Date()) {
    return res.status(400).json({ message: 'Invite expired' })
  }

  // 2. buat user baru
  const [result] = await db.query(
    `INSERT INTO users (email, phone, status)
     VALUES (?, ?, 'pending_verification')`,
    [email, phone]
  )

  const userId = result.insertId

  // 3. lock invite ke user
  await db.query(
    `UPDATE invite_codes
     SET status = 'pending',
         used_by_user_id = ?
     WHERE id = ?`,
    [userId, invite.id]
  )

  res.json({
    message: 'Invite used successfully',
    user_id: userId,
    next_step: 'verify_email_and_phone'
  })
})

app.post('/verify/email', async (req, res) => {
  const { email } = req.body

  if (!email) {
    return res.status(400).json({ message: 'Email required' })
  }

  const [users] = await db.query(
    'SELECT * FROM users WHERE email = ?',
    [email]
  )

  if (users.length === 0) {
    return res.status(404).json({ message: 'User not found' })
  }

  const user = users[0]

  await db.query(
    'UPDATE users SET email_verified_at = NOW() WHERE id = ?',
    [user.id]
  )

  // kalau phone juga sudah verified → naik status
  if (user.phone_verified_at) {
    await db.query(
      "UPDATE users SET status = 'waiting_approval' WHERE id = ?",
      [user.id]
    )
  }

  res.json({ message: 'Email verified' })
})

app.post('/verify/phone', async (req, res) => {
  const { phone } = req.body

  if (!phone) {
    return res.status(400).json({ message: 'Phone required' })
  }

  const [users] = await db.query(
    'SELECT * FROM users WHERE phone = ?',
    [phone]
  )

  if (users.length === 0) {
    return res.status(404).json({ message: 'User not found' })
  }

  const user = users[0]

  await db.query(
    'UPDATE users SET phone_verified_at = NOW() WHERE id = ?',
    [user.id]
  )

  // kalau email juga sudah verified → naik status
  if (user.email_verified_at) {
    await db.query(
      "UPDATE users SET status = 'waiting_approval' WHERE id = ?",
      [user.id]
    )
  }

  res.json({ message: 'Phone verified' })
})

/* yogazsatria /
/* ======================
   START SERVER
====================== */
app.listen(3000, () => {
  console.log('Server running at http://localhost:3000')
})
