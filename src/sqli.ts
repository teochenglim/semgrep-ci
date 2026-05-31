import express, { Request, Response } from 'express'
import { Pool } from 'pg'

const app = express()
const pool = new Pool()

// ── caught by p/sql-injection taint (req.params → pool.query) ────────────────
app.get('/users/:id', async (req: Request, res: Response) => {
    const id = req.params.id
    const result = await pool.query(`SELECT * FROM users WHERE id = ${id}`)
    res.json(result.rows)
})

// ── caught by p/sql-injection taint (req.query → pool.query) ─────────────────
app.get('/users', async (req: Request, res: Response) => {
    const name = req.query.name as string
    const result = await pool.query('SELECT * FROM users WHERE name = \'' + name + '\'')
    res.json(result.rows)
})

// ── caught by custom rule: sqli-ts-pg-template-literal ───────────────────────
async function getUser(id: string) {
    return pool.query(`SELECT * FROM users WHERE id = ${id}`)
}

// ── caught by custom rule: sqli-ts-pg-string-concat ──────────────────────────
async function search(name: string) {
    return pool.query('SELECT * FROM users WHERE name = \'' + name + '\'')
}
