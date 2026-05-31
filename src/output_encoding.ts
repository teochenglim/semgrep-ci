import express, { Request, Response } from 'express'

const app = express()

// xss: user input reflected into HTML response without encoding
app.get('/search', (req: Request, res: Response) => {
    const q = req.query.q
    res.send(`<p>Results for: ${q}</p>`)
})

// xss: user input in redirect header
app.get('/redirect', (req: Request, res: Response) => {
    const next = req.query.next as string
    res.redirect(next)
})
