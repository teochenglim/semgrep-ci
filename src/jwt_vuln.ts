import jwt from 'jsonwebtoken'

const SECRET = 'hardcoded_jwt_secret'                  // hardcoded secret

// jwt: no signature verification
function unsafeVerify(token: string) {
    return jwt.verify(token, '', { algorithms: [] })
}

// jwt: sign with weak hardcoded secret
function sign(payload: object) {
    return jwt.sign(payload, SECRET)
}
