export async function login(db, req) {
  return db.query(`SELECT * FROM users WHERE email = '${req.body.email}'`);
}
