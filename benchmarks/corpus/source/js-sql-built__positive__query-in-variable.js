export async function search(db, term, onlyOpen) {
  let sql = "SELECT * FROM tickets WHERE title LIKE '%" + term + "%'";
  if (onlyOpen) sql += " AND closed_at IS NULL";
  return db.all(sql);
}
