const TABLE = "users";

export async function byIds(db, ids) {
  const marks = ids.map(() => "?").join(", ");
  return db.query(`SELECT * FROM ${TABLE} WHERE id IN (${marks})`, ids);
}
