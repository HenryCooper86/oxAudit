export function reviews(db, id) {
  return db.collection("reviews").find({ $where: "this.product == " + id }).toArray();
}
