export function reviews(db, id) {
  return db.collection("reviews").find({ $where: "this.rating > this.average", product: Number(id) }).toArray();
}
