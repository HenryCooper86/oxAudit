const ALLOWED = new Set(["/home", "/account"]);

app.get("/login", (req, res) => {
  const next = req.query.next;
  if (!ALLOWED.has(next)) return res.redirect("/home");
  return res.redirect(next);
});
