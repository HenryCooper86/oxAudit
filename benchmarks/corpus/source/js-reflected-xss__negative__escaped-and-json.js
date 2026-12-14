import escapeHtml from "escape-html";

app.get("/hello", (req, res) => {
  res.send(`<h1>Hello ${escapeHtml(req.query.name)}</h1>`);
});
app.post("/echo", (req, res) => {
  res.send(req.body);
});
app.get("/me", (req, res) => {
  res.send(`<h1>${req.user.name}</h1>`);
});
