const TEMPLATE = "<p><%= message %></p>";

app.post("/preview", (req, res) => {
  const html = ejs.render(TEMPLATE, { message: req.body.message });
  res.json({ html });
});
