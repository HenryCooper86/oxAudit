app.post("/preview", (req, res) => {
  const html = ejs.render(req.body.template, { user: "Sam" });
  res.json({ html });
});
