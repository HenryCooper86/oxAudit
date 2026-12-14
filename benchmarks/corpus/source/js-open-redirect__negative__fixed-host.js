app.get("/old/:id", (req, res) => {
  res.redirect(`/items/${req.params.id}`);
});
app.get("/docs", (req, res) => {
  res.redirect("https://docs.example.com/search?q=" + req.query.q);
});
