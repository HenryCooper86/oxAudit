app.get("/hello", (req, res) => {
  const name = req.query.name || "stranger";
  res.status(200).send(`<h1>Hello ${name}</h1>`);
});
