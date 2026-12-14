app.get("/start", (req, res) => {
  const visitor = String(Math.random()).slice(2);
  res.cookie("visitor", visitor);
  res.end();
});
