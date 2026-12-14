app.get("/report", (req, res) => {
  const file = `/srv/reports/${req.query.name}`;
  fs.readFile(file, (error, data) => res.end(data));
});
