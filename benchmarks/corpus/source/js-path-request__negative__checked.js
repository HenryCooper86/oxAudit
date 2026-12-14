app.get("/report", (req, res) => {
  const file = path.normalize(`/srv/reports/${req.query.name}`);
  if (!file.startsWith("/srv/reports/")) return res.sendStatus(400);
  return fs.readFile(file, (error, data) => res.end(data));
});
