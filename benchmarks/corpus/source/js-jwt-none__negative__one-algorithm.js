export const read = (token, key) => jwt.verify(token, key, { algorithms: ["RS256"] });
