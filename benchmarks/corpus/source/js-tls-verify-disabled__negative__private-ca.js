export const agent = (ca) => new https.Agent({ ca, rejectUnauthorized: true });
