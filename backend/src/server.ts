import { config } from "dotenv";
import { app } from "./app.js";

config({ path: new URL("../.env", import.meta.url) });
const port = Number(process.env.PORT ?? 3001);
if (!Number.isInteger(port) || port < 1 || port > 65535)
  throw new Error("PORT must be an integer from 1 to 65535");
const host = process.env.HOST ?? "127.0.0.1";
app.listen(port, host, () =>
  console.info(`Backend listening on http://${host}:${port}`),
);
