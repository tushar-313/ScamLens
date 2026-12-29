import assert from "node:assert/strict";
import { test } from "node:test";
import express from "express";
import supertest from "supertest";
import { errorHandler } from "../src/middleware/errors.js";

test("unsupported JSON charset and content encoding return generic 415 errors", async () => {
  const app = express();
  app.use(express.json());
  app.post("/", (_request, response) => response.sendStatus(204));
  app.use(errorHandler);
  for (const headers of [
    { "Content-Type": "application/json; charset=iso-8859-1" },
    { "Content-Type": "application/json", "Content-Encoding": "unsupported" },
  ]) {
    const result = await supertest(app).post("/").set(headers).send("{}");
    assert.equal(result.status, 415);
    assert.deepEqual(result.body, {
      error: {
        code: "UNSUPPORTED_ENCODING",
        message: "Unsupported request encoding",
      },
    });
  }
});
