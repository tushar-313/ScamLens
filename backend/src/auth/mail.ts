import { randomUUID } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import nodemailer from "nodemailer";
import type { AppConfig } from "../config/env.js";

export interface VerificationMailProvider {
  sendVerification(email: string, token: string): Promise<void>;
}

function verificationUrl(origin: string, token: string): string {
  // A fragment is not included in HTTP requests or referrer headers.
  return `${origin}/verify-email#token=${token}`;
}

export function createMailProvider(
  config: AppConfig,
): VerificationMailProvider {
  if (config.MAIL_PROVIDER === "dev") {
    const directory = resolve(config.DEV_MAIL_DIR);
    return {
      async sendVerification(email, token) {
        await mkdir(directory, { recursive: true, mode: 0o700 });
        const path = resolve(directory, `${randomUUID()}.txt`);
        const body = `To: ${email}\nVerification link: ${verificationUrl(config.FRONTEND_ORIGIN, token)}\n`;
        await writeFile(path, body, { mode: 0o600, flag: "wx" });
      },
    };
  }
  const transport = nodemailer.createTransport({
    host: config.SMTP_HOST,
    port: config.SMTP_PORT,
    secure: config.SMTP_PORT === 465,
    requireTLS: config.SMTP_PORT !== 465,
    auth: config.SMTP_USER
      ? { user: config.SMTP_USER, pass: config.SMTP_PASSWORD }
      : undefined,
  });
  return {
    async sendVerification(email, token) {
      await transport.sendMail({
        from: config.SMTP_FROM,
        to: email,
        subject: "Verify your AEGIS VAULT email",
        text: `Open this link to verify your account:\n${verificationUrl(config.FRONTEND_ORIGIN, token)}\n`,
      });
    },
  };
}
