import { z } from "zod";

const schema = z
  .object({
    NODE_ENV: z
      .enum(["development", "test", "production"])
      .default("development"),
    DATABASE_URL: z.string().min(1),
    HOST: z.string().default("127.0.0.1"),
    PORT: z.coerce.number().int().min(1).max(65535).default(3001),
    FRONTEND_ORIGIN: z.url().default("http://127.0.0.1:5173"),
    TRUST_PROXY_HOPS: z.coerce.number().int().min(0).max(2).default(0),
    MAIL_PROVIDER: z.enum(["dev", "smtp"]).default("dev"),
    DEV_MAIL_DIR: z.string().default(".dev-mail"),
    SMTP_HOST: z.string().optional(),
    SMTP_PORT: z.coerce.number().int().min(1).max(65535).optional(),
    SMTP_USER: z.string().optional(),
    SMTP_PASSWORD: z.string().optional(),
    SMTP_FROM: z.email().optional(),
  })
  .superRefine((value, context) => {
    const origin = new URL(value.FRONTEND_ORIGIN);
    if (
      origin.origin !== value.FRONTEND_ORIGIN ||
      origin.username ||
      origin.password
    )
      context.addIssue({
        code: "custom",
        path: ["FRONTEND_ORIGIN"],
        message: "Must be an origin without a path or credentials",
      });
    if (value.NODE_ENV === "production" && origin.protocol !== "https:")
      context.addIssue({
        code: "custom",
        path: ["FRONTEND_ORIGIN"],
        message: "Production origin must use HTTPS",
      });
    if (value.NODE_ENV === "production" && value.MAIL_PROVIDER !== "smtp")
      context.addIssue({
        code: "custom",
        path: ["MAIL_PROVIDER"],
        message: "Production requires SMTP",
      });
    if (
      value.MAIL_PROVIDER === "smtp" &&
      (!value.SMTP_HOST || !value.SMTP_PORT || !value.SMTP_FROM)
    )
      context.addIssue({
        code: "custom",
        path: ["SMTP_HOST"],
        message: "SMTP host, port, and sender are required",
      });
    if (Boolean(value.SMTP_USER) !== Boolean(value.SMTP_PASSWORD))
      context.addIssue({
        code: "custom",
        path: ["SMTP_USER"],
        message: "SMTP user and password must be set together",
      });
  });

export type AppConfig = z.infer<typeof schema>;

export function readConfig(
  environment: NodeJS.ProcessEnv = process.env,
): AppConfig {
  const result = schema.safeParse(environment);
  if (!result.success)
    throw new Error(
      `Invalid configuration: ${result.error.issues.map((issue) => issue.path.join(".")).join(", ")}`,
    );
  return result.data;
}
