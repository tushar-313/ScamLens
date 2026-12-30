import { z } from "zod";

const booleanString = z
  .enum(["true", "false", "1", "0"])
  .optional()
  .transform((value) =>
    value === undefined ? true : value === "true" || value === "1",
  );

const schema = z
  .object({
    NODE_ENV: z
      .enum(["development", "test", "production"])
      .default("development"),
    DATABASE_URL: z.preprocess(
      (value) => (value === "" ? undefined : value),
      z.string().min(1).optional(),
    ),
    HOST: z.string().default("127.0.0.1"),
    PORT: z.coerce.number().int().min(1).max(65535).default(3001),
    FRONTEND_ORIGIN: z.url().default("http://127.0.0.1:5173"),
    AI_ENGINE_URL: z.url().default("http://127.0.0.1:8000"),
    ENABLE_RDAP_LOOKUP: booleanString,
    TRUST_PROXY_HOPS: z.coerce.number().int().min(0).max(2).default(0),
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
