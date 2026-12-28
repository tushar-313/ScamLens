import type { VerificationMailProvider } from "./mail.js";
import { getDummyVerifier, hashPassword, verifyPassword } from "./password.js";
import { AuthRepository, type ActiveSession } from "./repository.js";
import { newOpaqueToken, tokenHash } from "./tokens.js";

const verificationLifetimeMs = 15 * 60 * 1000;
export const sessionLifetimeMs = 24 * 60 * 60 * 1000;

export class AuthService {
  constructor(
    private readonly repository: AuthRepository,
    private readonly mail: VerificationMailProvider,
  ) {}

  async register(email: string, password: string): Promise<void> {
    const passwordHash = await hashPassword(password);
    const token = newOpaqueToken();
    const created = await this.repository.createPendingAccount(
      email,
      passwordHash,
      tokenHash(token),
      new Date(Date.now() + verificationLifetimeMs),
    );
    if (created) {
      try {
        await this.mail.sendVerification(email, token);
      } catch {
        // Keep the response indistinguishable from an existing account.
        console.error("Verification delivery failed");
      }
    }
  }

  async resendVerification(email: string): Promise<void> {
    const token = newOpaqueToken();
    const replaced = await this.repository.replacePendingVerificationToken(
      email,
      tokenHash(token),
      new Date(Date.now() + verificationLifetimeMs),
    );
    if (replaced) {
      try {
        await this.mail.sendVerification(email, token);
      } catch {
        console.error("Verification delivery failed");
      }
    }
  }

  verifyEmail(token: string): Promise<boolean> {
    return this.repository.consumeVerificationToken(tokenHash(token));
  }

  async login(
    email: string,
    password: string,
  ): Promise<{ token: string; session: ActiveSession } | undefined> {
    const account = await this.repository.findAccountByEmail(email);
    const verifier = account?.passwordHash ?? (await getDummyVerifier());
    const valid = await verifyPassword(verifier, password);
    if (!account || !valid) return undefined;
    const token = newOpaqueToken();
    const expiresAt = new Date(Date.now() + sessionLifetimeMs);
    await this.repository.createSession(
      account.id,
      tokenHash(token),
      expiresAt,
    );
    return {
      token,
      session: { userId: account.id, state: account.state, expiresAt },
    };
  }

  logout(token: string): Promise<void> {
    return this.repository.revokeSession(tokenHash(token));
  }
}
