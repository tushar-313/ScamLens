import { getDummyVerifier, hashPassword, verifyPassword } from "./password.js";
import { AuthRepository, type ActiveSession } from "./repository.js";
import { newOpaqueToken, tokenHash } from "./tokens.js";

export const sessionLifetimeMs = 24 * 60 * 60 * 1000;

export class AuthService {
  constructor(private readonly repository: AuthRepository) {}

  async register(email: string, password: string): Promise<void> {
    const passwordHash = await hashPassword(password);
    await this.repository.createAccount(email, passwordHash);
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
