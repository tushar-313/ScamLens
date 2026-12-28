# API specification

## Implemented

`GET /health` on backend port 3001 and AI port 8000 returns HTTP 200 JSON `{ "status": "ok", "service": "backend" | "ai-engine" }`. Neither requires authentication and neither accepts a body.

## Planned contracts (subject to implementation review)

All API requests use JSON over HTTPS and return structured validation errors without secret values. Authentication uses secure, HttpOnly session cookies with CSRF protection, or a documented equivalent. Each vault route enforces account ownership.

| Method/path                       | Purpose                      | Request / response outline                                     |
| --------------------------------- | ---------------------------- | -------------------------------------------------------------- |
| `POST /auth/register`             | Create account               | Credential and public key; account ID                          |
| `POST /auth/login`                | Start session                | Credential; session cookie                                     |
| `POST /auth/logout`               | End session                  | Empty request; 204                                             |
| `GET /vault/records`              | List owned encrypted records | IDs and non-secret metadata only                               |
| `POST /vault/records`             | Store encrypted record       | Version, nonce, ciphertext, authenticated metadata; ID         |
| `GET /vault/records/:id`          | Fetch owned envelope         | Version, nonce, ciphertext, metadata                           |
| `PUT /vault/records/:id`          | Replace owned envelope       | Same validated envelope; updated version                       |
| `DELETE /vault/records/:id`       | Delete owned envelope        | 204                                                            |
| `POST /experiments/simulate` (AI) | Synthetic comparison         | Seed, layout sequence, anonymized features; metrics and method |

The final envelope format, body size limits, encoding, session scheme, and error codes must be fixed before implementation. The AI route must reject raw images and PIN fields. No planned route is currently implemented.
