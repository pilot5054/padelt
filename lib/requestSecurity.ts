import "server-only";

import { createHash, randomBytes } from "node:crypto";

export function requireSafeJson(request: Request): Promise<Record<string, unknown>> {
  return request.json().then((body) => {
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      throw new JsonRequestError();
    }
    return body as Record<string, unknown>;
  }).catch((error) => {
    if (error instanceof JsonRequestError) throw error;
    throw new JsonRequestError();
  });
}

export class JsonRequestError extends Error {
  constructor() {
    super("잘못된 JSON 요청입니다.");
  }
}

export function isValidUuid(value: unknown): value is string {
  return typeof value === "string" &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value);
}

export function checkSameOrigin(request: Request): boolean {
  const origin = request.headers.get("origin");
  if (!origin) return false;

  try {
    return new URL(origin).origin === new URL(request.url).origin;
  } catch {
    return false;
  }
}

export function getClientIp(request: Request): string {
  if (process.env.NODE_ENV === "production") {
    const vercelForwarded = request.headers.get("x-vercel-forwarded-for");
    if (vercelForwarded) return vercelForwarded.split(",")[0]?.trim() || "unknown";
  }

  if (process.env.NODE_ENV !== "production") {
    const forwarded = request.headers.get("x-forwarded-for");
    if (forwarded) return forwarded.split(",")[0]?.trim() || "unknown";
  }

  return "unknown";
}

export function hashKey(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

export function randomSessionToken(): string {
  return randomBytes(32).toString("base64url");
}
