import "server-only";

import { createHmac, timingSafeEqual } from "node:crypto";
import { cookies } from "next/headers";
import { getSupabaseAdmin } from "@/lib/supabaseAdmin";
import { randomSessionToken } from "@/lib/requestSecurity";

export const ADMIN_COOKIE = "mindlet_admin";

function signingSecret() {
  const secret = process.env.ADMIN_SESSION_SECRET;
  if (!secret) throw new Error("관리자 세션 환경 변수가 설정되지 않았습니다.");
  return secret;
}

export function signAdminToken(token: string) {
  return createHmac("sha256", signingSecret()).update(token).digest("hex");
}

export function createAdminSessionToken() {
  return randomSessionToken();
}

export function verifySignedCookieToken(cookieToken: string) {
  const dot = cookieToken.lastIndexOf(".");
  if (dot < 1) return null;
  const token = cookieToken.slice(0, dot);
  const signature = cookieToken.slice(dot + 1);
  const expected = signAdminToken(token);
  const left = Buffer.from(signature, "hex");
  const right = Buffer.from(expected, "hex");
  if (left.length !== right.length || !timingSafeEqual(left, right)) return null;
  return token;
}

export async function createAndStoreAdminSession() {
  const token = createAdminSessionToken();
  const signature = signAdminToken(token);
  const expiresAt = new Date(Date.now() + 8 * 60 * 60 * 1000).toISOString();
  const { error } = await getSupabaseAdmin().rpc("admin_create_session", {
    p_token_hash: signature,
    p_expires_at: expiresAt,
  });
  if (error) throw error;
  return `${token}.${signature}`;
}

export async function revokeAdminSessionToken(cookieToken: string) {
  const token = verifySignedCookieToken(cookieToken);
  if (!token) return;
  await getSupabaseAdmin().rpc("admin_revoke_session", {
    p_token_hash: signAdminToken(token),
  });
}

export async function isAdminRequest() {
  const token = (await cookies()).get(ADMIN_COOKIE)?.value;
  if (!token) return false;
  const rawToken = verifySignedCookieToken(token);
  if (!rawToken) return false;
  const { data, error } = await getSupabaseAdmin().rpc("admin_validate_session", {
    p_token_hash: signAdminToken(rawToken),
  });
  return !error && data === true;
}
