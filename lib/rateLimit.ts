import "server-only";

import { getSupabaseAdmin } from "@/lib/supabaseAdmin";
import { getClientIp, hashKey } from "@/lib/requestSecurity";

export async function consumeRateLimit(
  request: Request,
  scope: "memo_create" | "memo_delete" | "admin_login",
  windowSeconds: number,
  limit: number,
  extraKey = "",
): Promise<boolean> {
  const ipKey = hashKey(getClientIp(request));
  const key = extraKey ? `${ipKey}:${hashKey(extraKey)}` : ipKey;
  const { data, error } = await getSupabaseAdmin().rpc("consume_rate_limit", {
    p_scope: scope,
    p_key: key,
    p_window_seconds: windowSeconds,
    p_limit: limit,
  });
  if (error) throw error;
  return data === true;
}

export async function checkMemoDeleteFailures(request: Request, memoId: string): Promise<boolean> {
  const ipKey = hashKey(getClientIp(request));
  const key = `${ipKey}:${hashKey(memoId)}`;
  const { data, error } = await getSupabaseAdmin().rpc("check_rate_limit", {
    p_scope: "memo_delete_fail",
    p_key: key,
    p_window_seconds: 600,
    p_limit: 5,
  });
  if (error) throw error;
  return data === true;
}

export async function recordMemoDeleteFailure(request: Request, memoId: string): Promise<void> {
  const ipKey = hashKey(getClientIp(request));
  const key = `${ipKey}:${hashKey(memoId)}`;
  const { error } = await getSupabaseAdmin().rpc("record_rate_limit", {
    p_scope: "memo_delete_fail",
    p_key: key,
    p_window_seconds: 600,
  });
  if (error) throw error;
}
