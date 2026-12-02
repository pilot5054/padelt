import { NextResponse } from "next/server";
import { getSupabaseAdmin } from "@/lib/supabaseAdmin";
import { isFourDigitPassword, verifyPassword } from "@/lib/password";
import { checkSameOrigin, isValidUuid, JsonRequestError, requireSafeJson } from "@/lib/requestSecurity";
import { checkMemoDeleteFailures, consumeRateLimit, recordMemoDeleteFailure } from "@/lib/rateLimit";

export const runtime = "nodejs";

export async function POST(
  request: Request,
  { params }: { params: Promise<{ id: string }> },
) {
  if (!checkSameOrigin(request)) {
    return NextResponse.json({ error: "허용되지 않은 요청입니다." }, { status: 403 });
  }

  try {
    const allowed = await consumeRateLimit(request, "memo_delete", 600, 30);
    if (!allowed) {
      return NextResponse.json({ error: "요청이 너무 많습니다. 잠시 후 다시 시도해 주세요." }, { status: 429 });
    }

    const { id } = await params;
    const body = await requireSafeJson(request);

    if (!isValidUuid(id) || !isFourDigitPassword(body.password)) {
      return NextResponse.json(
        { error: "메모와 숫자 4자리 비밀번호를 확인해 주세요." },
        { status: 400 },
      );
    }

    const failuresAllowed = await checkMemoDeleteFailures(request, id);
    if (!failuresAllowed) {
      return NextResponse.json({ error: "삭제 시도 횟수를 초과했습니다. 잠시 후 다시 시도해 주세요." }, { status: 429 });
    }

    const supabase = getSupabaseAdmin();
    const { data: memo, error: readError } = await supabase
      .from("memo_credentials")
      .select("password_hash")
      .eq("memo_id", id)
      .maybeSingle();

    if (readError) throw readError;
    if (!memo) {
      return NextResponse.json({ error: "메모를 찾을 수 없습니다." }, { status: 404 });
    }

    const matches = await verifyPassword(body.password, memo.password_hash);
    if (!matches) {
      await recordMemoDeleteFailure(request, id);
      return NextResponse.json(
        { error: "삭제 비밀번호가 일치하지 않습니다." },
        { status: 403 },
      );
    }

    const { error: deleteError } = await supabase.from("memos").delete().eq("id", id);
    if (deleteError) throw deleteError;

    return NextResponse.json({ ok: true });
  } catch (error) {
    if (error instanceof JsonRequestError) {
      return NextResponse.json({ error: "잘못된 JSON 요청입니다." }, { status: 400 });
    }
    console.error("POST /api/memos/[id]/delete", error);
    return NextResponse.json(
      { error: "메모를 삭제하지 못했습니다." },
      { status: 500 },
    );
  }
}
