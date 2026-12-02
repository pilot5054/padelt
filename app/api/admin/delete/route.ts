import { NextResponse } from "next/server";
import { isAdminRequest } from "@/lib/adminSession";
import { checkSameOrigin, isValidUuid, JsonRequestError, requireSafeJson } from "@/lib/requestSecurity";
import { getSupabaseAdmin } from "@/lib/supabaseAdmin";

export const runtime = "nodejs";

export async function POST(request: Request) {
  if (!checkSameOrigin(request)) {
    return NextResponse.json({ error: "허용되지 않은 요청입니다." }, { status: 403 });
  }

  if (!(await isAdminRequest())) {
    return NextResponse.json({ error: "관리자 인증이 필요합니다." }, { status: 401 });
  }

  try {
    const body = await requireSafeJson(request);
    if (!isValidUuid(body.id)) {
      return NextResponse.json({ error: "잘못된 요청입니다." }, { status: 400 });
    }

    const { error } = await getSupabaseAdmin()
      .from("memos")
      .delete()
      .eq("id", body.id);
    if (error) throw error;

    return NextResponse.json({ ok: true });
  } catch (error) {
    if (error instanceof JsonRequestError) {
      return NextResponse.json({ error: "잘못된 JSON 요청입니다." }, { status: 400 });
    }
    console.error("POST /api/admin/delete", error);
    return NextResponse.json(
      { error: "메모를 강제 삭제하지 못했습니다." },
      { status: 500 },
    );
  }
}
