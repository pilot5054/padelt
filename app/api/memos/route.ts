import { NextResponse } from "next/server";
import { getSupabaseAdmin, getSupabaseServerAnon } from "@/lib/supabaseAdmin";
import { hashPassword, isFourDigitPassword } from "@/lib/password";
import { checkSameOrigin, JsonRequestError, requireSafeJson } from "@/lib/requestSecurity";
import { consumeRateLimit } from "@/lib/rateLimit";

export const runtime = "nodejs";

const PASTEL_COLORS = [
  "#fef3c7",
  "#dbeafe",
  "#dcfce7",
  "#fce7f3",
  "#f3e8ff",
  "#fed7aa",
  "#e0f2fe",
  "#fae8ff",
];

export async function GET() {
  try {
    const supabase = getSupabaseServerAnon();
    const { data, error } = await supabase
      .from("memos")
      .select("id,title,content,color,position,created_at,updated_at")
      .order("created_at", { ascending: false });

    if (error) throw error;
    return NextResponse.json({ memos: data ?? [] });
  } catch (error) {
    console.error("GET /api/memos", error);
    return NextResponse.json(
      { error: "메모 목록을 불러오지 못했습니다." },
      { status: 500 },
    );
  }
}

export async function POST(request: Request) {
  if (!checkSameOrigin(request)) {
    return NextResponse.json({ error: "허용되지 않은 요청입니다." }, { status: 403 });
  }

  try {
    const allowed = await consumeRateLimit(request, "memo_create", 600, 20);
    if (!allowed) {
      return NextResponse.json({ error: "요청이 너무 많습니다. 잠시 후 다시 시도해 주세요." }, { status: 429 });
    }

    const body = await requireSafeJson(request);
    const title = typeof body.title === "string" ? body.title.trim() : "";
    const content = typeof body.content === "string" ? body.content.trim() : "";
    const requestedColor = typeof body.color === "string" ? body.color : undefined;
    const color = requestedColor && PASTEL_COLORS.includes(requestedColor)
      ? requestedColor
      : PASTEL_COLORS[Math.abs(Math.floor(Math.random() * PASTEL_COLORS.length))] ??
        PASTEL_COLORS[0];

    if (!title || title.length > 80 || !content || content.length > 2000) {
      return NextResponse.json(
        { error: "제목과 내용을 허용된 길이로 입력해 주세요." },
        { status: 400 },
      );
    }

    if (!isFourDigitPassword(body.password)) {
      return NextResponse.json(
        { error: "삭제 비밀번호는 숫자 4자리여야 합니다." },
        { status: 400 },
      );
    }

    const passwordHash = await hashPassword(body.password);
    const supabase = getSupabaseAdmin();
    const { data, error } = await supabase.rpc("create_memo_with_credentials", {
      p_title: title,
      p_content: content,
      p_color: color,
      p_password_hash: passwordHash,
    });

    if (error) throw error;

    return NextResponse.json({ memo: data }, { status: 201 });
  } catch (error) {
    if (error instanceof JsonRequestError) {
      return NextResponse.json({ error: "잘못된 JSON 요청입니다." }, { status: 400 });
    }
    console.error("POST /api/memos", error);
    return NextResponse.json(
      { error: "메모를 저장하지 못했습니다." },
      { status: 500 },
    );
  }
}
