import { NextResponse } from "next/server";
import { ADMIN_COOKIE, createAndStoreAdminSession } from "@/lib/adminSession";
import { verifyPassword } from "@/lib/password";
import { checkSameOrigin, JsonRequestError, requireSafeJson } from "@/lib/requestSecurity";
import { consumeRateLimit } from "@/lib/rateLimit";

export const runtime = "nodejs";

export async function POST(request: Request) {
  if (!checkSameOrigin(request)) {
    return NextResponse.json({ error: "허용되지 않은 요청입니다." }, { status: 403 });
  }

  try {
    const allowed = await consumeRateLimit(request, "admin_login", 900, 5);
    if (!allowed) {
      return NextResponse.json({ error: "로그인 시도 횟수를 초과했습니다. 잠시 후 다시 시도해 주세요." }, { status: 429 });
    }

    const body = await requireSafeJson(request);
    const adminHash = process.env.ADMIN_PASSWORD_HASH;

    if (!adminHash || typeof body.password !== "string") {
      return NextResponse.json(
        { error: "관리자 설정을 확인해 주세요." },
        { status: 500 },
      );
    }

    const matches = await verifyPassword(body.password, adminHash);
    if (!matches) {
      return NextResponse.json(
        { error: "관리자 비밀번호가 일치하지 않습니다." },
        { status: 401 },
      );
    }

    const sessionCookie = await createAndStoreAdminSession();
    const response = NextResponse.json({ ok: true });
    response.cookies.set(ADMIN_COOKIE, sessionCookie, {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "strict",
      path: "/",
      maxAge: 60 * 60 * 8,
    });
    return response;
  } catch (error) {
    if (error instanceof JsonRequestError) {
      return NextResponse.json({ error: "잘못된 JSON 요청입니다." }, { status: 400 });
    }
    console.error("POST /api/admin/login", error);
    return NextResponse.json(
      { error: "관리자 로그인에 실패했습니다." },
      { status: 500 },
    );
  }
}
