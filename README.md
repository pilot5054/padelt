# MINDLET

Next.js, Supabase, Vercel 기반의 개인용 메모 보드입니다. 섹션·컬럼·카테고리 없이 메모 카드만 자유롭게 쌓습니다.

## 로컬 실행

1. Supabase SQL Editor에서 `schema.sql`을 실행합니다.
2. `.env.local.example`을 `.env.local`로 복사하고 값을 채웁니다.
3. 관리자 비밀번호 해시는 아래처럼 생성합니다.

```bash
node -e "require('bcryptjs').hash(process.argv[1], 12).then(console.log)" "원하는-관리자-비밀번호"
```

4. `ADMIN_SESSION_SECRET`에는 길고 무작위인 문자열을 넣습니다.
5. 개발 서버를 실행합니다.

```bash
npm run dev
```

## Vercel 배포

GitHub 저장소를 Vercel에 연결한 뒤 Project Settings → Environment Variables에 `.env.local.example`의 값을 등록하고 배포합니다. `SUPABASE_SECRET_KEY`, `ADMIN_PASSWORD_HASH`, `ADMIN_SESSION_SECRET`에는 절대 `NEXT_PUBLIC_` 접두사를 붙이지 마세요.

## 보안 구조

- 브라우저는 공개 URL과 Publishable key로 메모 목록만 조회합니다.
- 메모 생성 시 4자리 비밀번호 해시는 서버 API에서 bcrypt로 만듭니다.
- 일반 삭제는 서버에서 해시를 비교한 뒤 Secret key 기반 Supabase 클라이언트로 수행합니다.
- 관리자 인증과 삭제는 HttpOnly 세션 쿠키를 검증하는 서버 API에서만 수행합니다.
- `schema.sql`은 RLS, 비공개 암호 테이블, 그리고 명시적 `GRANT`를 함께 적용합니다.

## 환경 변수

`.env.example`을 `.env.local`로 복사하고 참가자 자신의 값을 입력합니다.

```bash
cp .env.example .env.local
```

다섯 변수만 사용합니다.

- `NEXT_PUBLIC_SUPABASE_URL`
- `NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY`
- `SUPABASE_SECRET_KEY`
- `ADMIN_PASSWORD_HASH`
- `ADMIN_SESSION_SECRET`

실제 비밀값은 코드와 Git에 넣지 않습니다. 레거시 키 이름인
`NEXT_PUBLIC_SUPABASE_ANON_KEY`와 `SUPABASE_SERVICE_ROLE_KEY`는 사용하지 않습니다.

## 관리자 비밀번호와 세션 비밀값 생성

관리자 비밀번호 해시는 로컬에서 생성합니다.

```bash
node -e "require('bcryptjs').hash(process.argv[1], 12).then(console.log)" "원하는-관리자-비밀번호"
```

세션 비밀값은 다음 명령으로 생성한 임의 문자열을 사용합니다.

```bash
node -e "console.log(require('node:crypto').randomBytes(48).toString('base64url'))"
```

생성된 해시와 비밀값을 `ADMIN_PASSWORD_HASH`와
`ADMIN_SESSION_SECRET`에만 등록합니다.

## Supabase SQL 적용

- 신규 빈 데이터베이스: Supabase SQL Editor에서 `schema.sql` 전체를 실행합니다.
- 기존 데이터베이스: 먼저 SQL Editor에서 다음 확인 쿼리를 실행하고 백업을 만든 뒤
  `migration.sql`을 적용합니다.

```sql
select column_name, data_type
from information_schema.columns
where table_schema = 'public' and table_name = 'memos'
order by ordinal_position;

select count(*) as memo_count from public.memos;
```

기존 마이그레이션은 `memos`에 지정된 필드가 모두 있는지 확인하고,
기존 `memos.password_hash`의 bcrypt 해시를 `memo_credentials`로 이동한 뒤
공개 테이블의 해시 컬럼을 삭제합니다. 실제 스키마가 확인된 경우에만 실행합니다.

## Node.js와 검증

Node.js 22 이상과 패키지 락을 기준으로 실행합니다.

```bash
node --version
npm --version
npm ci
npm run lint
npx tsc --noEmit
npm run build
npm run dev
```

## Vercel

Vercel Project Settings에서 위 다섯 환경 변수를 Production, Preview, Development에
필요에 따라 등록합니다. Secret key와 관리자 값에는 `NEXT_PUBLIC_` 접두사를 붙이지
않습니다. 별도 요청 전에는 실제 배포를 실행하지 않습니다.

서버 요청 제한은 Supabase의 `request_limits` 테이블과 원자적 RPC를 사용합니다.
클라이언트 IP는 Vercel의 신뢰 가능한 `x-vercel-forwarded-for` 헤더를 우선 사용하며,
개발 환경에서는 로컬 검증을 위한 `x-forwarded-for`만 사용합니다. 임의의 Host나
전달 헤더는 Origin 검증이나 세션 인증에 사용하지 않습니다.
