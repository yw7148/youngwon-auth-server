# Youngwon Auth Server

`youngwon.me` 서비스의 OpenID Connect 발급자입니다. Google OIDC로 사용자를 인증하고 Oracle DB에서 회원 및 역할을 관리합니다. Java 17, Kotlin 2.2.21, Gradle 8.14.4, Spring Boot 4.0.3을 사용합니다.

## 로컬 실행

```sh
./gradlew clean test bootJar
docker compose up -d --wait
SPRING_PROFILES_ACTIVE=local ./gradlew bootRun
```

`local` 프로필은 `127.0.0.1`에서 요청을 받습니다. 실행 전에 로컬 Google OAuth 클라이언트의 `GOOGLE_CLIENT_ID`와 `GOOGLE_CLIENT_SECRET`을 설정합니다. Flyway가 로컬 Oracle DB의 테이블을 초기화합니다. 로컬 기본값은 다음과 같습니다.

| 항목 | 값 |
| --- | --- |
| Issuer | `http://127.0.0.1:9000` |
| Discovery | `http://127.0.0.1:9000/.well-known/openid-configuration` |
| JWKS | `http://127.0.0.1:9000/oauth2/jwks` |
| DB | `jdbc:oracle:thin:@localhost:1522/FREEPDB1` |
| DB 계정 | `auth_server` / `local-auth-db-password` |
| 테스트 클라이언트 | `portfolio-admin` / `local-client-secret` |
| Redirect URI | `http://127.0.0.1:9001/callback` |
| 클라이언트 인증 | `client_secret_basic` |
| 요청 방식 | Authorization Code + PKCE (`S256`), scope `openid` |
| 일반 사용자 클라이언트 | `portfolio-user` / `local-user-client-secret` |
| 일반 사용자 Redirect URI | `http://127.0.0.1:3000/account/auth/callback` |
| 일반 사용자 scope | `openid email` |
| Devhub SPA 클라이언트 | `devhub-web` (public client, 인증 방식 `none`) |
| Devhub SPA Redirect URI | `http://localhost:5173/auth/callback` |
| Devhub SPA Origin | `http://localhost:5173` |
| Devhub SPA scope / audience | `openid` / `devhub-api` |

## Gateway 토큰 계약

Gateway는 OIDC discovery가 알려주는 JWKS로 Bearer 액세스 토큰의 RS256 서명을 확인하고 아래 클레임을 검증합니다.

| 클레임 | 로컬 액세스 토큰 | 검증 |
| --- | --- | --- |
| `iss` | `http://127.0.0.1:9000` | 설정한 issuer와 정확히 일치해야 합니다. |
| `aud` | `"portfolio-api"` | 문자열 또는 배열에서 설정한 API audience와 정확히 일치하는 값을 확인합니다. |
| `exp` | 발급 시각으로부터 5분 | 현재 시각을 기준으로 만료 여부를 확인합니다. |
| `roles` | `["USER"]`, `["ADMIN"]` 또는 `["ADMIN", "USER"]` | 관리자 경로는 이 배열에 `ADMIN`이 있는 경우에만 허용합니다. |

ID 토큰의 `aud`는 클라이언트 ID입니다. API 요청에는 `access_token`을 사용합니다.

### Devhub SPA

Devhub는 동일한 issuer에서 Authorization Code + PKCE(S256)로 로그인합니다.
브라우저에서 `client_id`와 `code_verifier`를 포함하여 토큰을 교환하고
클라이언트 시크릿은 설정하지 않습니다. Access token의 audience는
`AUTH_DEVHUB_API_AUDIENCE`이며 scope는 `openid`입니다.
현재 DB 역할을 access token의 `roles` 배열에 포함합니다. 일반 사용자는
`USER`만, DB 관리자는 `ADMIN`도 받습니다. Devhub Gateway가 관리자
API에서 `ADMIN`을 요구하며, ID 토큰에는 역할을 포함하지 않습니다.
기존 Portfolio 토큰의 audience, 역할 및 5분 만료 계약은 유지됩니다.

Devhub의 등록 Origin은 브라우저 credential 없이 OIDC discovery와 JWKS의 GET,
토큰 엔드포인트의 POST를 호출할 수 있습니다. 로컬 기본 Origin은
`http://localhost:5173`입니다. 공통 로그아웃에는 아래의 credential 전송 계약을 사용합니다.

운영에서는 의존 서비스와 콜백 URL을 준비한 뒤 아래 변수를 설정합니다.
미등록 상태에서는 `AUTH_DEVHUB_ENABLED`의 기본값이 `false`이므로 기존 인증
서버를 그대로 실행할 수 있습니다.

| 환경 변수 | 운영 값 |
| --- | --- |
| `AUTH_DEVHUB_ENABLED` | `true` (기본 `false`, local 기본 `true`) |
| `AUTH_DEVHUB_CLIENT_ID` | `devhub-web` |
| `AUTH_DEVHUB_CLIENT_REDIRECT_URI` | `https://devhub.youngwon.me/auth/callback` |
| `AUTH_DEVHUB_ORIGIN` | `https://devhub.youngwon.me` |
| `AUTH_DEVHUB_API_AUDIENCE` | `devhub-api` (기본값 동일) |

### DevHub MCP와 Orca

`AUTH_DEVHUB_MCP_ENABLED=true`를 설정하면 기존 발급자의 OAuth 및 OIDC discovery가
`POST /oauth2/register/devhub-mcp`와 `S256`을 광고합니다. 기본값은 `false`입니다.
활성화하려면 기존 `AUTH_ADMIN_GOOGLE_SUB`가 설정되어 있어야 합니다.
Orca는 로그인 시 자신이 연 `http://127.0.0.1:<port>/callback` 하나를 동적으로 등록합니다.
등록 결과의 공개 클라이언트는 해당 콜백과 Authorization Code + PKCE(S256)를 사용합니다.
같은 콜백에 대한 등록은 같은 클라이언트 ID를 반환합니다. [Orca MCP 공식 문서](https://orca.dev/docs/agents/mcp-servers)

기존 Google 로그인과 중앙 브라우저 세션을 사용합니다. 발급자는 인가 요청과 코드
교환에서 `resource=https://devhub-api.youngwon.me/mcp`를 확인하고, 설정된 Google
사용자가 현재 DB에서 `ADMIN`을 보유할 때만 토큰을 발급합니다. 토큰의 `aud`는 이
리소스 URL 하나이며 `scope`는 문자열 `devhub:drafts:read`, `roles`는 `["ADMIN"]`,
`sub`는 `google:<Google sub>`입니다. 액세스 토큰은 5분 후 만료되며 Orca에서 다시
로그인합니다. 유효한 중앙 브라우저 세션이 있으면 기존 로그인을 재사용합니다.

운영 게이트웨이는 MCP의 `401` 응답에서 보호 리소스 메타데이터 URL
`https://devhub-api.youngwon.me/.well-known/oauth-protected-resource/mcp`를 알려주고,
메타데이터는 발급자 `https://auth.youngwon.me`, MCP 리소스와 읽기 scope를 광고해야 합니다.
게이트웨이와 DevHub API는 발급자의 서명, 만료, MCP audience, 읽기 scope와 지정 관리자
계약을 적용합니다. 배포에는 발급자의 discovery, 등록, 인가, 토큰 및 JWKS 경로 공개가
필요합니다.

## 지속 로그인과 공통 로그아웃

운영 등록 클라이언트는 동일한 `https://auth.youngwon.me` 세션을 사용합니다.

| 클라이언트 | 로그인 진입점 또는 앱 | 등록 콜백 |
| --- | --- | --- |
| `portfolio-user` | `https://youngwon.me/account/auth/login` | `https://youngwon.me/account/auth/callback` |
| `portfolio-admin` | `https://youngwon.me/admin/auth/login` | `https://youngwon.me/admin/auth/callback` |
| `devhub-web` | `https://devhub.youngwon.me/` | `https://devhub.youngwon.me/auth/callback` |

보호 API 요청에 필요한 앱 자격 증명이 없거나 만료됐으면, 등록 콜백을 사용하는
최상위 브라우저 탐색으로 `prompt=none` 인가를 한 번 시도합니다. 기존 Authorization Code,
S256 PKCE, `state`, `nonce`, 클라이언트 인증을 그대로 사용합니다. 기존 ID 토큰을
`id_token_hint`로 보내면 서명, issuer, 클라이언트와 사용자가 일치해야 합니다. 세션을
복구할 수 없거나 사용자가 바뀌었으면 `login_required`, 요청 클라이언트의 권한이
없으면 `access_denied`와 원래 `state`를 반환합니다. 앱은 자동 재시도를 중단하고
사용자가 로그인하거나 계정을 전환할 수 있게 합니다. 공개 Blog와 공개 SDK 조회는
기존처럼 로그인 없이 접근할 수 있습니다.

사용자가 계정 전환을 선택하면 `prompt=select_account`를 보냅니다. Google 계정
선택이 성공하면 이전 중앙 세션을 철회하고 새 세션에서 원래 인가를 완료합니다.
선택을 취소하면 `access_denied`와 원래 `state`를 반환하고 기존 세션을 사용할 수 있습니다.

명시적 공통 로그아웃은 브라우저에서 `POST https://auth.youngwon.me/session/logout`으로
호출합니다. `credentials: "include"` 및 `X-Auth-Session: logout`을 보내며, 서버는 등록
콜백의 정확한 Origin과 헤더를 검사합니다. `204`는 중앙 세션이 종료되었음을 뜻하며
앱이 자체 복귀 경로를 선택합니다. Portfolio는 `/admin`과 `/account`의 앱 쿠키를 모두
정리하고, DevHub는 메모리의 토큰을 지웁니다. Gateway가 이미 받은 JWT는 최대 5분간
유효합니다. 다른 앱은 자체 자격 증명이 만료된 뒤, 중앙 세션에서 새 토큰을 받을 수
없음을 확인합니다. 다른 기기와 Google 자체의 로그인은 유지됩니다.

운영 쿠키 `__Host-youngwon-sso`는 auth 호스트만 받으며 `Secure`, `HttpOnly`, `SameSite=Lax`
및 `Path=/`를 사용합니다. Oracle에는 쿠키 검증용 해시만 저장합니다. 서버가 설정한
유휴 기한은 24시간, 절대 기한은 최초 Google 로그인 후 7일입니다. 12시간이 지난 뒤
첫 인가에서 검증 비밀을 교체하며 동시 요청에서는 이전 값을 최대 30초 동안 사용할
수 있습니다. 현재 DB 역할은 인가와 토큰 교환 때마다 검사하고, 중앙 세션 종료·만료
후에는 이미 발급된 미교환 코드도 거부합니다. OAuth refresh token을 발급하지 않습니다.

서버 재시작 후 Oracle 세션으로 새 인가를 시작할 수 있습니다. 진행 중이던 Google 인증
및 미교환 코드는 프로세스 재시작 시 다시 시작해야 합니다. V2 마이그레이션은 테이블을
추가하며 기존 회원·역할이나 앱 쿠키를 폐기하지 않습니다. 최초 전환 시 구버전의 메모리
기반 중앙 세션은 기존 재시작 정책에 따라 사라지고, 다음 Google 로그인부터 지속 쿠키가
발급됩니다. 운영자가 계정의 모든 중앙 세션을 철회해야 하는 경우 해당 회원의
`auth_browser_sessions.user_id` 행을 삭제하면 됩니다.

## Google 로그인

Google OAuth 웹 클라이언트를 생성하고 Auth Server의 콜백 URL을 등록합니다.
로컬 주소는 `http://127.0.0.1:9000/login/oauth2/code/google`이며, 운영 주소는
설정한 issuer의 `/login/oauth2/code/google`입니다.

일반 사용자와 관리자 클라이언트의 로그인 요청이 모두 Google로 연결됩니다. Google ID 토큰은 Spring Security가 검증합니다. 확인된 이메일과 안정적인 Google `sub`로 사용자를 식별하고, 신규 계정에는 DB에서 `USER`를 부여합니다. 서비스 토큰의 subject 형식은 `google:<Google sub>`를 유지합니다.

`USER`와 `ADMIN` 역할은 독립적으로 부여할 수 있습니다. 일반 사용자 클라이언트는 `USER` 권한의 토큰을, 관리자 클라이언트는 `ADMIN`이 있고 DB에 등록된 역할을 포함한 토큰을 받습니다. 동일한 계정은 로그인 세션을 재사용할 수 있습니다. 인가 코드 요청과 토큰 발급 시 현재 DB 권한을 다시 확인하며, 이미 발급된 토큰은 만료(5분)까지 유효합니다.

## 회원 및 권한 스키마

Flyway의 `V1__create_users_and_roles.sql`은 운영과 로컬의 Auth Server DB 스키마를 동일하게 초기화합니다.

| 테이블 | 용도 |
| --- | --- |
| `auth_users` | 회원 ID, 고유 Google `sub`, 이메일과 로그인 시각 |
| `auth_roles` | `USER`, `ADMIN` 역할 정의 |
| `auth_user_roles` | 회원과 역할의 다대다 매핑 |
| `auth_browser_sessions` | V2가 추가하는 중앙 브라우저 세션의 사용자, 검증 해시와 만료 기한 |

고정 관리자 한 명은 선택 환경변수 `AUTH_ADMIN_GOOGLE_SUB`에 검증된 Google `sub` 원문을 지정할 수 있습니다. 해당 계정이 Google 로그인을 마칠 때 DB에 `ADMIN` 역할을 추가하거나 복구합니다. 값을 비워 두면 수동 부여만 사용합니다. 고정 관리자 교체·해제 시 설정을 먼저 변경해 재배포한 뒤 이전 계정의 DB 역할을 회수합니다.

수동으로 권한을 부여하려면 일반 사용자로 Google 로그인한 뒤, DB 운영자가 검증된 계정의 `google_sub`에 `ADMIN` 역할을 부여합니다. 예를 들어 로컬에서는 `auth_server`로 접속해 아래 SQL을 실행합니다.

```sql
SELECT id, google_sub, email FROM auth_users ORDER BY id;

INSERT INTO auth_user_roles (user_id, role_id)
SELECT u.id, r.id
FROM auth_users u CROSS JOIN auth_roles r
WHERE u.google_sub = :verified_google_sub AND r.name = 'ADMIN';
COMMIT;
```

등록 과정에서는 이메일이나 Google 측 roles 클레임을 관리자 권한의 기준으로 사용하지 않습니다. 운영에서는 고정 관리자 식별자를 Vault에서 주입하고, 수동 권한 변경은 DB 관리자 절차에서 처리합니다. 운영 스키마 사용자 자체는 Terraform에서 준비하며, GitOps에서는 `AUTH_DB_URL`, `AUTH_DB_USER`, `AUTH_DB_PASSWORD`를 OCI Vault로 주입합니다.

## PKCE 로그인 재현

별도 터미널에서 discovery와 JWKS를 확인하고 PKCE 요청에 사용할 값을 만듭니다.

```sh
ISSUER_URI=http://127.0.0.1:9000
JWKS_URI="$ISSUER_URI/oauth2/jwks"
CLIENT_ID=portfolio-admin
CLIENT_SECRET=local-client-secret
REDIRECT_URI=http://127.0.0.1:9001/callback

curl --fail-with-body "$ISSUER_URI/.well-known/openid-configuration"
curl --fail-with-body "$JWKS_URI"

CODE_VERIFIER=$(openssl rand -hex 32)
CODE_CHALLENGE=$(printf '%s' "$CODE_VERIFIER" |
  openssl dgst -sha256 -binary | openssl base64 -A | tr '/+' '_-' | tr -d '=')
STATE=$(openssl rand -hex 16)
NONCE=$(openssl rand -hex 16)
printf '%s\n' "$ISSUER_URI/oauth2/authorize?response_type=code&client_id=$CLIENT_ID&scope=openid&redirect_uri=$REDIRECT_URI&state=$STATE&nonce=$NONCE&code_challenge=$CODE_CHALLENGE&code_challenge_method=S256"
```

출력된 URL을 브라우저에서 열고 DB에서 `ADMIN`을 부여한 Google 계정으로 로그인합니다. 주소 표시줄의 callback URL에서 `state`가 위의 `$STATE`와 일치하는지 확인하고 `code`를 복사합니다. 9001 포트에 콜백 서버를 띄우지 않았다면 브라우저에 연결 오류가 표시되며 주소 표시줄에서 URL을 확인할 수 있습니다.

```sh
CODE='브라우저에서 복사한 code'
curl --fail-with-body --user "$CLIENT_ID:$CLIENT_SECRET" \
  --data-urlencode 'grant_type=authorization_code' \
  --data-urlencode "code=$CODE" \
  --data-urlencode "redirect_uri=$REDIRECT_URI" \
  --data-urlencode "code_verifier=$CODE_VERIFIER" \
  "$ISSUER_URI/oauth2/token"
```

응답에는 `id_token`과 `access_token`이 포함됩니다. 통합 테스트는 Google OIDC 테스트 서버와 Docker Oracle DB를 사용해 실제 HTTP 로그인, PKCE, JWT 검증 및 DB 기반 권한 부여·회수를 확인합니다.

## 외부 설정

`local` 프로필 밖에서는 아래 환경 변수를 모두 설정해야 서버가 시작됩니다. 누락되거나 비어 있는 값은 시작 오류로 처리됩니다. 운영 issuer와 Redirect URI에는 실제 HTTPS 주소를 사용합니다.

| 환경 변수 | 용도 |
| --- | --- |
| `SERVER_PORT` | 서버가 요청을 받는 포트 |
| `AUTH_ISSUER_URI` | 외부에서 접근하는 issuer URL |
| `AUTH_API_AUDIENCE` | 액세스 토큰 audience |
| `AUTH_DB_URL` | Auth Server 스키마 JDBC URL |
| `AUTH_DB_USER` | Auth Server 전용 DB 사용자 |
| `AUTH_DB_PASSWORD` | Auth Server 전용 DB 비밀번호 |
| `AUTH_CLIENT_ID` | 등록할 클라이언트 ID |
| `AUTH_CLIENT_SECRET` | 등록할 클라이언트 시크릿 |
| `AUTH_CLIENT_REDIRECT_URI` | 등록할 정확한 콜백 URL |
| `AUTH_USER_CLIENT_ID` | 일반 사용자 클라이언트 ID |
| `AUTH_USER_CLIENT_SECRET` | 일반 사용자 클라이언트 시크릿 |
| `AUTH_USER_CLIENT_REDIRECT_URI` | 일반 사용자 클라이언트의 콜백 URL |
| `GOOGLE_CLIENT_ID` | Google OAuth 웹 클라이언트 ID |
| `GOOGLE_CLIENT_SECRET` | Google OAuth 웹 클라이언트 시크릿 |
| `AUTH_SIGNING_KEY_LOCATION` | 마운트한 PKCS#12 키스토어 위치, 예를 들어 `file:/run/secrets/oidc-signing.p12` |
| `AUTH_SIGNING_KEY_PASSWORD` | 키스토어와 키 항목을 읽을 비밀번호 |
| `AUTH_SIGNING_KEY_ALIAS` | RSA 개인 키 별칭 |

Java의 `keytool`로 키스토어를 생성할 수 있습니다. 비밀번호는 실행 중에 입력합니다.

```sh
keytool -genkeypair -alias auth-signing -keyalg RSA -keysize 2048 \
  -dname 'CN=youngwon-auth-server' -validity 365 -storetype PKCS12 \
  -keystore oidc-signing.p12
```

로컬 프로필에서 키스토어를 생략하면 시작 시 RSA 키를 생성하므로 재시작하면 이전 토큰의 서명을 확인할 수 없습니다. 브라우저 세션은 Oracle에 저장되며 인증 코드는 메모리에 저장됩니다.

## 컨테이너 릴리스

버전 태그를 푸시하면 테스트 후 Docker Hub의 `yw7148/youngwon-auth-server`에 버전 태그와 `latest`를 게시합니다. GitHub Actions의 `prod` 환경에 `DOCKERHUB_USERNAME`과 이미지 쓰기 권한이 있는 `DOCKERHUB_TOKEN`을 설정합니다. 이미지는 `linux/amd64`와 `linux/arm64`를 지원합니다.
