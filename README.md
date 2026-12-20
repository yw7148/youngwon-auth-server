# Youngwon Auth Server

포트폴리오와 DevHub의 공통 로그인과 브라우저 세션을 관리하는 OpenID Connect 인증 서버입니다. Google로 사용자를 확인하고 JWT를 발급하면, [Gateway](https://github.com/yw7148/gateway-server#readme)가 보호 API 요청에서 액세스 토큰과 권한을 검사합니다.

[로컬 실행](#로컬-실행) · [검증](#검증) · [설정](#설정) · [세션과 토큰](#세션과-토큰)

## 포트폴리오 로그인 예시

1. 포트폴리오가 브라우저를 Auth Server의 `/oauth2/authorize`로 보냅니다. 요청에는 S256 PKCE 챌린지가 포함됩니다.
2. Auth Server는 기존 공통 세션을 확인합니다. 세션이 없으면 Google 로그인 후 회원과 역할을 확인하고 Oracle에 새 세션을 저장합니다.
3. 포트폴리오는 등록된 콜백으로 돌아온 인가 코드와 PKCE 검증값을 `/oauth2/token`에서 ID 토큰과 액세스 토큰으로 교환합니다.

DevHub도 활성화하면 같은 브라우저 세션을 재사용합니다.

## 로컬 실행

JDK 17, Docker와 Docker Compose가 필요합니다. Google OAuth 웹 클라이언트에 `http://127.0.0.1:9000/login/oauth2/code/google`을 콜백으로 등록하고, 셸 환경에 `GOOGLE_CLIENT_ID`와 `GOOGLE_CLIENT_SECRET`을 설정합니다.

```sh
docker compose up -d --wait
SPRING_PROFILES_ACTIVE=local ./gradlew bootRun
```

서버는 `http://127.0.0.1:9000`에서 요청을 받고 Flyway가 로컬 Oracle 스키마를 초기화합니다. 종료할 때는 서버를 중지하고 `docker compose down`을 실행합니다.

서버가 시작되지 않으면 `docker compose ps`로 Oracle 상태와 로컬 포트 `1522`를 확인하세요. Google에서 `redirect_uri_mismatch`를 반환하면 Google에 등록한 콜백의 호스트와 포트를 issuer 설정과 대조하세요. Google 콜백은 Auth Server로 돌아오는 주소이고, 아래 앱 콜백은 코드가 돌아가는 주소입니다. [로컬 기본값](src/main/resources/application-local.yml) · [Compose 설정](docker-compose.yml)

## 검증

실행 중인 로컬 서버의 OIDC 설정과 공개 서명 키를 확인할 수 있습니다.

```sh
curl -fsS http://127.0.0.1:9000/.well-known/openid-configuration
curl -fsS http://127.0.0.1:9000/oauth2/jwks
```

빌드와 테스트는 `./gradlew clean test bootJar`로 실행합니다. 통합 테스트는 Docker의 Oracle 컨테이너와 테스트용 Google OIDC 서버로 PKCE, JWT, DB 권한, 세션 재사용과 로그아웃을 검증합니다. [통합 테스트](src/test/kotlin/me/youngwon/auth/GoogleLoginFlowTests.kt) · [설정 테스트](src/test/kotlin/me/youngwon/auth/AuthPropertiesTests.kt)

### PKCE 로그인 재현

로컬 `portfolio-user` 클라이언트로 인가 코드를 받아 토큰으로 교환하는 예시입니다.

<details>
<summary>로컬 로그인 명령 보기</summary>

브라우저에서 아래 명령이 출력한 URL을 열고 로그인합니다.

```sh
ISSUER=http://127.0.0.1:9000
CALLBACK=http://127.0.0.1:3000/account/auth/callback
VERIFIER=$(openssl rand -hex 32)
CHALLENGE=$(printf '%s' "$VERIFIER" |
  openssl dgst -sha256 -binary | openssl base64 -A | tr '/+' '_-' | tr -d '=')
STATE=$(openssl rand -hex 16)
NONCE=$(openssl rand -hex 16)
printf '%s\n' "$ISSUER/oauth2/authorize?response_type=code&client_id=portfolio-user&scope=openid%20email&redirect_uri=$CALLBACK&state=$STATE&nonce=$NONCE&code_challenge=$CHALLENGE&code_challenge_method=S256"
```

콜백 서버 없이 확인할 때는 연결 오류가 떠도 주소 표시줄에서 `state`와 `code`를 볼 수 있습니다. `state`가 위 값과 일치하는지 확인하고, 같은 셸에서 코드를 교환합니다.

```sh
CODE='콜백 URL의 code'
curl -fsS --user 'portfolio-user:local-user-client-secret' \
  --data-urlencode 'grant_type=authorization_code' \
  --data-urlencode "code=$CODE" \
  --data-urlencode "redirect_uri=$CALLBACK" \
  --data-urlencode "code_verifier=$VERIFIER" \
  "$ISSUER/oauth2/token"
```

응답의 `id_token`은 앱에서 사용자를 확인할 때 쓰고, `access_token`은 API 요청에 사용합니다. 예시 시크릿은 로컬 기본값입니다.

</details>

## 설정

| 로컬 클라이언트 | 앱 콜백 | Scope |
| --- | --- | --- |
| `portfolio-user` | `http://127.0.0.1:3000/account/auth/callback` | `openid email` |
| `portfolio-admin` | `http://127.0.0.1:9001/callback` | `openid` |
| `devhub-web` | `http://localhost:5173/auth/callback` | `openid` |

포트폴리오는 `client_secret_basic`을 사용합니다. DevHub는 공개 클라이언트이며, 등록된 Origin에서 시크릿 없이 `client_id`와 `code_verifier`를 보내 토큰을 교환합니다.

<details>
<summary>운영 환경 변수와 서명 키</summary>

`local` 밖에서는 [기본 설정](src/main/resources/application.yml)의 다음 값을 채웁니다. issuer와 콜백은 실제 HTTPS 주소를 사용하고, Google에 등록하는 콜백은 issuer에 `/login/oauth2/code/google`을 붙인 주소입니다.

| 대상 | 환경 변수 |
| --- | --- |
| 서버와 포트폴리오 audience | `SERVER_PORT`, `AUTH_ISSUER_URI`, `AUTH_API_AUDIENCE` |
| Oracle | `AUTH_DB_URL`, `AUTH_DB_USER`, `AUTH_DB_PASSWORD` |
| 포트폴리오 관리자 | `AUTH_CLIENT_ID`, `AUTH_CLIENT_SECRET`, `AUTH_CLIENT_REDIRECT_URI` |
| 포트폴리오 일반 사용자 | `AUTH_USER_CLIENT_ID`, `AUTH_USER_CLIENT_SECRET`, `AUTH_USER_CLIENT_REDIRECT_URI` |
| Google | `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` |
| 서명 키 | `AUTH_SIGNING_KEY_LOCATION`, `AUTH_SIGNING_KEY_PASSWORD`, `AUTH_SIGNING_KEY_ALIAS` |

서명 키는 2048비트 이상의 RSA 개인 키를 담은 PKCS#12 키스토어를 마운트합니다. 위치는 `file:/run/secrets/oidc-signing.p12`처럼 지정하고, 비밀번호와 시크릿은 Vault 등 비밀 저장소에서 주입합니다. 로컬에서 키스토어를 생략하면 재시작 때 새 키가 생성되어 이전 토큰의 서명을 검증할 수 없습니다.

```sh
keytool -genkeypair -alias auth-signing -keyalg RSA -keysize 2048 \
  -dname 'CN=youngwon-auth-server' -validity 365 -storetype PKCS12 \
  -keystore oidc-signing.p12
```

DevHub는 운영 기본값이 비활성입니다. `AUTH_DEVHUB_ENABLED=true`로 등록할 때 `AUTH_DEVHUB_CLIENT_ID`, `AUTH_DEVHUB_CLIENT_REDIRECT_URI`, `AUTH_DEVHUB_ORIGIN`을 설정합니다. 콜백은 등록한 Origin에 속해야 하며, `AUTH_DEVHUB_API_AUDIENCE`는 포트폴리오와 다른 값이어야 합니다(기본 `devhub-api`). 등록 Origin의 discovery·JWKS 조회와 토큰 교환에는 브라우저 쿠키를 보내지 않습니다.

[운영 배포 안내](https://github.com/yw7148/server/blob/main/apps/auth-server/README.md)

</details>

### DevHub MCP와 Orca

<details>
<summary>Orca 클라이언트 등록과 토큰 계약</summary>

`AUTH_DEVHUB_MCP_ENABLED=true`를 설정하면 기존 발급자의 OAuth 및 OIDC discovery가
`POST /oauth2/register/devhub-mcp`와 `S256`을 광고합니다. 기본값은 `false`입니다.
활성화하려면 기존 `AUTH_ADMIN_GOOGLE_SUB`가 설정되어 있어야 합니다.
Orca는 로그인 시 자신이 연 `http://127.0.0.1:<port>/callback` 하나를 동적으로 등록합니다.
등록 결과의 공개 클라이언트는 해당 콜백과 Authorization Code + PKCE(S256)를 사용합니다.
콜백, grant 유형과 등록 범위가 같으면 같은 클라이언트 ID를 반환합니다. [Orca MCP 공식 문서](https://orca.dev/docs/agents/mcp-servers)

기존 Google 로그인과 중앙 브라우저 세션을 사용합니다. 발급자는 인가 요청, 코드
교환과 갱신에서 아래의 `resource` 하나를 확인하고, 설정된 Google
사용자가 현재 DB에서 `ADMIN`을 보유할 때만 토큰을 발급합니다. 토큰의 `aud`는 이
리소스 URL 하나이며 `scope`는 공백으로 구분한 권한 문자열, `roles`는 `["ADMIN"]`,
`sub`는 `google:<Google sub>`입니다. MCP 액세스 토큰은 24시간 동안 유효합니다.

Orca 1.4.309는 초기 401의 `WWW-Authenticate`에 있는 `scope`를 우선하고, 없으면
보호 리소스 메타데이터의 `scopes_supported`를 공백으로 연결해 등록과 인가에 사용합니다.
게이트웨이는 각 경로에서 해당 리소스의 권한만 광고합니다. 발급자 discovery에는 두 리소스의
권한을 모두 표시하지만 한 번의 등록이나 인가에서 두 종류를 섞을 수 없습니다.

| 연결 | `resource` 및 `aud` | 권한 |
| --- | --- | --- |
| 초안 | `https://devhub-api.youngwon.me/mcp` | `devhub:drafts:read`(조회), `devhub:drafts:write`(작성·수정), `devhub:drafts:publish`(공개) |
| Tempo - Scrum PM | `https://devhub-api.youngwon.me/mcp/scrum` | `devhub:scrums:read`(조회), `devhub:scrums:write`(회의 진행, 조회 필수) |

등록 시 범위를 생략하면 기존 초안 조회 전용 ID를 반환합니다. 스크럼은 같은 등록 엔드포인트에서
`scope=devhub:scrums:read devhub:scrums:write`로 새로 연결합니다. 조회만 필요하면
`devhub:scrums:read`만 요청할 수 있습니다. 등록과 인가 모두 권한 순서는 무관합니다.
같은 콜백을 사용해도 초안과 스크럼은 클라이언트 ID와 갱신 자격이 서로 다릅니다.
기존 연결은 자동으로 확대되지 않습니다. 스크럼 연결이나 초안 작성·공개를 요청하면
`/oauth2/devhub-consent`에서 대상과
요청 권한을 확인하고 허용하세요. 포트와 앱 이름만으로 요청 앱의 신원을 보증할 수 없으므로
직접 연결을 시작했을 때만 승인하세요. 같은 포트를 재사용해도 새 연결마다 승인을 받습니다.

0.0.9에서 연결했다면 배포 후 Orca의 DevHub MCP에서 한 번 로그아웃한 뒤 개인 관리자
계정으로 다시 로그인하세요. 이전 연결에는 갱신 자격이 없습니다. 유효한 중앙 세션은
재사용됩니다. Orca는 DCR에서 `authorization_code`와 `refresh_token`을 함께 등록합니다.
`authorization_code`만 요청하면 별도 ID를 반환하고 갱신 토큰을 발급하지 않습니다.
공개 클라이언트 ID는 포트와 등록 조건으로 복원하므로 서버 재시작이나 등록 시점에 따른 만료가 없습니다.

Orca 1.4.309는 저장된 발급 시각과 `expires_in`을 기준으로 만료 60초 전부터 다음 사용 시
자동 갱신하며, 401을 받은 경우에도 갱신을 시도합니다. `POST /oauth2/token`에 폼으로
`grant_type=refresh_token`, `client_id`, `refresh_token`, 기존 `resource`를 보냅니다.
`scope`를 생략하면 최초 승인 범위를 사용합니다. 일부만 요청하면 해당 액세스 토큰에만
축소 범위를 적용하고, 동일한 갱신 토큰의 재시도에는 같은 범위만 허용합니다. 응답의 `access_token`, `token_type`,
`expires_in=86400`, `scope`, 새 `refresh_token`을 저장합니다. 24시간이 지난 뒤 Orca를
다시 열고 초안 조회 시 브라우저 없이 토큰 요청과 MCP 호출이 모두 200인지 확인합니다.
요청 본문, 인증 헤더와 초안 내용은 기록하지 않습니다.

갱신 기한은 최초 발급 또는 마지막 성공 갱신부터 30일입니다. 기존 Oracle의 Flyway V3가
발급 단위와 토큰 SHA-256 해시를 저장합니다. V4는 승인 범위와 재시도 범위를 추가하며
기존 행과 이전 서버가 삽입하는 행은 읽기 전용으로 유지합니다. 갱신마다 현재 지정 관리자와 DB 역할을 확인하고
행 잠금 안에서 토큰을 교체합니다. Orca의 15초 타임아웃과 동시 요청에 대비해 회전 후
30초 동안 직전 토큰으로 재시도하면 최초 응답의 두 토큰을 그대로 돌려줍니다. `expires_in`은
남은 시간으로 줄고 재시도 기한과 갱신 기한은 바뀌지 않습니다. 이때도 클라이언트, 리소스,
scope와 현재 관리자 권한을 확인합니다. 서버는 직전 토큰의 난수 32바이트로 응답을 AES-GCM
암호화해 저장하고 다음 회전 때 덮어쓰거나 매분 만료된 암호문을 정리합니다.

이 30초 동안 직전 토큰을 소지한 요청은 정상 재시도와 구별할 수 없습니다. 기한이 지나거나
두 단계 이상 지난 토큰을 사용하면 해당 연결의 모든 후속 갱신을 폐기합니다.
Orca 연결 해제 시 `POST /oauth2/revoke`로
갱신 토큰과 클라이언트 ID를 보내 같은 로그인을 폐기합니다. 중앙 브라우저 로그아웃과
MCP 연결 해제는 독립적입니다. 폐기나 역할 회수 전 발급한 JWT는 만료까지 최대 24시간
유효하므로 즉시 차단해야 하면 게이트웨이에서도 접근을 차단하세요.

운영 게이트웨이는 MCP의 `401` 응답에서 보호 리소스 메타데이터 URL
`https://devhub-api.youngwon.me/.well-known/oauth-protected-resource/mcp`를 알려주고,
스크럼 경로에서는 `https://devhub-api.youngwon.me/.well-known/oauth-protected-resource/mcp/scrum`을
알려줍니다. 각 메타데이터에는 발급자 `https://auth.youngwon.me`와 해당 리소스 및 권한을 표시합니다.
게이트웨이와 DevHub API는 발급자의 서명, 만료, MCP audience, 도구별 scope와 지정 관리자
계약을 적용합니다. 배포에는 발급자의 discovery, 등록, 인가, 승인, 토큰, 폐기 및 JWKS 경로 공개가
필요합니다.

</details>

## 세션과 토큰

공통 세션이 유효하면 앱은 `prompt=none` 인가로 Google 화면 없이 새 토큰을 받을 수 있습니다. Gateway는 JWKS 공개 키로 액세스 토큰의 RS256 서명을 확인하고 issuer, API audience, 만료와 권한을 검사합니다. 보호된 관리자 경로에는 `roles`의 `ADMIN`이 필요합니다.

<details>
<summary>세션 갱신, 계정 전환과 공통 로그아웃</summary>

- 운영 쿠키 `__Host-youngwon-sso`의 검증값은 해시로 Oracle에 저장합니다. 유휴 기한은 24시간, 최초 로그인부터의 절대 기한은 7일입니다. 12시간 뒤 첫 인가에서 검증값을 교체하며 이전 값은 최대 30초간 허용합니다.
- 앱은 최상위 브라우저 탐색에서 `prompt=none`을 한 번 시도할 수 있습니다. 세션이 없거나 `id_token_hint`의 사용자가 달라지면 `login_required`, 클라이언트에 필요한 역할이 없으면 `access_denied`가 반환됩니다. 실패 시 자동 재시도를 멈추고 사용자가 로그인하거나 계정을 선택할 수 있게 합니다.
- `prompt=select_account`로 Google 계정 선택을 시작합니다. 성공 시 이전 중앙 세션을 철회하고, 취소 시 원래 `state`와 `access_denied`를 반환하며 기존 세션을 유지합니다.
- 공통 로그아웃은 등록 Origin에서 `POST /session/logout`에 `credentials: "include"`와 `X-Auth-Session: logout`을 보냅니다. `204`를 받으면 앱도 자체 쿠키나 토큰을 정리합니다. 이미 발급된 웹 액세스 토큰은 최대 5분간 유효하고, 다른 기기와 Google 자체의 로그인은 유지됩니다.
- Oracle의 중앙 세션은 서버 재시작 후에도 사용할 수 있습니다. 진행 중인 Google 인증과 교환 전 인가 코드는 재시작 후 다시 요청해야 합니다. 세션 종료 또는 만료 후에는 이미 받은 인가 코드도 교환할 수 없습니다. 새 토큰은 새 인가 코드로 받습니다.

[세션 구현](src/main/kotlin/me/youngwon/auth/BrowserSessions.kt) · [만료와 교체](src/main/kotlin/me/youngwon/auth/BrowserSessionRepository.kt) · [세션 마이그레이션](src/main/resources/db/migration/V2__create_browser_sessions.sql)

</details>

<details>
<summary>회원, 역할과 토큰 계약</summary>

서버는 검증된 Google 이메일을 요구하고 Google `sub`로 회원을 식별합니다. 신규 회원에는 `USER`를 부여합니다. `ADMIN`은 검증한 Google `sub`에 DB 관리 절차로 부여하거나, 고정 관리자 한 명의 `sub`를 `AUTH_ADMIN_GOOGLE_SUB`로 주입해 다음 Google 로그인 때 부여할 수 있습니다. 고정 관리자를 교체하거나 해제할 때는 설정을 먼저 반영한 뒤 기존 계정의 DB 역할을 회수합니다.

인가 요청과 코드 교환 시 현재 DB 역할을 검사합니다. 일반 포트폴리오 액세스 토큰에는 `USER`만 담고, 관리자 포트폴리오와 DevHub 액세스 토큰에는 현재 DB 역할을 담습니다. API audience는 포트폴리오 로컬 기본값 `portfolio-api`와 DevHub 기본값 `devhub-api`로 구분합니다. ID 토큰의 audience는 클라이언트 ID이며, 역할은 액세스 토큰에만 포함됩니다.

[회원과 역할 스키마](src/main/resources/db/migration/V1__create_users_and_roles.sql) · [등록 클라이언트와 토큰 구현](src/main/kotlin/me/youngwon/auth/SecurityConfig.kt)

</details>

## 릴리스 및 라이선스

버전 태그를 푸시하면 [릴리스 워크플로](.github/workflows/ci-release.yml)가 테스트 후 Docker Hub의 `yw7148/youngwon-auth-server`에 버전 태그와 `latest`를 게시합니다. 이미지는 `linux/amd64`와 `linux/arm64`를 지원합니다. 게시에는 GitHub Actions의 `prod` 환경에 `DOCKERHUB_USERNAME`과 쓰기 권한이 있는 `DOCKERHUB_TOKEN`이 필요합니다.

직접 작성한 구현 코드와 빌드·배포 설정 코드에만 [MIT 라이선스](LICENSE)가 적용되며, 문서·소개글·고지 자체와 제3자 배포물·외부 권리는 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) 기준에 따라 제외됩니다.
