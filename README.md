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

사용자가 Devhub에서 계정 전환을 선택하면 인가 요청에 `prompt=select_account`를
보냅니다. 인증 서버는 Google 계정 선택을 요청하고, 로그인 성공 후 선택한 Google
계정의 세션으로 원래 인가 요청을 완료합니다. 계정 선택을 취소하면 Devhub 콜백에
`error=access_denied`와 원래 `state`를 반환하며 기존 인증 세션을 계속 사용할 수
있습니다.

Devhub의 `prompt=none` 인가 요청은 기존 세션에서 처리합니다. 기존 Devhub
ID 토큰을 `id_token_hint`로 함께 보내면 해당 토큰의 사용자와 현재 세션이
일치해야 합니다. 세션이 없거나 사용자가 다르면 Google로 이동하지 않고
등록된 콜백에 `error=login_required`와 원래 `state`를 반환합니다.

Devhub CORS는 등록한 단일 Origin에서 OIDC discovery와 JWKS의 GET,
토큰 엔드포인트의 POST에만 허용합니다. 브라우저 credential 전송은 필요하지
않습니다. 로컬 기본 Origin은 `http://localhost:5173`입니다.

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

로컬 프로필에서 키스토어를 생략하면 시작 시 RSA 키를 생성하므로 재시작하면 이전 토큰의 서명을 확인할 수 없습니다. 로그인 세션과 인증 코드는 메모리에 저장됩니다.

## 컨테이너 릴리스

버전 태그를 푸시하면 테스트 후 Docker Hub의 `yw7148/youngwon-auth-server`에 버전 태그와 `latest`를 게시합니다. GitHub Actions의 `prod` 환경에 `DOCKERHUB_USERNAME`과 이미지 쓰기 권한이 있는 `DOCKERHUB_TOKEN`을 설정합니다. 이미지는 `linux/amd64`와 `linux/arm64`를 지원합니다.
