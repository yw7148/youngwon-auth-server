# Youngwon Auth Server

`youngwon.me` 서비스의 OpenID Connect 발급자입니다. 관리자는 로컬 계정으로, 일반 사용자는 Google OIDC로 인증합니다. Java 17, Kotlin 2.2.21, Gradle 8.14.4, Spring Boot 4.0.3을 사용합니다.

## 로컬 실행

```sh
./gradlew clean test bootJar
SPRING_PROFILES_ACTIVE=local ./gradlew bootRun
```

`local` 프로필은 `127.0.0.1`에서 요청을 받습니다. 로컬 기본값은 다음과 같습니다.

| 항목 | 값 |
| --- | --- |
| Issuer | `http://127.0.0.1:9000` |
| Discovery | `http://127.0.0.1:9000/.well-known/openid-configuration` |
| JWKS | `http://127.0.0.1:9000/oauth2/jwks` |
| 관리자 계정 | `admin` / `local-admin-password` |
| 테스트 클라이언트 | `portfolio-admin` / `local-client-secret` |
| Redirect URI | `http://127.0.0.1:9001/callback` |
| 클라이언트 인증 | `client_secret_basic` |
| 요청 방식 | Authorization Code + PKCE (`S256`), scope `openid` |
| 일반 사용자 클라이언트 | `portfolio-user` / `local-user-client-secret` |
| 일반 사용자 Redirect URI | `http://127.0.0.1:3000/account/auth/callback` |
| 일반 사용자 scope | `openid email` |

## Gateway 토큰 계약

Gateway와 포트폴리오 API는 OIDC discovery가 알려주는 JWKS로 Bearer 액세스 토큰의 RS256 서명을 확인하고 아래 클레임을 검증합니다.

| 클레임 | 로컬 액세스 토큰 | 검증 |
| --- | --- | --- |
| `iss` | `http://127.0.0.1:9000` | 설정한 issuer와 정확히 일치해야 합니다. |
| `aud` | `"portfolio-api"` | 문자열 또는 배열에서 설정한 API audience와 정확히 일치하는 값을 확인합니다. |
| `exp` | 발급 시각으로부터 5분 | 현재 시각을 기준으로 만료 여부를 확인합니다. |
| `roles` | `["ADMIN"]` 또는 `["USER"]` | 관리자 경로는 이 배열에 `ADMIN`이 있는 경우에만 허용합니다. |

ID 토큰의 `aud`는 클라이언트 ID입니다. API 요청에는 `access_token`을 사용합니다.

## Google 로그인

Google OAuth 웹 클라이언트를 생성하고 Auth Server의 콜백 URL을 등록합니다.
로컬 주소는 `http://127.0.0.1:9000/login/oauth2/code/google`이며, 운영 주소는
설정한 issuer의 `/login/oauth2/code/google`입니다.

`GOOGLE_CLIENT_ID`와 `GOOGLE_CLIENT_SECRET`을 Auth Server에 주입하면
일반 사용자 클라이언트의 로그인 요청이 Google로 연결됩니다. Google ID 토큰의
서명, issuer, audience, nonce는 Spring Security가 검증합니다. 확인된 이메일을
가진 사용자에게 `google:<Google sub>` 식별자를 할당하고 자체 발급 토큰에
`USER` 권한을 부여합니다. 로컬 관리자는 `ADMIN` 권한을 가집니다.

일반 사용자와 관리자 클라이언트는 각 계정의 역할과 일치해야 합니다. 동일한
역할의 로그인에서는 Auth Server 세션을 재사용할 수 있습니다. 다른 역할의
계정으로 전환할 때는 Auth Server의 `/logout`에서 로그아웃한 후 다시 로그인합니다.

로컬에서는 Google 설정을 둘 다 비워 관리자 로그인만 검증할 수 있습니다.
운영에서는 Google 설정도 필수입니다. Google 계정 식별자는 현재 Google의
안정적인 subject에서 결정하고, 인증과 사용자 세션은 메모리에 유지합니다.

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

출력된 URL을 브라우저에서 열고 관리자 계정으로 로그인합니다. 주소 표시줄의 callback URL에서 `state`가 위의 `$STATE`와 일치하는지 확인하고 `code`를 복사합니다. 9001 포트에 콜백 서버를 띄우지 않았다면 브라우저에 연결 오류가 표시되며 주소 표시줄에서 URL을 확인할 수 있습니다.

```sh
CODE='브라우저에서 복사한 code'
curl --fail-with-body --user "$CLIENT_ID:$CLIENT_SECRET" \
  --data-urlencode 'grant_type=authorization_code' \
  --data-urlencode "code=$CODE" \
  --data-urlencode "redirect_uri=$REDIRECT_URI" \
  --data-urlencode "code_verifier=$CODE_VERIFIER" \
  "$ISSUER_URI/oauth2/token"
```

응답에는 `id_token`과 `access_token`이 포함됩니다. 통합 테스트는 로그인 폼 제출과 코드 교환을 실제 HTTP로 재현하고, JWKS로 두 토큰의 서명과 액세스 토큰의 issuer, audience, 만료와 권한을 확인합니다.

## 외부 설정

`local` 프로필 밖에서는 아래 환경 변수를 모두 설정해야 서버가 시작됩니다. 누락되거나 비어 있는 값은 시작 오류로 처리됩니다. 운영 issuer와 Redirect URI에는 실제 HTTPS 주소를 사용합니다.

| 환경 변수 | 용도 |
| --- | --- |
| `SERVER_PORT` | 서버가 요청을 받는 포트 |
| `AUTH_ISSUER_URI` | 외부에서 접근하는 issuer URL |
| `AUTH_API_AUDIENCE` | 액세스 토큰 audience |
| `AUTH_ADMIN_USERNAME` | 관리자 계정 이름 |
| `AUTH_ADMIN_PASSWORD` | 관리자 계정 비밀번호 |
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
