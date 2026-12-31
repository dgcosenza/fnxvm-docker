#!/usr/bin/env bash
set -Eeuo pipefail

: "${VNC_PORT:="5900"}"              # VNC port
: "${WEB_PORT:="8006"}"              # Webserver port
: "${WEB_TLS:="N"}"                  # Optional built-in HTTPS/WSS on WEB_PORT (N | Y | selfsigned)
: "${WEB_TLS_CERT:=""}"              # Optional user-supplied TLS certificate PEM path
: "${WEB_TLS_KEY:=""}"               # Optional user-supplied TLS private key PEM path
: "${WEB_TLS_SAN:=""}"               # Optional extra SANs for generated self-signed cert
: "${WEB_AUTH:="gate"}"              # Web UI auth: gate (or Y, Argon2id default) | basic | N
: "${WEB_USER:="fnxvm"}"             # Web UI username (separate from Windows USERNAME)
: "${WEB_USER_EMAIL:=""}"            # Optional email alias accepted on the login page
: "${WEB_AUTH_DURATION:="7d"}"       # Default gate session duration (1d | 7d | 14d | 30d)
: "${WEB_AUTH_TRUST_PROXY:="N"}"     # Trust X-Forwarded-* / CF-Connecting-IP behind reverse proxy
: "${WEB_AUTH_SECURE_COOKIE:="N"}"   # Force Secure __Host-fnxvm_session cookie
: "${WEB_AUTH_RATE_LIMIT:="10"}"     # Max failed logins per rate window per IPv4 or IPv6 /64
: "${WEB_AUTH_RATE_WINDOW:="300"}"   # Rate-limit window in seconds
: "${WEB_AUTH_WEBAUTHN_RP_ID:=""}"   # Optional WebAuthn Passkey RP ID override
: "${WEB_AUTH_WEBAUTHN_ORIGIN:=""}"  # Optional WebAuthn Passkey Origin override
: "${AUTH_TITLE:=""}"                # Optional login/security page title (default: FnxVM)
: "${AUTH_SUBTITLE:=""}"             # Optional login/security page subtitle (default: Containerized Virtual Machine)

# Sanitize variables
VNC_PORT=$(strip "$VNC_PORT")
WEB_PORT=$(strip "$WEB_PORT")
WEB_TLS=$(strip "$WEB_TLS")
WEB_TLS_CERT=$(strip "$WEB_TLS_CERT")
WEB_TLS_KEY=$(strip "$WEB_TLS_KEY")
WEB_TLS_SAN=$(strip "$WEB_TLS_SAN")
WEB_AUTH=$(strip "$WEB_AUTH")
WEB_USER=$(strip "$WEB_USER")
WEB_USER_EMAIL=$(strip "$WEB_USER_EMAIL")
WEB_AUTH_DURATION=$(strip "$WEB_AUTH_DURATION")
WEB_AUTH_TRUST_PROXY=$(strip "$WEB_AUTH_TRUST_PROXY")
WEB_AUTH_SECURE_COOKIE=$(strip "$WEB_AUTH_SECURE_COOKIE")
WEB_AUTH_RATE_LIMIT=$(strip "$WEB_AUTH_RATE_LIMIT")
WEB_AUTH_RATE_WINDOW=$(strip "$WEB_AUTH_RATE_WINDOW")
WEB_AUTH_WEBAUTHN_RP_ID=$(strip "$WEB_AUTH_WEBAUTHN_RP_ID")
WEB_AUTH_WEBAUTHN_ORIGIN=$(strip "$WEB_AUTH_WEBAUTHN_ORIGIN")
[ -z "$WEB_USER" ] && WEB_USER="fnxvm"

# Preserve root storage directory before OS-specific install scripts namespace STORAGE.
AUTH_STORAGE="${STORAGE:-/storage}"
HTPASSWD_PERSIST="${AUTH_STORAGE}/.fnxvm-web.htpasswd"
AUTH_GATE_DIR="${AUTH_STORAGE}/.fnxvm-auth"
AUTH_GATE_SECRETS="${AUTH_GATE_DIR}/secrets.env"
AUTH_GATE_DB="${AUTH_GATE_DIR}/state.sqlite"
VNC_SECRET_PERSIST="${AUTH_STORAGE}/.fnxvm-vnc.secret"
TLS_CERT_PERSIST="${AUTH_STORAGE}/.fnxvm-tls.crt"
TLS_KEY_PERSIST="${AUTH_STORAGE}/.fnxvm-tls.key"
HTPASSWD_RUNTIME="/etc/nginx/.htpasswd"
AUTH_GUARD_CONF="/etc/nginx/fnxvm-auth-guard.conf"
AUTH_ROUTES_CONF="/etc/nginx/fnxvm-auth-routes.conf"
TLS_CERT_RUNTIME="/etc/nginx/fnxvm-tls.crt"
TLS_KEY_RUNTIME="/etc/nginx/fnxvm-tls.key"
FNXVM_SECRET_DIR="/run/fnxvm-secrets"
VNC_PASSWORD_TMP="${FNXVM_SECRET_DIR}/.vnc-password"
HEALTH_SOCKET="${QEMU_DIR}/nginx-health.sock"
AUTH_GATE_SOCKET="${QEMU_DIR}/auth-gate.sock"
AUTH_MODE_FILE="${QEMU_DIR}/web-auth-mode"

WEB_PID="/run/nginx.pid"
AUTH_GATE_PID="$QEMU_DIR/auth-gate.pid"
WSD_PID="$QEMU_DIR/websocketd.pid"
AUX_PID="$QEMU_DIR/audio-websocketd.pid"

export WSS_SOCKET="$QEMU_DIR/vnc-ws.sock"
AUX_SOCKET="$QEMU_DIR/audio-ws.sock"
WSD_SOCKET="$QEMU_DIR/status-ws.sock"

AUTH_GATE_LOG="/var/log/auth-gate.log"
WSD_LOG="/var/log/websocketd.log"
AUX_LOG="/var/log/audio-socket.log"

WSD_COMMAND="$QEMU_DIR/status.cmd"

GENERATED_SECRET=""
WEB_AUTH_MODE="gate"

case "${WEB_AUTH,,}" in
  ""|y|yes|true|1|on|enable|enabled|gate|argon2) WEB_AUTH_MODE="gate" ;;
  basic|htpasswd) WEB_AUTH_MODE="basic" ;;
  n|no|none|false|0|off|disable|disabled) WEB_AUTH_MODE="off" ;;
  *)
    error "Invalid WEB_AUTH value '${WEB_AUTH}'. Valid values: gate (or Y), basic, N."
    exit 2 ;;
esac

generateRandomSecret() {

  local length="${1:-24}"
  python3 -c '
import secrets, string, sys
n = int(sys.argv[1])
alphabet = string.ascii_letters + string.digits
print("".join(secrets.choice(alphabet) for _ in range(n)), end="")
' "$length"
}

readSecretFile() {

  local var_name="$1"
  local file_path="$2"

  if [ ! -f "$file_path" ] || [ ! -r "$file_path" ]; then
    error "${var_name} points to '${file_path}', which does not exist or is unreadable."
    exit 2
  fi

  local value
  value="$(tr -d '\r' < "$file_path")"
  # Strip trailing newlines while preserving internal whitespace.
  while [[ "$value" == *$'\n' ]]; do
    value="${value%$'\n'}"
  done

  if [ -z "$value" ]; then
    error "${var_name} ('${file_path}') is empty."
    exit 2
  fi

  printf '%s' "$value"
}

writeFileAtomicMode() {

  local dest="$1"
  local content="$2"
  local mode="${3:-0600}"
  local tmp="${dest}.tmp.$$"

  (
    umask 077
    printf '%s\n' "$content" > "$tmp"
    chmod "$mode" "$tmp"
    mv -f -- "$tmp" "$dest"
  )
}

writeHtpasswdAtomic() {
  writeFileAtomicMode "$1" "$2" "0600"
}

tlsEnabled() {

  case "${WEB_TLS,,}" in
    y|yes|true|1|on|enable|enabled|selfsigned|auto) return 0 ;;
    ""|n|no|none|false|0|off|disable|disabled) return 1 ;;
    *)
      error "Invalid WEB_TLS value '${WEB_TLS}'. Valid values: N, Y, selfsigned."
      exit 2 ;;
  esac
}

configureWebServer() {

  configureNginx || return 1
  configureAuthentication || return 1
  configureWebPorts || return 1
  configureIpv6Listen || return 1
  configureWebTls || return 1

  return 0
}

configureNginx() {

  mkdir -p /etc/nginx/sites-enabled || return 1
  rm -f /etc/nginx/sites-enabled/default || return 1

  if ! sed -i \
    -e 's/^user .*/user root;/' \
    -e 's/^worker_processes.*/worker_processes 1;/' \
    /etc/nginx/nginx.conf; then
    error "Failed to configure nginx!"
    return 1
  fi

  if ! cp /etc/nginx/default.conf /etc/nginx/sites-enabled/web.conf; then
    error "Failed to copy nginx config!"
    return 1
  fi

  return 0
}

configureWebPorts() {

  if ! sed -i \
    -E "s|listen [0-9]+ default_server;|listen $WEB_PORT default_server;|g" \
    /etc/nginx/sites-enabled/web.conf; then
    error "Failed to configure webserver port!"
    return 1
  fi

  return 0
}

configureIpv6Listen() {

  if [ -f /proc/net/if_inet6 ] && [[ "$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null)" != "1" ]]; then

    if ! sed -i \
      "s/listen $WEB_PORT default_server;/listen [::]:$WEB_PORT default_server ipv6only=off;/g" \
      /etc/nginx/sites-enabled/web.conf; then
      error "Failed to configure IPv6 webserver listener!"
      return 1
    fi

  fi

  return 0
}

configureWebTls() {

  tlsEnabled || return 0

  if [ -n "$WEB_TLS_CERT" ] || [ -n "$WEB_TLS_KEY" ]; then
    if [ -z "$WEB_TLS_CERT" ] || [ -z "$WEB_TLS_KEY" ]; then
      error "WEB_TLS_CERT and WEB_TLS_KEY must both be set when supplying a custom TLS certificate."
      exit 2
    fi
    if [ ! -f "$WEB_TLS_CERT" ] || [ ! -r "$WEB_TLS_CERT" ]; then
      error "WEB_TLS_CERT ('${WEB_TLS_CERT}') does not exist or is unreadable."
      exit 2
    fi
    if [ ! -f "$WEB_TLS_KEY" ] || [ ! -r "$WEB_TLS_KEY" ]; then
      error "WEB_TLS_KEY ('${WEB_TLS_KEY}') does not exist or is unreadable."
      exit 2
    fi
    (
      umask 077
      cp -f -- "$WEB_TLS_CERT" "$TLS_CERT_RUNTIME"
      cp -f -- "$WEB_TLS_KEY" "$TLS_KEY_RUNTIME"
      chmod 0644 "$TLS_CERT_RUNTIME"
      chmod 0600 "$TLS_KEY_RUNTIME"
    ) || {
      error "Failed to stage provided TLS certificate/key!"
      return 1
    }
    info "Web UI TLS (HTTPS/WSS) enabled on port ${WEB_PORT} using provided certificate (${WEB_TLS_CERT})."
  elif [ -s "$TLS_CERT_PERSIST" ] && [ -s "$TLS_KEY_PERSIST" ]; then
    (
      umask 077
      cp -f -- "$TLS_CERT_PERSIST" "$TLS_CERT_RUNTIME"
      cp -f -- "$TLS_KEY_PERSIST" "$TLS_KEY_RUNTIME"
      chmod 0644 "$TLS_CERT_RUNTIME"
      chmod 0600 "$TLS_KEY_RUNTIME"
    ) || {
      error "Failed to load persisted self-signed TLS certificate from ${TLS_CERT_PERSIST}!"
      return 1
    }
    info "Web UI TLS (HTTPS/WSS) enabled on port ${WEB_PORT} using persisted self-signed certificate (${TLS_CERT_PERSIST})."
  else
    local san="DNS:localhost,IP:127.0.0.1"
    if [ -n "$WEB_TLS_SAN" ]; then
      local -a san_items=()
      local san_entry
      IFS=',' read -r -a san_items <<< "$WEB_TLS_SAN"
      for san_entry in "${san_items[@]}"; do
        san_entry="$(strip "$san_entry")"
        [ -n "$san_entry" ] || continue
        if [[ ! "$san_entry" =~ ^(DNS:[A-Za-z0-9._*-]+|IP:[0-9a-fA-F:.]+)$ ]]; then
          error "Invalid WEB_TLS_SAN entry '${san_entry}'. Expected comma-separated DNS:<host> or IP:<addr>."
          exit 2
        fi
        san="${san},${san_entry}"
      done
    fi
    local tmp_cert="${TLS_CERT_PERSIST}.tmp.$$"
    local tmp_key="${TLS_KEY_PERSIST}.tmp.$$"

    if ! (
      umask 077
      openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -sha256 -days 825 -nodes \
        -subj "/CN=fnxvm" \
        -addext "subjectAltName=${san}" \
        -keyout "$tmp_key" \
        -out "$tmp_cert" >/dev/null 2>&1
      chmod 0600 "$tmp_key"
      chmod 0644 "$tmp_cert"
      mv -f -- "$tmp_key" "$TLS_KEY_PERSIST"
      mv -f -- "$tmp_cert" "$TLS_CERT_PERSIST"
      cp -f -- "$TLS_CERT_PERSIST" "$TLS_CERT_RUNTIME"
      cp -f -- "$TLS_KEY_PERSIST" "$TLS_KEY_RUNTIME"
      chmod 0644 "$TLS_CERT_RUNTIME"
      chmod 0600 "$TLS_KEY_RUNTIME"
    ); then
      rm -f -- "$tmp_cert" "$tmp_key"
      error "Failed to generate self-signed TLS certificate!"
      return 1
    fi

    setOwner "$TLS_CERT_PERSIST" || true
    setOwner "$TLS_KEY_PERSIST" || true

    local fp
    fp="$(openssl x509 -noout -fingerprint -sha256 -in "$TLS_CERT_RUNTIME" 2>/dev/null | sed 's/^.*=//')"
    info "Web UI TLS (HTTPS/WSS) enabled on port ${WEB_PORT} with generated self-signed ECDSA certificate (SAN: ${san})."
    info "TLS certificate SHA-256 fingerprint: ${fp:-unknown}"
    info "Persisted in ${TLS_CERT_PERSIST} and ${TLS_KEY_PERSIST} (mode 0600); for trusted HTTPS use a TLS reverse proxy or WEB_TLS_CERT/WEB_TLS_KEY."
  fi

  local tmp_conf="/etc/nginx/sites-enabled/web.conf.tmp.$$"
  if ! awk -v port="$WEB_PORT" -v cert="$TLS_CERT_RUNTIME" -v key="$TLS_KEY_RUNTIME" '
    {
      if ($0 ~ ("listen (\\[::\\]:)?" port " default_server")) {
        sub(/default_server/, "ssl default_server")
      }
      print
      if ($0 ~ /server_tokens off;/) {
        print "    ssl_certificate " cert ";"
        print "    ssl_certificate_key " key ";"
        print "    ssl_protocols TLSv1.2 TLSv1.3;"
        print "    ssl_prefer_server_ciphers off;"
        print "    ssl_session_cache shared:SSL:2m;"
        print "    ssl_session_timeout 10m;"
      }
    }
  ' /etc/nginx/sites-enabled/web.conf > "$tmp_conf" || \
     ! mv -f -- "$tmp_conf" /etc/nginx/sites-enabled/web.conf; then
    rm -f -- "$tmp_conf"
    error "Failed to apply TLS directives to nginx config!"
    return 1
  fi

  return 0
}

writeAuthNginxIncludes() {

  local mode="$1"

  if [ "$mode" = "gate" ]; then
    writeFileAtomicMode "$AUTH_GUARD_CONF" \
      $'auth_request /_fnxvm_auth/verify;\nerror_page 401 = @fnxvm_auth_unauth;' \
      "0644" || return 1

    local routes
    routes="$(cat <<'NGINX_EOF'
location = /_fnxvm_auth/verify {
    internal;
    proxy_pass http://unix:/run/shm/auth-gate.sock;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header Host $http_host;
    proxy_set_header X-FNXVM-TLS $https;
    proxy_set_header X-Forwarded-Proto $http_x_forwarded_proto;
    proxy_set_header X-Forwarded-Host $http_x_forwarded_host;
    proxy_set_header X-Forwarded-For $http_x_forwarded_for;
    proxy_set_header CF-Connecting-IP $http_cf_connecting_ip;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Original-URI $request_uri;
    proxy_set_header X-Original-Method $request_method;
    proxy_set_header Upgrade $http_upgrade;
}

location @fnxvm_auth_unauth {
    auth_request off;
    rewrite ^ /_fnxvm_auth/unauth? break;
    proxy_pass http://unix:/run/shm/auth-gate.sock;
    proxy_method GET;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header Host $http_host;
    proxy_set_header X-FNXVM-TLS $https;
    proxy_set_header X-Forwarded-Proto $http_x_forwarded_proto;
    proxy_set_header X-Forwarded-Host $http_x_forwarded_host;
    proxy_set_header X-Original-Method $request_method;
    proxy_set_header X-Original-URI $request_uri;
    proxy_set_header Accept $http_accept;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header X-Requested-With $http_x_requested_with;
    proxy_set_header X-Real-IP $remote_addr;
}

location = /auth/login {
    auth_request off;
    client_max_body_size 16k;
    proxy_pass http://unix:/run/shm/auth-gate.sock;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host $http_host;
    proxy_set_header X-FNXVM-TLS $https;
    proxy_set_header X-Forwarded-Proto $http_x_forwarded_proto;
    proxy_set_header X-Forwarded-Host $http_x_forwarded_host;
    proxy_set_header X-Forwarded-For $http_x_forwarded_for;
    proxy_set_header CF-Connecting-IP $http_cf_connecting_ip;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_hide_header Cache-Control;
    add_header Cache-Control "no-store, no-cache, must-revalidate, private" always;
}

location = /auth/mfa {
    auth_request off;
    client_max_body_size 8k;
    proxy_pass http://unix:/run/shm/auth-gate.sock;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host $http_host;
    proxy_set_header X-FNXVM-TLS $https;
    proxy_set_header X-Forwarded-Proto $http_x_forwarded_proto;
    proxy_set_header X-Forwarded-Host $http_x_forwarded_host;
    proxy_set_header X-Forwarded-For $http_x_forwarded_for;
    proxy_set_header CF-Connecting-IP $http_cf_connecting_ip;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_hide_header Cache-Control;
    add_header Cache-Control "no-store, no-cache, must-revalidate, private" always;
}

location = /auth/logout {
    auth_request off;
    client_max_body_size 4k;
    proxy_pass http://unix:/run/shm/auth-gate.sock;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host $http_host;
    proxy_set_header X-FNXVM-TLS $https;
    proxy_set_header X-Forwarded-Proto $http_x_forwarded_proto;
    proxy_set_header X-Forwarded-Host $http_x_forwarded_host;
    proxy_set_header X-Forwarded-For $http_x_forwarded_for;
    proxy_set_header CF-Connecting-IP $http_cf_connecting_ip;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_hide_header Cache-Control;
    add_header Cache-Control "no-store, no-cache, must-revalidate, private" always;
}

location = /auth/session {
    auth_request off;
    proxy_pass http://unix:/run/shm/auth-gate.sock;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header Host $http_host;
    proxy_set_header X-FNXVM-TLS $https;
    proxy_set_header X-Forwarded-Proto $http_x_forwarded_proto;
    proxy_set_header X-Forwarded-Host $http_x_forwarded_host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_hide_header Cache-Control;
    add_header Cache-Control "no-store, no-cache, must-revalidate, private" always;
}

location ^~ /auth/passkey/ {
    auth_request off;
    client_max_body_size 32k;
    proxy_pass http://unix:/run/shm/auth-gate.sock;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host $http_host;
    proxy_set_header X-FNXVM-TLS $https;
    proxy_set_header X-Forwarded-Proto $http_x_forwarded_proto;
    proxy_set_header X-Forwarded-Host $http_x_forwarded_host;
    proxy_set_header X-Forwarded-For $http_x_forwarded_for;
    proxy_set_header CF-Connecting-IP $http_cf_connecting_ip;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_hide_header Cache-Control;
    add_header Cache-Control "no-store, no-cache, must-revalidate, private" always;
}

location = /auth/security {
    auth_request off;
    proxy_pass http://unix:/run/shm/auth-gate.sock;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header Host $http_host;
    proxy_set_header X-FNXVM-TLS $https;
    proxy_set_header X-Forwarded-Proto $http_x_forwarded_proto;
    proxy_set_header X-Forwarded-Host $http_x_forwarded_host;
    proxy_set_header X-Forwarded-For $http_x_forwarded_for;
    proxy_set_header CF-Connecting-IP $http_cf_connecting_ip;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_hide_header Cache-Control;
    add_header Cache-Control "no-store, no-cache, must-revalidate, private" always;
}

location ^~ /auth/security/ {
    auth_request off;
    client_max_body_size 32k;
    proxy_pass http://unix:/run/shm/auth-gate.sock;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host $http_host;
    proxy_set_header X-FNXVM-TLS $https;
    proxy_set_header X-Forwarded-Proto $http_x_forwarded_proto;
    proxy_set_header X-Forwarded-Host $http_x_forwarded_host;
    proxy_set_header X-Forwarded-For $http_x_forwarded_for;
    proxy_set_header CF-Connecting-IP $http_cf_connecting_ip;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_hide_header Cache-Control;
    add_header Cache-Control "no-store, no-cache, must-revalidate, private" always;
}

location ^~ /auth/assets/ {
    auth_request off;
    proxy_pass http://unix:/run/shm/auth-gate.sock;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_hide_header Cache-Control;
    add_header Cache-Control "public, max-age=86400" always;
}
NGINX_EOF
)"
    writeFileAtomicMode "$AUTH_ROUTES_CONF" "$routes" "0644" || return 1
    return 0
  fi

  if [ "$mode" = "basic" ]; then
    writeFileAtomicMode "$AUTH_GUARD_CONF" \
      $'auth_basic "FNXVM";\nauth_basic_user_file /etc/nginx/.htpasswd;' \
      "0644" || return 1
  else
    writeFileAtomicMode "$AUTH_GUARD_CONF" 'auth_basic off;' "0644" || return 1
  fi

  local fallback_routes
  fallback_routes="$(cat <<'NGINX_EOF'
location = /auth/session {
    auth_basic off;
    default_type application/json;
    add_header Cache-Control "no-store" always;
    return 200 '{"authenticated":false}';
}

location = /auth/assets/signout.js {
    auth_basic off;
    default_type application/javascript;
    return 200 '/* auth gate inactive */';
}
NGINX_EOF
)"
  writeFileAtomicMode "$AUTH_ROUTES_CONF" "$fallback_routes" "0644" || return 1
  return 0
}

configureGateCredentials() {

  makeDir "$AUTH_GATE_DIR" || return 1
  chmod 0700 "$AUTH_GATE_DIR" || true

  local existing_secret=""
  if [ -s "$AUTH_GATE_SECRETS" ]; then
    existing_secret="$(awk -F= '/^AUTH_SESSION_SECRET=/{print $2; exit}' "$AUTH_GATE_SECRETS" | tr -d "\"'\r\n ")"
  fi
  if [ "${#existing_secret}" -lt 32 ]; then
    existing_secret="$(fnxvm-auth-gate --generate-secret)"
  fi

  local explicit_hash=""
  if [ -n "${WEB_PASSWORD_HASH_FILE:-}" ]; then
    explicit_hash="$(readSecretFile "WEB_PASSWORD_HASH_FILE" "$WEB_PASSWORD_HASH_FILE")"
  elif [ -n "${WEB_PASSWORD_HASH:-}" ]; then
    explicit_hash="$WEB_PASSWORD_HASH"
  fi

  if [ -n "$explicit_hash" ]; then
    if [[ "$explicit_hash" != \$argon2id\$* ]]; then
      error "WEB_PASSWORD_HASH must be a valid Argon2id PHC string (\$argon2id\$v=19\$m=65536,t=4,p=1\$)."
      exit 2
    fi
    local payload
    payload="$(printf "AUTH_USER=%s\nAUTH_PASSWORD_HASH='%s'\nAUTH_SESSION_SECRET=%s" "$WEB_USER" "$explicit_hash" "$existing_secret")"
    writeFileAtomicMode "$AUTH_GATE_SECRETS" "$payload" "0600" || return 1
    setOwner "$AUTH_GATE_SECRETS" || true
    info "Web UI authentication enabled (Argon2id Gate) for user '${WEB_USER}' using provided PHC hash."
    return 0
  fi

  local explicit_pw=""
  if [ -n "${WEB_PASSWORD_FILE:-}" ]; then
    explicit_pw="$(readSecretFile "WEB_PASSWORD_FILE" "$WEB_PASSWORD_FILE")"
  elif [ -n "${WEB_PASSWORD:-}" ]; then
    explicit_pw="$WEB_PASSWORD"
  fi

  if [ -n "$explicit_pw" ]; then
    local pw_hash
    if ! pw_hash="$(printf '%s' "$explicit_pw" | fnxvm-auth-gate --hash-password)"; then
      error "Failed to compute Argon2id hash for WEB_PASSWORD!"
      return 1
    fi
    local payload
    payload="$(printf "AUTH_USER=%s\nAUTH_PASSWORD_HASH='%s'\nAUTH_SESSION_SECRET=%s" "$WEB_USER" "$pw_hash" "$existing_secret")"
    writeFileAtomicMode "$AUTH_GATE_SECRETS" "$payload" "0600" || return 1
    setOwner "$AUTH_GATE_SECRETS" || true
    info "Web UI authentication enabled (Argon2id Gate) for user '${WEB_USER}'."
    return 0
  fi

  # Reuse persisted Argon2id credentials if valid.
  if [ -s "$AUTH_GATE_SECRETS" ] && grep -Eq "^AUTH_PASSWORD_HASH='?\\\$argon2id\\\$" "$AUTH_GATE_SECRETS"; then
    chmod 0600 "$AUTH_GATE_SECRETS" || true
    local persisted_user
    persisted_user="$(awk -F= '/^AUTH_USER=/{print $2; exit}' "$AUTH_GATE_SECRETS" | tr -d "\"'\r\n ")"
    info "Web UI authentication enabled (Argon2id Gate) using persisted Argon2id hash for user '${persisted_user}' (${AUTH_GATE_SECRETS})."
    info "To rotate credentials, remove ${AUTH_GATE_SECRETS} and restart, or set WEB_PASSWORD_FILE / WEB_PASSWORD / WEB_PASSWORD_HASH."
    return 0
  fi

  # First start with no explicit password: generate strong random password,
  # persist ONLY its Argon2id hash under /storage/.fnxvm-auth, and print plaintext once.
  GENERATED_SECRET="$(generateRandomSecret 24)"
  local pw_hash
  if ! pw_hash="$(printf '%s' "$GENERATED_SECRET" | fnxvm-auth-gate --hash-password)"; then
    error "Failed to compute Argon2id hash for first-start password!"
    return 1
  fi
  local payload
  payload="$(printf "AUTH_USER=%s\nAUTH_PASSWORD_HASH='%s'\nAUTH_SESSION_SECRET=%s" "$WEB_USER" "$pw_hash" "$existing_secret")"
  writeFileAtomicMode "$AUTH_GATE_SECRETS" "$payload" "0600" || return 1
  setOwner "$AUTH_GATE_SECRETS" || true
  return 0
}

configureBasicCredentials() {

  local explicit_pw=""
  if [ -n "${WEB_PASSWORD_FILE:-}" ]; then
    explicit_pw="$(readSecretFile "WEB_PASSWORD_FILE" "$WEB_PASSWORD_FILE")"
  elif [ -n "${WEB_PASSWORD:-}" ]; then
    explicit_pw="$WEB_PASSWORD"
  fi

  if [ -n "$explicit_pw" ]; then
    local entry
    if ! entry="$(printf '%s' "$explicit_pw" | htpasswd -niB -C 10 "$WEB_USER" 2>/dev/null)"; then
      error "Failed to generate bcrypt htpasswd entry!"
      return 1
    fi
    writeHtpasswdAtomic "$HTPASSWD_RUNTIME" "$entry" || return 1
    writeHtpasswdAtomic "$HTPASSWD_PERSIST" "$entry" || return 1
    setOwner "$HTPASSWD_PERSIST" || true
    info "Web UI authentication enabled (HTTP Basic + bcrypt) for user '${WEB_USER}'."
    return 0
  fi

  if [ -s "$HTPASSWD_PERSIST" ] && grep -Eq '^[^:]+:\$2[aby]\$[0-9]{2}\$' "$HTPASSWD_PERSIST"; then
    (
      umask 077
      cp -f -- "$HTPASSWD_PERSIST" "$HTPASSWD_RUNTIME"
      chmod 0600 "$HTPASSWD_RUNTIME"
    ) || return 1
    local persisted_user
    persisted_user="$(cut -d: -f1 "$HTPASSWD_PERSIST" | head -n 1)"
    info "Web UI authentication enabled using persisted bcrypt hash for user '${persisted_user}' (${HTPASSWD_PERSIST})."
    info "To rotate credentials, remove ${HTPASSWD_PERSIST} and restart, or set WEB_PASSWORD_FILE / WEB_PASSWORD."
    return 0
  fi

  GENERATED_SECRET="$(generateRandomSecret 24)"
  local entry
  if ! entry="$(printf '%s' "$GENERATED_SECRET" | htpasswd -niB -C 10 "$WEB_USER" 2>/dev/null)"; then
    error "Failed to generate bcrypt htpasswd entry for first-start password!"
    return 1
  fi
  writeHtpasswdAtomic "$HTPASSWD_RUNTIME" "$entry" || return 1
  writeHtpasswdAtomic "$HTPASSWD_PERSIST" "$entry" || return 1
  setOwner "$HTPASSWD_PERSIST" || true
  return 0
}

configureAuthentication() {

  if [ -n "${PROTECT:-}" ] || [ -n "${PASS:-}" ]; then
    warn "Legacy PROTECT/PASS environment variables are deprecated; use WEB_AUTH, WEB_USER, WEB_PASSWORD, or WEB_PASSWORD_FILE."
  fi

  printf '%s\n' "$WEB_AUTH_MODE" > "$AUTH_MODE_FILE"

  if [ "$WEB_AUTH_MODE" = "off" ]; then
    {
      echo "======================================================================"
      echo "WARNING: WEB_AUTH=N - Web UI authentication is DISABLED!"
      echo "Port ${WEB_PORT} (including /websockify) is accessible WITHOUT credentials."
      echo "Do NOT expose port ${WEB_PORT} to untrusted networks without an"
      echo "external authenticating reverse proxy."
      echo "======================================================================"
    } >&2

    writeAuthNginxIncludes "off" || return 1
    return 0
  fi

  if [[ "$WEB_USER" =~ [:\'\"=[:space:]] || "$WEB_USER" == *$'\n'* || "$WEB_USER" == *$'\r'* ]]; then
    error "WEB_USER must not contain colons, quotes, equals signs, or whitespace."
    exit 2
  fi

  if [ "$WEB_AUTH_MODE" = "basic" ]; then
    configureBasicCredentials || return 1
    writeAuthNginxIncludes "basic" || return 1
    return 0
  fi

  configureGateCredentials || return 1
  writeAuthNginxIncludes "gate" || return 1
  return 0
}

configureVncPassword() {

  local vnc_pw=""
  local vnc_source=""

  if [ -n "${VNC_PASSWORD_FILE:-}" ]; then
    vnc_pw="$(readSecretFile "VNC_PASSWORD_FILE" "$VNC_PASSWORD_FILE")"
    vnc_source="explicit"
  elif [ -n "${VNC_PASSWORD:-}" ]; then
    vnc_pw="$VNC_PASSWORD"
    vnc_source="explicit"
  elif [ -s "$VNC_SECRET_PERSIST" ]; then
    vnc_pw="$(head -c 64 "$VNC_SECRET_PERSIST" | tr -d '\r\n')"
    vnc_source="persisted"
  else
    vnc_pw="$(generateRandomSecret 8)"
    vnc_source="generated"
    writeHtpasswdAtomic "$VNC_SECRET_PERSIST" "$vnc_pw" || {
      error "Failed to persist generated VNC password to ${VNC_SECRET_PERSIST}!"
      return 1
    }
    setOwner "$VNC_SECRET_PERSIST" || true
  fi

  if [ "${#vnc_pw}" -gt 8 ]; then
    warn "VNC RFB protocol supports at most 8 characters; using the first 8 characters of VNC password."
    vnc_pw="${vnc_pw:0:8}"
  fi

  mkdir -p "$FNXVM_SECRET_DIR" && chmod 0700 "$FNXVM_SECRET_DIR" || {
    error "Failed to create secret staging directory ${FNXVM_SECRET_DIR}!"
    return 1
  }

  writeHtpasswdAtomic "$VNC_PASSWORD_TMP" "$vnc_pw" || {
    error "Failed to stage ephemeral VNC password!"
    return 1
  }
  export VNC_PASSWORD_TMP

  if [ -n "$GENERATED_SECRET" ]; then
    echo
    echo "======================================================================"
    echo "FNXVM first-start credentials (printed ONCE - save now!):"
    if [ "$WEB_AUTH_MODE" = "gate" ]; then
      echo "  Web UI (port ${WEB_PORT}, Argon2id Authentication Gate):"
    else
      echo "  Web UI (port ${WEB_PORT}, HTTP Basic Auth):"
    fi
    echo "    Username: ${WEB_USER}"
    echo "    Password: ${GENERATED_SECRET}"
    if [ "$vnc_source" = "generated" ]; then
      echo "  VNC (port ${VNC_PORT}, independent secret, RFB max 8 chars):"
      echo "    Password: ${vnc_pw}"
    else
      echo "  VNC (port ${VNC_PORT}): using configured VNC_PASSWORD / VNC_PASSWORD_FILE."
    fi
    if [ "$WEB_AUTH_MODE" = "gate" ]; then
      echo "  Only the Web UI Argon2id hash is persisted in ${AUTH_GATE_SECRETS}."
    else
      echo "  Only the Web UI bcrypt hash is persisted in ${HTPASSWD_PERSIST}."
    fi
    echo "  The VNC secret is persisted mode 0600 in ${VNC_SECRET_PERSIST}."
    echo "  To rotate: delete these files and restart, or set"
    echo "  WEB_PASSWORD_FILE / WEB_PASSWORD (and VNC_PASSWORD_FILE / VNC_PASSWORD)."
    echo "======================================================================"
    echo
  else
    case "$vnc_source" in
      "explicit" )
        info "VNC authentication enabled on port ${VNC_PORT} (using configured VNC password)." ;;
      "persisted" )
        info "VNC authentication enabled on port ${VNC_PORT} (using persisted independent secret ${VNC_SECRET_PERSIST})." ;;
      "generated" )
        echo "❯ VNC authentication (port ${VNC_PORT}): generated an independent VNC password (RFB max 8 chars), printed ONCE:"
        echo "❯   VNC password: ${vnc_pw}"
        echo "❯ It is persisted mode 0600 in ${VNC_SECRET_PERSIST}; set VNC_PASSWORD_FILE or VNC_PASSWORD to choose your own." ;;
    esac
  fi

  GENERATED_SECRET=""
  vnc_pw=""

  return 0
}

startAuthGate() {

  [ "$WEB_AUTH_MODE" = "gate" ] || return 0

  FNXVM_AUTH_SOCKET="$AUTH_GATE_SOCKET" \
  FNXVM_AUTH_SECRETS="$AUTH_GATE_SECRETS" \
  FNXVM_AUTH_DB="$AUTH_GATE_DB" \
  WEB_USER_EMAIL="$WEB_USER_EMAIL" \
  AUTH_USER_EMAIL="${AUTH_USER_EMAIL:-}" \
  WEB_AUTH_DURATION="$WEB_AUTH_DURATION" \
  WEB_AUTH_TRUST_PROXY="$WEB_AUTH_TRUST_PROXY" \
  WEB_AUTH_SECURE_COOKIE="$WEB_AUTH_SECURE_COOKIE" \
  WEB_AUTH_RATE_LIMIT="$WEB_AUTH_RATE_LIMIT" \
  WEB_AUTH_RATE_WINDOW="$WEB_AUTH_RATE_WINDOW" \
  WEB_AUTH_WEBAUTHN_RP_ID="$WEB_AUTH_WEBAUTHN_RP_ID" \
  WEB_AUTH_WEBAUTHN_ORIGIN="$WEB_AUTH_WEBAUTHN_ORIGIN" \
  AUTH_WEBAUTHN_RP_ID="${AUTH_WEBAUTHN_RP_ID:-}" \
  AUTH_WEBAUTHN_ORIGIN="${AUTH_WEBAUTHN_ORIGIN:-}" \
  AUTH_TITLE="${AUTH_TITLE:-}" \
  AUTH_SUBTITLE="${AUTH_SUBTITLE:-}" \
  WEB_AUTH_TITLE="${WEB_AUTH_TITLE:-}" \
  WEB_AUTH_SUBTITLE="${WEB_AUTH_SUBTITLE:-}" \
  WEB_TLS="$WEB_TLS" \
  /usr/local/bin/fnxvm-auth-gate >"$AUTH_GATE_LOG" 2>&1 &

  local pid=$!

  if ! echo "$pid" > "$AUTH_GATE_PID"; then
    kill "$pid" 2>/dev/null || :
    rm -f -- "$AUTH_GATE_PID"
    return 1
  fi

  local i
  for (( i = 1; i <= 50; i++ )); do
    if ! isAlive "$pid"; then
      rm -f -- "$AUTH_GATE_PID" "$AUTH_GATE_SOCKET"
      [ -s "$AUTH_GATE_LOG" ] && cat "$AUTH_GATE_LOG" >&2
      error "Failed to start fnxvm-auth-gate!"
      return 1
    fi
    if [ -S "$AUTH_GATE_SOCKET" ]; then
      local db_file
      for db_file in "$AUTH_GATE_DB" "${AUTH_GATE_DB}-wal" "${AUTH_GATE_DB}-shm"; do
        [ -f "$db_file" ] && setOwner "$db_file" || true
      done
      return 0
    fi
    sleep 0.1
  done

  pKill "$pid" 2
  isAlive "$pid" && kill -9 -- "$pid" 2>/dev/null || :
  rm -f -- "$AUTH_GATE_PID" "$AUTH_GATE_SOCKET"
  [ -s "$AUTH_GATE_LOG" ] && cat "$AUTH_GATE_LOG" >&2
  error "fnxvm-auth-gate did not create its socket!"
  return 1
}

startWebServer() {

  nginx -e stderr || return 1

  return 0
}

stopWebServer() {

  local pid

  if readPidFile pid "$WEB_PID"; then

    pKill "$pid" 2

    if isAlive "$pid"; then
      kill -9 -- "$pid" 2>/dev/null || :
    fi

  fi

  rm -f -- "$WEB_PID" "$HEALTH_SOCKET"
  return 0
}

startWebsocketServer() {

  websocketd \
    --unixsocket="$WSD_SOCKET" \
    /run/socket.sh \
    >"$WSD_LOG" 2>&1 &

  local pid=$!

  if ! echo "$pid" > "$WSD_PID"; then
    kill "$pid" 2>/dev/null || :
    rm -f -- "$WSD_PID"
    return 1
  fi

  local i
  for (( i = 1; i <= 50; i++ )); do

    if ! isAlive "$pid"; then
      rm -f -- "$WSD_PID" "$WSD_SOCKET"
      [ -s "$WSD_LOG" ] && cat "$WSD_LOG" >&2
      error "Failed to start websocket server!"
      return 1
    fi

    [ -S "$WSD_SOCKET" ] && return 0

    sleep 0.1

  done

  pKill "$pid" 2

  if isAlive "$pid"; then
    kill -9 -- "$pid" 2>/dev/null || :
  fi

  rm -f -- "$WSD_PID" "$WSD_SOCKET"
  [ -s "$WSD_LOG" ] && cat "$WSD_LOG" >&2

  error "Websocket server did not create its socket!"
  return 1
}

stopWebsocketServer() {

  local pid

  if readPidFile pid "$WSD_PID"; then

    pKill "$pid" 2

    if isAlive "$pid"; then
      kill -9 -- "$pid" 2>/dev/null || :
    fi

  fi

  rm -f -- "$WSD_PID" "$WSD_SOCKET"
  return 0
}

startAudioServer() {

  websocketd \
    --unixsocket="$AUX_SOCKET" \
    --binary=true \
    nc -U "$AUDIO_SOCKET" \
    >"$AUX_LOG" 2>&1 &

  local pid=$!

  if ! echo "$pid" > "$AUX_PID"; then
    kill "$pid" 2>/dev/null || :
    rm -f -- "$AUX_PID"
    return 1
  fi

  local i
  for (( i = 1; i <= 50; i++ )); do

    if ! isAlive "$pid"; then
      rm -f -- "$AUX_PID" "$AUX_SOCKET"
      [ -s "$AUX_LOG" ] && cat "$AUX_LOG" >&2
      error "Failed to start audio websocket server!"
      return 1
    fi

    [ -S "$AUX_SOCKET" ] && return 0

    sleep 0.1

  done

  pKill "$pid" 2

  if isAlive "$pid"; then
    kill -9 -- "$pid" 2>/dev/null || :
  fi

  rm -f -- "$AUX_PID" "$AUX_SOCKET"
  [ -s "$AUX_LOG" ] && cat "$AUX_LOG" >&2

  error "Audio websocket server did not create its socket!"
  return 1
}

stopAudioServer() {

  local pid

  if readPidFile pid "$AUX_PID"; then

    pKill "$pid" 2

    if isAlive "$pid"; then
      kill -9 -- "$pid" 2>/dev/null || :
    fi

  fi

  rm -f -- "$AUX_PID" "$AUX_SOCKET"
  return 0
}

cleanupServers() {

  rm -f -- \
    "$WSD_PID" "$AUX_PID" "$WEB_PID" "$AUTH_GATE_PID" \
    "$WSD_SOCKET" "$WSD_COMMAND" "$AUX_SOCKET" \
    "$HEALTH_SOCKET" "$AUTH_GATE_SOCKET" "$VNC_PASSWORD_TMP" \
    "$AUTH_MODE_FILE" "$WSD_LOG" "$AUX_LOG" "$AUTH_GATE_LOG" || :

  return 0
}

stopAllServers() {

  local pids=( "${WEB_PID:-}" "${AUTH_GATE_PID:-}" "${WSD_PID:-}" "${AUX_PID:-}")

  mKill "${pids[@]}"

  cleanupServers

  return 0
}

prepareWebFiles() {

  cleanupServers

  cp -R /var/www/* "$QEMU_DIR" || return 1

  return 0
}

validatePorts() {

  if [[ ! "$WEB_PORT" =~ ^[0-9]+$ ]] || (( 10#$WEB_PORT < 1 || 10#$WEB_PORT > 65535 )); then
    error "Invalid WEB_PORT '${WEB_PORT}'. Expected an integer between 1 and 65535."
    exit 2
  fi
  WEB_PORT="$(( 10#$WEB_PORT ))"

  if [[ ! "$VNC_PORT" =~ ^[0-9]+$ ]] || (( 10#$VNC_PORT > 65535 )); then
    error "Invalid VNC_PORT '${VNC_PORT}'. Expected an integer between 5900 and 65535."
    exit 2
  fi
  VNC_PORT="$(( 10#$VNC_PORT ))"

  if (( VNC_PORT < 5900 )); then
    warn "VNC port cannot be set lower than 5900, ignoring value $VNC_PORT."
    VNC_PORT="5900"
  fi

  return 0
}

validatePorts
prepareWebFiles

html "Starting $APP for $ENGINE"

if disabled "${WEB:-}"; then
  configureVncPassword || return 1
  return 0
fi

configureWebServer
configureVncPassword || return 1

if ! startAuthGate || ! startWebServer || ! startWebsocketServer; then
  stopAllServers || return $?
  return 1
fi

return 0
