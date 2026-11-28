# WhatsUp (TP4) — Sistema de Mensageria Segura com TLS 1.3 + OAuth 2.0 / OIDC + E2E

## Visão geral

O **WhatsUp TP4** estende o sistema de mensageria ponta a ponta (E2E) do Trabalho Prático 3 adicionando duas novas camadas de segurança **sem alterar o modelo E2E**:

1. **Canal de transporte protegido por TLS 1.3 obrigatório** (certificado X.509 emitido por AC pública — **Let's Encrypt** — com verificação de cadeia e hostname no cliente).
2. **Autenticação e autorização real de usuários via OAuth 2.0 / OpenID Connect (Google)** usando **Authorization Code + PKCE (S256)**, servidor HTTP local de callback com páginas HTML de retorno e validação completa de ID Token (JWT) via **JWKS do Google** no servidor.

O servidor continua atuando apenas como **relay** para mensagens E2E: ele valida a identidade Google e encaminha os frames cifrados, mas **não consegue decifrar o conteúdo das mensagens**.

![](/public/whatsup-logo.png)

### Garantias de segurança

1. **Segurança no transporte (TLS 1.3):** oculta metadados (`id_token`, `client_id`, `pk_C`, e-mail e framing TCP) contra sniffing e MITM no canal cliente↔servidor.
2. **Identidade real e controle de acesso (OAuth 2.0 / OIDC):** apenas usuários autenticados pelo Google com e-mail verificado (`email_verified = true`) e aprovados pelas políticas do servidor (domínio permitido, blocklist por `sub` e limite de sessões simultâneas) podem conectar.
3. **Confidencialidade e integridade E2E (TP3 preservado):** X25519 + HKDF-SHA256 + AES-128-GCM (AEAD) garante que apenas o destinatário decifra e detecta adulterações (`InvalidTag`).
4. **Defesa em profundidade:** a assinatura RSA-PSS interna do TP3 (`certs/server.crt`) continua ativa dentro do túnel TLS 1.3 para autenticar o handshake interno e os anúncios administrativos v2 (incluindo o e-mail dos peers).
5. **Sigilo perfeito e anti-replay:** chaves efêmeras X25519 por sessão e contadores monotônicos (`seq_send`, `seq_recv`) + `nonce = IV_base(4B) || seq_no(8B)`.

---

## Dois certificados distintos

O TP4 utiliza **dois certificados com papéis independentes** — não os troque de lugar:

| Certificado | Emissor | Onde vive | Para quê |
|---|---|---|---|
| `certs/server.crt` | Autoassinado (`tools/generate_certificate.py`) | Gerado pelo servidor e pinado no cliente | Assinatura RSA-PSS do handshake interno e anúncios administrativos (defesa em profundidade herdada do TP3) |
| `certs/tls/fullchain.pem` + `certs/tls/privkey.pem` | **Let's Encrypt** (AC pública) | Servidor TLS (`CERT_DIR`) | Túnel **TLS 1.3** de transporte (TP4), validado pela cadeia padrão de ACs do sistema operacional + verificação de hostname |

> **Nota sobre cipher suites no TLS 1.3:** a suite recomendada pelo enunciado (`TLS_AES_128_GCM_SHA256`) é obrigatória na RFC 8446 e negociada por padrão pelo OpenSSL quando `minimum_version = ssl.TLSVersion.TLSv1_3` está ativo.

---

## Diagrama de sequência (TP4)

```mermaid
sequenceDiagram
    participant C as Cliente (Terminal + Loopback HTTP)
    participant G as Google Identity (OAuth 2.0 / OIDC)
    participant S as Servidor (TLS 1.3 + Relay)

    C->>G: 1. Abre navegador (PKCE S256, state, nonce, scope=openid email profile)
    G-->>C: 2. Redirect http://127.0.0.1:<porta>/callback?code=...&state=...
    C->>C: 3. Valida state e responde Mini HTML (sucesso/erro)
    C->>G: 4. POST /token (code + code_verifier + client_id + client_secret)
    G-->>C: 5. id_token (JWT) — cliente confere nonce local
    C->>S: 6. Conexão TCP + Handshake TLS 1.3 (Let's Encrypt + hostname verificado)
    C->>S: 7. Frame AUTH (token_len || id_token || nonce)
    S->>S: 8. Valida JWKS/RS256, iss, aud, exp, iat, nonce, email_verified + políticas
    S-->>C: 9. Frame AUTH_OK (email) [ou AUTH_FAIL (reason) + close]
    C->>S: 10. Registro TP3 (client_id + pk_C) — dentro do túnel TLS
    S-->>C: 11. Handshake TP3 (server.crt + assinatura RSA-PSS + salt_srv)
    S-->>C: 12. Anúncio Admin v2 assinado (id + pk + email)
    C->>C: 13. Derivação E2E (X25519 + HKDF) e mensagens AES-128-GCM (inalterado)
```

---

## Configuração e execução

### 1. Instalação das dependências

**Windows (PowerShell):**
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

**Linux / macOS:**
```bash
python3 -m venv venv
source venv/bin/activate
python3 -m pip install -r requirements.txt
```

### 2. Configurar credenciais Google OAuth 2.0 / OIDC

1. Acesse [Google Cloud Console](https://console.cloud.google.com/) e crie um projeto (ex.: `whatsup-tp4`).
2. Vá em **APIs e Serviços → Tela de consentimento OAuth → Externo**, preencha nome do app e e-mails de contato (`openid`, `email` e `profile` são escopos básicos).
3. Cadastre os **usuários de teste** (todos os e-mails Google que farão login na demonstração).
4. Vá em **Credenciais → Criar credenciais → ID do cliente OAuth → Tipo: Aplicativo para desktop**.
5. Copie o `Client ID` e `Client Secret` para o arquivo `.env` local (nunca commite o `.env`).

### 3. Domínio público (DuckDNS) e certificado Let's Encrypt

1. Crie um subdomínio gratuito em `duckdns.org` (ex.: `meuwhatsup.duckdns.org`) apontando para o IP público do servidor e libere/encaminhe a porta **8443** até o servidor.
2. Emita o certificado X.509 com **Certbot**:
   - **Rota A (HTTP-01, porta 80 temporária):**
     ```bash
     sudo certbot certonly --standalone -d meuwhatsup.duckdns.org --agree-tos -m SEU_EMAIL -n
     ```
   - **Rota B (DNS-01 com DuckDNS, dispensa porta 80):**
     ```bash
     pip install certbot-dns-duckdns
     echo "dns_duckdns_token = SEU_TOKEN" > ~/duckdns.ini && chmod 600 ~/duckdns.ini
     sudo certbot certonly --dns-duckdns -d meuwhatsup.duckdns.org --dns-duckdns-credentials ~/duckdns.ini
     ```
3. Copie `fullchain.pem` e `privkey.pem` para `certs/tls/` (já protegido pelo `.gitignore`):
   ```bash
   mkdir -p certs/tls
   sudo cp /etc/letsencrypt/live/meuwhatsup.duckdns.org/fullchain.pem certs/tls/
   sudo cp /etc/letsencrypt/live/meuwhatsup.duckdns.org/privkey.pem certs/tls/
   ```
   *(No Windows, você pode emitir em uma VPS/WSL Linux ou via `win-acme` / `certbot` e copiar `fullchain.pem` e `privkey.pem` para `certs\tls\`.)*
4. Para renovação automática no Linux, configure um deploy hook em `/etc/letsencrypt/renewal-hooks/deploy/whatsup-copy.sh`.

### 4. Criar o arquivo `.env`

Copie `.env.example` para `.env` e preencha os valores reais:

```powershell
Copy-Item .env.example .env
```

Principais variáveis:
- `WHTS_DOMAIN`: domínio público do certificado Let's Encrypt (usado em `server_hostname` no cliente).
- `WHTS_TLS_PORT`: porta TLS 1.3 (padrão `8443`).
- `WHTS_BIND`: endereço de escuta do servidor (padrão `0.0.0.0`).
- `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET`: credenciais OAuth Desktop do Google.
- `ALLOWED_EMAIL_DOMAINS`: domínios permitidos separados por vírgula (vazio libera qualquer domínio com `email_verified=true`).
- `BLOCKED_GOOGLE_SUBS`: lista de `sub` bloqueados.
- `MAX_SESSIONS_PER_USER`: máximo de conexões simultâneas por usuário (padrão `2`).

### 5. Executar servidor, clientes e testes

```powershell
# Suíte completa de testes automatizados (TP3 + TP4, 100% offline)
python -m unittest discover -s tests -v

# Iniciar o servidor TLS 1.3
python server.py

# Iniciar clientes (em terminais separados; abre navegador para login Google)
python client.py
```

---

## Como acompanhar as fases no código

| Fase | Caminho no código |
|---|---|
| 0 — Credenciais RSA internas (defesa em profundidade) | `server.main()` chama `generate_server_credentials()` em `tools/generate_certificate.py`. |
| 1 — Login Google OAuth 2.0 + PKCE (S256) | `client.main()` executa `run_login()` em `protocol/auth.py` (PKCE, `LoopbackCallbackServer` com mini HTML e troca do código). |
| 2 — Túnel TLS 1.3 obrigatório | `protocol/tls.py` (`server_context()` e `client_context()`); usado em `server.main()` e `client.connect_tls()`. |
| 3 — Frame AUTH e validação OIDC/JWKS + políticas | `protocol/auth_frames.py` (wire format AUTH/AUTH_OK/AUTH_FAIL) + `protocol/jwt_validation.py` (`validate_id_token()`, `authorize_user()`) + `server.authenticate_connection()`. |
| 4 — Registro e handshake RSA-PSS (dentro do TLS) | `client.main()` envia `id + pk_C`; `server.registration()` responde com `create_server_handshake_response()` (`protocol/handshake.py`). |
| 5 — Anúncio assinado de peers v2 (com e-mail) | `protocol/admin.py` (`ADMIN_VERSION = 2`, assinatura RSA-PSS cobrindo o e-mail) + `client.apply_admin_frame()`. |
| 6 — Derivação E2E (TP3 intocado) | `client.add_peer()` chama `derive_e2e_keys()` em `protocol/crypto.py` (X25519 + HKDF-SHA256). |
| 7 — Cifragem, relay e anti-replay E2E (TP3 intocado) | `client.send_chat_message()` → `encrypt_e2e_message()`; `server.handle_client()` encaminha sem decifrar; `client.receive_messages()` → `validate_and_decrypt_frame()`. |
| UI Terminal | `client_terminal.py` exibe e-mail autenticado, indicador TLS 1.3 + E2E e lista de peers por e-mail mantendo roteamento E2E por UUID. |

---

## Detalhes técnicos das camadas do TP4

### FASE TLS 1.3 (`protocol/tls.py`)
- O servidor usa `ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)` com `minimum_version = ssl.TLSVersion.TLSv1_3` e carrega `fullchain.pem` + `privkey.pem`. O listener TCP plano foi removido.
- O cliente usa `ssl.create_default_context()` com `minimum_version = ssl.TLSVersion.TLSv1_3`, `check_hostname = True`, `verify_mode = ssl.CERT_REQUIRED` e `server_hostname = WHTS_DOMAIN`.

### FASE OAuth 2.0 / OIDC (`protocol/auth.py`, `protocol/auth_frames.py`, `protocol/jwt_validation.py`)
- **Cliente:** gera `code_verifier` (RFC 7636), `code_challenge` (S256), `state` (anti-CSRF) e `nonce` (43 chars ASCII), sobe servidor loopback efêmero em `http://127.0.0.1:<porta>/callback`, abre o navegador na página do Google com `scope=openid email profile`, recebe o `code`, troca no endpoint `/token` com `code_verifier` e envia `AUTH(id_token, nonce)` **somente após** o túnel TLS 1.3 estar estabelecido.
- **Wire format AUTH** (prefixado por 4 bytes big-endian, limite `MAX_AUTH_PAYLOAD = 8192`):
  - `AUTH` (C → S): `token_len(4B) || id_token(UTF-8) || nonce(43B ASCII)`
  - `AUTH_OK` (S → C): `0x01 || email_len(4B) || email(UTF-8)`
  - `AUTH_FAIL` (S → C): `0x00 || reason_len(4B) || reason(UTF-8)`
- **Servidor:** valida assinatura RS256 via `PyJWKClient` (cacheado em thread separada via `asyncio.to_thread`), `exp`, `iat` (rejeita futuro além do leeway de 60s e tokens antigos), `aud == GOOGLE_CLIENT_ID`, `iss in {"accounts.google.com", "https://accounts.google.com"}`, `nonce` e `email_verified is True`. Em seguida aplica as políticas (`ALLOWED_EMAIL_DOMAINS`, `BLOCKED_GOOGLE_SUBS`, `MAX_SESSIONS_PER_USER`) e associa `client_id` (UUIDv4) ↔ `google_sub` ↔ `email` na tabela `sessions`.
- **Higiene de dados:** nenhum `id_token` é impresso em logs ou salvo em disco.

---

## Demonstração prática (Apresentação)

Execute os utilitários abaixo para validar e apresentar cada requisito do TP4:

```powershell
# 1. Ver o roteiro completo da apresentação
python -m tools.demo_tp4

# 2. Executar demonstração local automatizada (TLS 1.3 + OIDC simulado + E2E + rejeições)
python -m tools.demo_tp4 --local-demo

# 3. Provar que o servidor/relay não consegue decifrar mensagens E2E (InvalidTag)
python -m tools.demo_e2e_server_cannot_decrypt

# 4. Provar que usuário não autenticado / token adulterado é rejeitado
python -m tools.tampered_token              # contra servidor real (.env)
python -m tools.tampered_token --local-demo # demonstração offline local
```

### Validando TLS 1.3 e ocultação de metadados

- **Conferir cadeia Let's Encrypt e TLS 1.3:**
  ```bash
  openssl s_client -connect seu-dominio.duckdns.org:8443 -servername seu-dominio.duckdns.org -brief < /dev/null
  ```
- **Capturar tráfego com Wireshark / `tshark`:**
  ```bash
  tshark -i any -f "tcp port 8443" -d tcp.port==8443,tls
  ```
  Todo o tráfego pós-handshake (incluindo `AUTH`, `client_id`, `pk_C` e anúncios com e-mail) aparece como `TLSv1.3 Application Data` opaco.

---

## Conformidade com o modelo E2E do TP3

Os módulos centrais do E2E do TP3 permaneceram **inalterados**:
- `protocol/crypto.py` — X25519 + HKDF-SHA256 + AES-128-GCM, `nonce = IV_base(4B) || seq_no(8B)` e anti-replay estrito (`seq_no == seq_recv + 1`).
- `protocol/handshake.py` — assinatura RSA-PSS sobre `SHA256(pk_S || pk_C || client_id || salt_srv)` com pinning de `certs/server.crt`.
- `protocol/keys.py` — geração e serialização raw 32B de chaves X25519.
- `protocol/framing.py` — framing TCP de 4 bytes big-endian (`MAX_FRAME_SIZE = 4200`).
