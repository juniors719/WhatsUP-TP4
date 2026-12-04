# WhatsUp - Sistema de Mensageria Multi-Cliente (TLS 1.3 + OAuth 2.0/OIDC + E2E)

## Visão geral

O WhatsUp é uma aplicação de mensageria com criptografia ponta a ponta (E2E). Clientes trocam mensagens cifradas,
enquanto o servidor atua como relay: ele gerencia conexões e encaminha frames, mas não
decifra o conteúdo das mensagens.

O Trabalho Prático 4 estende o TP3 com duas camadas novas de segurança, **sem alterar o modelo E2E**:

1. **Canal de transporte protegido por TLS 1.3:** certificado X.509 emitido pelo **Let's Encrypt**, com verificação de cadeia de ACs e hostname no cliente. Todo o protocolo do TP3 passa a rodar dentro do túnel.
2. **Autenticação real de usuários via OAuth 2.0 / OpenID Connect (Google):** Authorization Code + PKCE (S256) e validação completa do ID Token (JWT) pelo servidor, com políticas de autorização.

### Garantias

1. **Segurança do transporte:** TLS 1.3 obrigatório cifra o canal cliente↔servidor; metadados que antes trafegavam em claro (`id_token`, `client_id`, `pk_C`, e-mail, framing TCP) agora ficam ocultos contra sniffing e MITM.
2. **Identidade real e controle de acesso:** somente contas Google autenticadas, com e-mail verificado (`email_verified = true`) e aprovadas pelas políticas do servidor (domínio permitido, blocklist por `sub`, limite de sessões) podem conectar.
3. **Confidencialidade E2E:** AES-128-GCM cifra o conteúdo das mensagens e somente o alvo pode decifrar — o servidor continua sem ter a chave.
4. **Integridade:** a tag de autenticação do AES-GCM detecta adulterações nas mensagens; o handshake interno e os anúncios de peers são assinados com RSA-PSS.
5. **Autenticidade do servidor:** o cliente valida a cadeia de ACs e o hostname durante o TLS 1.3 e ainda confere, dentro do túnel, que o handshake interno veio da mesma identidade certificada.
6. **Proteção contra replay:** contadores de sequência por direção rejeitam mensagens repetidas ou "futuras"; os anúncios administrativos têm sequência própria com a mesma defesa.

## Navegação

- [Visão geral e garantias](#visao-geral)
- [Execução](#execucao)
- [Como acompanhar as fases no código](#como-acompanhar-as-fases-no-codigo)
- [Diagrama de sequência](#diagrama-de-sequencia)
- [FASE 0: Credenciais do servidor](#fase-0-credenciais-do-servidor)
- [FASE 1: Login Google (Cliente)](#fase-1-login-google-cliente)
- [FASE 2: Túnel TLS 1.3](#fase-2-tunel-tls-13)
- [FASE 3: Frame AUTH e validação OIDC (Servidor)](#fase-3-frame-auth-e-validacao-oidc-servidor)
- [FASE 4: Registro (Cliente)](#fase-4-registro-cliente)
- [FASE 5: Handshake (Servidor)](#fase-5-handshake-servidor)
- [FASE 6: Validação do handshake (Cliente)](#fase-6-validacao-do-handshake-cliente)
- [FASE 7: Registro na sessão e anúncio dos peers v2 (Servidor)](#fase-7-registro-na-sessao-e-anuncio-dos-peers-v2-servidor)
- [FASE 8: Derivação das chaves E2E](#fase-8-derivacao-das-chaves-e2e)
- [FASE 9: Cifragem E2E com AES-128-GCM](#fase-9-cifragem-e2e-com-aes-128-gcm)
- [FASE 10: Recepção, anti-replay e decifragem (Cliente B)](#fase-10-recepcao-anti-replay-e-decifragem-cliente-b)

---

## Execução

### 1. Dependências

```bash
python3 -m venv venv
source venv/bin/activate
python3 -m pip install -r requirements.txt
```

No Windows (PowerShell):

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

### 2. Credenciais Google (OAuth 2.0 / OIDC)

1. Acesse o [Google Cloud Console](https://console.cloud.google.com/) e crie um projeto (ex.: `whatsup-tp4`).
2. Em **APIs e Serviços → Tela de consentimento OAuth**, configure o tipo **Externo** e cadastre os **usuários de teste** (todos os e-mails que farão login na demonstração).
3. Em **Credenciais → Criar credenciais → ID do cliente OAuth**, escolha o tipo **Aplicativo para desktop**.
4. Copie o `Client ID` e o `Client Secret` para o arquivo `.env` (nunca commitado no git).

> O `client_id` do Google/OIDC é o identificador da **aplicação** registrada no Google. Já o `client_id` do protocolo de mensageria é o UUIDv4 gerado internamente para identificar a sessão do cliente (herdado do TP3). São coisas diferentes.

### 3. Domínio público e certificado Let's Encrypt

1. Crie um subdomínio gratuito no [DuckDNS](https://www.duckdns.org) (ex.: `meuwhatsup.duckdns.org`) apontando para o IP público do servidor e encaminhe a porta **8443**.
2. Emita o certificado com o Certbot:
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
3. Copie `fullchain.pem` e `privkey.pem` para `certs/tls/` (diretório protegido pelo `.gitignore`):

```bash
mkdir -p certs/tls
sudo cp /etc/letsencrypt/live/meuwhatsup.duckdns.org/fullchain.pem certs/tls/
sudo cp /etc/letsencrypt/live/meuwhatsup.duckdns.org/privkey.pem certs/tls/
```

### 4. Arquivo `.env`

Copie `.env.example` para `.env` e preencha os valores reais. Principais variáveis:

| Variável | Para quê |
|---|---|
| `WHTS_DOMAIN` | Domínio público do certificado (usado como `server_hostname` na validação TLS) |
| `WHTS_TLS_PORT` | Porta TLS 1.3 (padrão `8443`) |
| `WHTS_BIND` | Endereço de escuta do servidor (padrão `0.0.0.0`) |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | Credenciais OAuth Desktop do Google |
| `ALLOWED_EMAIL_DOMAINS` | Domínios de e-mail permitidos, separados por vírgula (vazio libera qualquer domínio verificado) |
| `BLOCKED_GOOGLE_SUBS` | Lista de `sub` Google bloqueados |
| `MAX_SESSIONS_PER_USER` | Máximo de conexões simultâneas por usuário (padrão `2`) |
| `CERT_DIR` | Diretório do certificado TLS (padrão `certs/tls`) |

### 5. Servidor, clientes e testes

```bash
python3 server.py
```

```bash
python3 client.py   # um terminal por cliente;
```

```bash
python3 -m unittest discover -s tests -v
```

Para conferir o TLS 1.3 e a ocultação de metadados:

```bash
openssl s_client -connect meuwhatsup.duckdns.org:8443 -servername meuwhatsup.duckdns.org -brief < /dev/null
```

No Wireshark/`tshark`, todo o tráfego pós-handshake aparece como `TLSv1.3 Application Data` opaco — sem `client_id`, `pk_C`, `id_token` ou e-mail em claro.

---

## Como acompanhar as fases no código

As fases do protocolo estão implementadas em mais de um arquivo. Use este mapa.

| Fase | Caminho no código |
|---|---|
| 0 - Credenciais e TLS 1.3 do servidor | `server.main()` chama `load_server_identity()` e `server_context()` em `protocol/tls.py`; configurações via `load_config()` em `config.py` (`.env`). |
| 1 - Login Google (PKCE) | `client.main()` chama `run_login()` em `protocol/auth.py` (`generate_pkce()`, `LoopbackCallbackServer`, `exchange_code_for_token()`). |
| 2 - Túnel TLS 1.3 | `client.connect_tls()` usa `client_context()` em `protocol/tls.py` (cadeia de AC + hostname, `minimum_version = TLSv1_3`). |
| 3 - Frame AUTH e validação OIDC | `client.authenticate_with_server()` monta o frame com `protocol/auth_frames.py`; `server.authenticate_connection()` valida com `validate_id_token()` e `authorize_user()` em `protocol/jwt_validation.py`. |
| 4 - Registro do cliente | `client.main()` gera o ID e o par X25519, monta o registro e chama `send_frame()` em `protocol/framing.py`. |
| 5 - Handshake do servidor | `server.registration()` usa `create_server_handshake_response()` em `protocol/handshake.py`. |
| 6 - Validação do handshake | `client.main()` verifica a resposta com `verify_server_handshake_response()` em `protocol/handshake.py` (fingerprint TLS + RSA-PSS). |
| 7 - Anúncio de peers v2 | `server.registration()` envia anúncios com `create_admin_frame()` de `protocol/admin.py` (versão 2, com e-mail assinado); `client.apply_admin_frame()` valida com `verify_admin_frame()`. |
| 8 - Derivação das chaves E2E | `client.add_peer()` usa `derive_e2e_keys()` em `protocol/crypto.py`. |
| 9 - Envio de mensagem | `client.send_chat_message()` chama `encrypt_e2e_message()` e depois `send_frame()`. |
| 10 - Recepção de mensagem | `client.receive_messages()` chama `validate_and_decrypt_frame()` em `protocol/crypto.py`. |

`client_terminal.py` contém a interface curses e o tratamento das teclas. Ela recebe estado e a função de envio do
`client.py`; a apresentação fica separada da lógica de protocolo, autenticação e criptografia. No TP4 o cabeçalho
exibe o e-mail autenticado e o indicador `TLS 1.3 + E2E`, e a lista de peers mostra o e-mail do usuário (o
roteamento das mensagens continua por UUID).

## Diagrama de sequência

![Diagrama de sequência do protocolo WhatsUp](/public/DiagramaDeSequencia-WhatsUP.svg)

O script Mermaid atualizado está em `public/DiagramaDeSequencia-WhatsUP.mmd`.

---

## FASE 0: Credenciais do servidor

O WhatsUp usa criptografia assimétrica e simétrica — agora em três camadas:

- **Assimétrica:** RSA assina o handshake interno e os anúncios administrativos; X25519 deriva as chaves E2E entre
  peers (FASE 8); o TLS 1.3 usa troca de chaves efêmera para proteger o transporte.
- **Simétrica:** AES-128-GCM cifra o conteúdo das mensagens (E2E); a suite `TLS_AES_128_GCM_SHA256` cifra o túnel
  de transporte.

![](/public/Criptografias.png)

**O que mudou em relação ao TP3:** o certificado do servidor não é mais autoassinado e gerado a cada inicialização.
Agora é um certificado X.509 emitido pelo **Let's Encrypt** (uma AC pública), fixo no disco:

| Arquivo | O que é |
|---|---|
| `certs/tls/fullchain.pem` | Certificado do servidor. Público |
| `certs/tls/privkey.pem` | Chave privada RSA correspondente. |


## FASE 1: Login Google (Cliente)

O cliente executa `run_login()` e autentica o usuário com o Google:

1. **Gera o material do PKCE:** `code_verifier` aleatório e secreto; `code_challenge = BASE64URL(SHA256(code_verifier))` sem padding.
2. **Gera `state` e `nonce`:** o `state` protege contra CSRF; o `nonce` (43 caracteres ASCII) será embutido no ID Token.
3. **Sobe um servidor HTTP loopback efêmero** em `127.0.0.1:<porta aleatória>/callback` para receber o redirect.
4. **Abre o navegador** na URL de autorização do Google com `scope=openid email profile`, `response_type=code`, `code_challenge`, `code_challenge_method=S256`, `state` e `nonce`.
5. O usuário autentica no Google e o navegador é redirecionado ao loopback com `code` e `state`.
6. **Valida o `state`** (comparação em tempo constante) e responde ao navegador com uma página HTML de sucesso ou erro.
7. **Troca o código no endpoint `/token`:** `POST` com `code`, `code_verifier`, `client_id`, `client_secret` e `redirect_uri` → recebe o **ID Token (JWT)**.

   - O `id_token` vive apenas em memória, nunca é impresso em logs nem salvo em disco.

### Conceito: OAuth 2.0 e OIDC

OAuth 2.0 é o framework de autorização: ele permite que a aplicação obtenha um código de autorização sem ver a senha do usuário. OpenID Connect (OIDC) é a camada de **identidade** construída sobre o OAuth 2.0: o provedor (Google) emite um ID Token que declara quem o usuário é. 

### Conceito: o ID Token é um JWT

Um JWT tem três segmentos codificados em Base64URL separados por ponto: `header.payload.signature`. O payload
contém os **claims**, afirmações sobre o usuário e o token:


### Conceito: por que PKCE, state e nonce

- **PKCE** (Proof Key for Code Exchange): É um prova criptográfica de que quem troca o código de autorização é o mesmo app que iniciou o login. Extensão do fluxo Authorization Code.

   No fluxo Authorization Code clássico:
   1. App abre o navegador → Google autentica → Google devolve um código de autorização 
   2. O app troca esse código pelo ID Token
   Se algum outro processo/app malicioso interceptar esse código ele pode trocar o código pelos tokens se passando por você.

   **Com PKCE:** O cliente cria um par de valores, antes de abrir o login:
   1. **code_verifier**: string aleatória gerada e guardada só no cliente
   2. **code_challenge** = BASE64URL(SHA256(code_verifier))

   ```
   1. Cliente → Google: login com code_challenge
   3. Usuário loga, Google guarda code_challenge, devolve o code
   4. Cliente → Google: troca código por token, enviando código + code_verifier
   5. Google recalcula SHA256(code_verifier) e compara com o code_challenge
   ```

- **`state`:** garante que o redirect recebido responde a uma solicitação **desta** execução.
- **`nonce`:** vai dentro do ID Token assinado pelo Google. O cliente confere antes de usar o token e o servidor confere de novo ao validar.

## FASE 2: Túnel TLS 1.3

Com o ID Token em mãos, o cliente abre a conexão com `connect_tls()`:

1. **Cria o contexto TLS:** `ssl.create_default_context()` com `minimum_version = TLSv1_3`, `check_hostname = True` e `verify_mode = CERT_REQUIRED`.
2. **Apresenta o hostname:** `server_hostname = WHTS_DOMAIN` 
3. **Valida a cadeia de confiança:** o certificado do servidor deve ser rastreável até uma AC confiável do sistema operacional, no caso **ISRG Root X1**.
4. **Guarda o certificado validado** da conexão (`getpeercert(binary_form=True)`): ele será reusado na FASE 6 para vincular o handshake interno à identidade TLS.

A partir daqui, todo byte do protocolo — frame AUTH, registro, handshake, anúncios e mensagens E2E — trafega
como `TLSv1.3`

### Conceito: cadeia de confiança

O certificado do servidor é assinado por uma AC intermediária do Let's Encrypt, que por sua vez é assinada pela raiz **ISRG Root X1** — já confiável no sistema operacional. O cliente sobe a cadeia até a raiz,
confere validade temporal e **verifica que o certificado foi emitido para o hostname conectado**.
pinado localmente é necessário.

### Conceito: TLS protege o transporte, não o conteúdo E2E

O túnel termina **no servidor**. Ele vê em claro os frames do protocolo (registro, anúncios, frames E2E
cifrados), mas não tem as chaves derivadas entre os peers — por isso ainda não consegue ler as mensagens. O TLS
resolve o problema que o TP3 deixava aberto: metadados como `client_id`, `pk_C` e o framing estavam expostos na
rede;

## FASE 3: Frame AUTH e validação OIDC (Servidor)

Dentro do túnel, o cliente envia o frame AUTH e só avança se o servidor aprovar. O estado inicial de toda
conexão no servidor é `AWAIT_AUTH` — um registro TP3 enviado **antes** do AUTH é rejeitado como `malformed`.

O wire format segue o padrão de frames do projeto (prefixo de 4 bytes big-endian com o tamanho do payload):

```text
AUTH      (C → S): Pre(4B) || token_len(4B) || id_token (UTF-8) || nonce (43B ASCII)
AUTH_OK   (S → C): Pre(4B) || 0x01 || email_len(4B) || email (UTF-8)
AUTH_FAIL (S → C): Pre(4B) || 0x00 || reason_len(4B) || reason (UTF-8)
```

O payload de AUTH tem limite de `MAX_AUTH_PAYLOAD = 8192` bytes; o servidor espera o frame por no máximo
`AUTH_TIMEOUT_SECONDS = 180` e o cliente aguarda a resposta por `CLIENT_AUTH_TIMEOUT_SECONDS = 30`.

Ao receber o AUTH, o servidor executa `authenticate_connection()`:

1. **Valida o ID Token** com `validate_id_token()` (`protocol/jwt_validation.py`), rodando em `asyncio.to_thread` porque a consulta às JWKS é bloqueante:
   - **Estrutura:** três segmentos, e o algoritmo do header precisa ser **RS256** (qualquer outro é rejeitado);
   - **Assinatura:** verificada com a chave pública do Google obtida das **JWKS**, selecionada pela `kid` do header;
   - **`exp`:** expirado → rejeitado (leeway de 60 s);
   - **`iat`:** não pode estar no futuro nem ser mais antigo que `MAX_TOKEN_AGE_SECONDS = 3600` (1 h);
   - **`aud`:** precisa ser exatamente o `GOOGLE_CLIENT_ID` desta aplicação;
   - **`iss`:** precisa ser `accounts.google.com` ou `https://accounts.google.com`;
   - **`nonce`:** precisa conferir com o recebido no frame AUTH desta sessão;
   - **`email_verified`:** precisa ser `True` antes de confiar no e-mail; `sub` e `email` precisam estar presentes.
2. **Aplica as políticas** com `authorize_user()`, contando as sessões ativas sob `sessions_lock`:
   - `ALLOWED_EMAIL_DOMAINS` — só aceita domínios autorizados (se a lista não estiver vazia);
   - `BLOCKED_GOOGLE_SUBS` — bloqueia usuários específicos pelo `sub`;
   - `MAX_SESSIONS_PER_USER` — limita conexões simultâneas do mesmo usuário Google.
3. **Associa a identidade à sessão:** `(google_sub, email)` será gravado junto do `client_id` na tabela `sessions` (FASE 7).
4. **Responde:** `AUTH_OK` com o e-mail verificado, ou `AUTH_FAIL` com um motivo padronizado seguido do
   fechamento da conexão.

### Conceito: JWKS

**JWKS (JSON Web Key Set)** é o conjunto de chaves públicas que o provedor OIDC publica para que qualquer pessoa
possa verificar as assinaturas dos seus tokens, sem segredo compartilhado. O Google publica o dele em
`https://www.googleapis.com/oauth2/v3/certs`; o header do JWT diz, na claim `kid`, qual chave foi usada. O
servidor usa o `PyJWKClient` com cache (renovado a cada 24 h) para buscar a chave correta.

### Conceito: o motivo padronizado de cada rejeição

O `AUTH_FAIL` não diz apenas "negado": o código do motivo é um dos valores fixados em
`protocol/constants.py` e traduzido em mensagens amigáveis pelo cliente:

| Motivo (`reason`) | Significado |
|---|---|
| `invalid_token` | JWT malformado ou claims obrigatórios ausentes |
| `expired_token` | `exp` vencido ou token mais antigo que 1 h (`iat`) |
| `bad_signature` | Assinatura RS256 inválida ou algoritmo não permitido |
| `bad_audience` | `aud` não é o `GOOGLE_CLIENT_ID` desta aplicação |
| `bad_issuer` | `iss` não é o Google |
| `nonce_mismatch` | `nonce` do token não confere com o da sessão |
| `email_not_verified` | `email_verified` não é `True` |
| `domain_not_allowed` | Domínio fora de `ALLOWED_EMAIL_DOMAINS` |
| `user_blocked` | `sub` está em `BLOCKED_GOOGLE_SUBS` |
| `session_limit` | `MAX_SESSIONS_PER_USER` atingido |
| `jwks_unavailable` | Falha ao consultar as JWKS do Google |
| `malformed` | Frame AUTH ausente, malformado ou fora de ordem |

## FASE 4: Registro (Cliente)

Autenticado e dentro do túnel TLS, o cliente executa a mesma rotina de identidade efêmera do TP3:

1. **Gera seu id:** um UUIDv4 — agora vinculado a uma identidade real (`google_sub`, `email`) na tabela de sessões.
2. **Gera par de chaves X25519:** `sk_a` (privada) e `pk_a` (pública). São efêmeras: nascem e morrem com esta execução do cliente.
3. **Envia o frame de registro:** `client_id(16B) || pk_a(32B)`, sob o prefixo padrão de 4 bytes.
   A conexão já é o túnel TLS estabelecido na FASE 2.

**FRAME**: O TCP é um fluxo de bytes sem fronteiras de mensagem. Por isso todo frame começa com `Pre`, um prefixo
de **4 bytes big-endian** declarando o tamanho do payload.

## FASE 5: Handshake (Servidor)

Assim que o registro chega, o servidor responde provando quem é — agora com a identidade Let's Encrypt:

1. Recebe `id_a` e `pk_a`.
2. **Gera um `salt_srv` aleatório** (16 bytes) para esta sessão.
3. **Monta o material do handshake:** `pk_S || pk_a || id_a || salt_srv`.
4. **Calcula** `H = SHA256(material)` e assina `H` com **RSA-PSS**, usando a chave privada do certificado (`privkey.pem`).
5. **Responde ao cliente:** `(certificado, assinatura, salt_srv)`.

### Conceito: assinatura digital

Com RSA-PSS, o servidor usa sua chave **privada** para gerar uma assinatura
associada ao material do handshake. O cliente usa a
chave **pública** correspondente para verificar se a assinatura confere com
esse material.

**Assinatura não é criptografia:** Quando o servidor calcula
`H = SHA256(pk_S || pk_a || id_a || salt_srv)` e assina esse com a
chave privada, ele não cifra os dados originais. A
assinatura permite verificar a integridade e a correspondência com a chave
pública do certificado; o material e o certificado trafegam em claro junto
dela (dentro do túnel TLS).

A resposta do handshake contém:

```text
[tamanho do certificado] ||
[certificado (contendo pk_S)] ||
[tamanho da assinatura] ||
[assinatura] ||
[salt_srv]
```

**Salt**: valor aleatório usado como "tempero". Para que o mesmo material produza resultados diferentes em sessões
diferentes. No TP4 ele também é o `pair_salt` da derivação E2E (FASE 8) e viaja assinado, dentro do túnel.

## FASE 6: Validação do handshake (Cliente)

1. **Compara o certificado:** calcula o fingerprint SHA-256 do certificado recebido no handshake e confere com o **certificado validado pela conexão TLS** (capturado na FASE 2). No TP3 a comparação era com o arquivo pinado `certs/server.crt`; no TP4 a âncora de confiança é a própria conexão TLS.
2. **Extrai `pk_S`** do certificado.
3. **Remonta o material:** `pk_S || pk_a || id_a || salt_srv`.
4. **Verifica a assinatura** RSA-PSS com `pk_S`. Inválida → **conexão encerrada**.

### Conceito: defesa em profundidade

O TLS 1.3 já autentica o servidor. O handshake interno existe **em cima** dessa garantia: ele amarra a identidade
do túnel à assinatura do material do protocolo. Se um atacante abrisse um túnel TLS próprio (com certificado
válido), ainda assim não conseguiria produzir uma assinatura RSA-PSS válida para o material com o certificado
apresentado — o fingerprint não bate e a conexão cai.

## FASE 7: Registro na sessão e anúncio dos peers v2 (Servidor)

Com o handshake validado, o servidor integra o cliente à rede:

1. Sob a `sessions_lock` (`asyncio.Lock`) verifica que o `client_id` não está duplicado e que o usuário Google não
   excedeu `MAX_SESSIONS_PER_USER`.
2. Envia a resposta do handshake e, na sequência, o **número de peers online** (4 bytes).
3. **Registra a sessão com identidade:** `writer`, chave pública, `google_sub`, `email`, `seq_send = 0`,
   `seq_recv = -1` e o `salt_srv`.
4. Envia a cada peer existente um anúncio de `ADMIN_JOIN` **v2** sobre o novo cliente, e ao novo cliente um
   anúncio sobre cada peer existente.
5. A partir daqui o Cliente A sabe quem está online, com quais chaves públicas e com qual **e-mail autenticado**.

### Conceito: o anúncio administrativo v2

O frame administrativo ganhou a versão 2 no TP4: o e-mail autenticado no OIDC agora faz parte do payload
**assinado**, então os peers exibem nomes humanos sem perder a garantia de autenticidade:

```text
WUA1(4B) || versão(1B) || tipo(1B) || seq_admin(8B) ||
announced_id(16B) || recipient_id(16B) || pk(32B) || salt_srv(16B) ||
email_len(4B) || email (UTF-8) || sig_len(2B) || assinatura RSA-PSS
```

A assinatura cobre **todos** os campos, incluindo o e-mail. O cliente valida com `verify_admin_frame()` usando o
certificado capturado no TLS e aplica o mesmo anti-replay das mensagens: exige `seq_admin == last + 1` — anúncio
repetido ou "do futuro" é rejeitado. No `ADMIN_LEAVE` a chave pública é uma sentinela de zeros (quem sai não
precisa divulgar chave) e a saída é anunciada a todos com o e-mail do peer que desconectou.

## FASE 8: Derivação das chaves E2E

Cada cliente, ao conhecer um peer, executa independentemente, e chegando ao mesmo resultado (fase herdada
**inalterada** do TP3):

1. **Calcula o segredo compartilhado:** `Z = sk.exchange(pk_do_peer)` com X25519. O Cliente A usa `sk_a` com `pk_b`; o Cliente B usa `sk_b` com `pk_a`. Ambos obtêm o mesmo segredo `Z`.
2. **Deriva as duas chaves de direção com HKDF**, usando como salt o `salt_srv` recebido do handshake assinado:
   - `key_A2B = HKDF(salt=salt_srv, info=b"A2B", length=16)`
   - `key_B2A = HKDF(salt=salt_srv, info=b"B2A", length=16)`
3. **Define o papel pelo menor id:** se meu id < id do peer, sou o "A" deste par → `key_send = key_A2B` e `key_recv = key_B2A`; senão, o contrário.
4. **Gera o `IV_base_send`:** 4 bytes aleatórios, a base dos nonces desta direção.

### Conceito: Diffie–Hellman

**Como duas partes que nunca se falaram criam um segredo comum, olhando apenas mensagens públicas?**

No X25519, todos os participantes usam a mesma curva e o mesmo gerador.

```text
pk_A = sk_A · G
pk_B = sk_B · G
```
Para obter o segredo compartilhado, cada lado combina seu escalar privado com a chave pública recebida:

```text
Alice: Z_AB = sk_A · pk_B
Bob:   Z_AB = sk_B · pk_A
```

Ambos chegam ao mesmo ponto:

```text
sk_A · (sk_B · G) = sk_B · (sk_A · G)
```

A figura abaixo ilustra a mesma ideia com o DH clássico usando `mod p`.
![](/public/dh.png)

HKDF transforma o segredo em material de chave apropriado, usando um salt e rótulos (`info`) para separar as chaves
de cada direção. Ao contrário do Argon2, que é voltado para derivação de chaves a partir de senhas e é
deliberadamente custoso, HKDF é uma função rápida para derivar chaves de um segredo de entrada já forte.

Suponha:
- ID de Alice: `10`
- ID de Bob: `20`
- Ambos calculam o mesmo segredo ECDH: `Z`
- Ambos usam o mesmo `salt_srv`

A partir desses mesmos dados, os dois clientes derivam as mesmas duas chaves:

```text
key_A2B = 1111
key_B2A = 2222
```

Em `derive_e2e_keys`, o menor ID determina a direção. Alice tem o ID menor, então:

| Cliente | `key_send` | `key_recv` |
|---|---:|---:|
| Alice (ID `10`) | `1111` (`key_A2B`) | `2222` (`key_B2A`) |
| Bob (ID `20`) | `2222` (`key_B2A`) | `1111` (`key_A2B`) |

Assim:

- Quando Alice envia para Bob, cifra com `1111`; Bob recebe e decifra com `1111`.
- Quando Bob envia para Alice, cifra com `2222`; Alice recebe e decifra com `2222`.

![](/public/diagramaChaves.png)

## FASE 9: Cifragem E2E com AES-128-GCM

Com as chaves key_send e key_recv em mãos, o cliente A escreve para B (fase herdada **inalterada** do TP3):

1. **Constrói o nonce:** `nonce = IV_base_send(4B) || seq_send(8B, big-endian)`. O contador embutido garante **nonce nunca repetido**.
2. **Constrói os dados associados AAD:** `sender_id(16B) || recipient_id(16B) || seq_send(8B)`.
3. **Cifra:** `AESGCM(key_send).encrypt(nonce, plaintext, aad)` → ciphertext com a **tag de 16 B** anexada.
4. **Envia o frame E2E** ao servidor, endereçado a `id_b`. O servidor **repassa intacto**: lê apenas o
   `recipient_id` para rotear o frame — não pode ler (não tem a chave) nem adulterar (a tag pega na FASE 10).

### Conceito: AES-GCM e AEAD

O **AES-128-GCM** é um algoritmo de criptografia **simétrica** do tipo **AEAD** (Authenticated Encryption with
Associated Data). A tag é o "selo": decifrar com qualquer byte alterado — do ciphertext, do nonce ou do AAD —
falha com `InvalidTag`.

**AEAD:**
  - **Dados associados (AAD)**: são informações que não são criptografadas, mas são incluídas no cálculo para gerar a tag de autenticação.
  - **Tag de autenticação**: é um código de verificação para garantir integridade.
  - **Nonce**: valor usado pelo AES-GCM. Não é secreto, mas precisa ser único para cada mensagem.

![](/public/frameE2E.png)

### Conceito: as duas cifras do TP4 não competem, elas se somam

O túnel **TLS** cifra o transporte entre cada cliente e o servidor (com chaves negociadas na FASE 2); o
**AES-GCM E2E** cifra o conteúdo entre os peers (FASE 8). O frame E2E trafega duas vezes cifrado: uma pelo TLS
(quem observa a rede não vê nada) e uma pelo E2E (que sobrevive até se o servidor for hostil — ele nunca teve a
chave).

## FASE 10: Recepção, anti-replay e decifragem (Cliente B)

O cliente B recebe um frame E2E e executa, nesta ordem (fase herdada **inalterada** do TP3):

1. **Validação anti-replay:** exige `seq_no == seq_recv + 1`.
2. **Decifra:** `AESGCM(key_recv).decrypt(nonce, ciphertext+tag, aad)`.
3. **`InvalidTag` → mensagem descartada.**
4. **Confere a base do nonce:** o `IV_base_recv` extraído do nonce precisa permanecer o mesmo durante toda a sessão — trocar de base no meio da conversa é violação de segurança.
5. **Atualiza o contador:** `seq_recv = seq_no`.

A ordem importa: o anti-replay vem antes da decifragem, para que frames repetidos nem cheguem a decifragem.

### Conceito: ataque de replay e os contadores por direção

**Replay** é o ataque em que o adversário **retransmite um frame legítimo antigo**. A mensagem é autêntica (a tag
confere) — e ainda assim é uma mentira ("aprove a transferência", de novo).

Para se defender cada cliente mantém **dois contadores por peer**:
- `seq_send` começa em **0**, incrementando a cada mensagem.
- `seq_recv` começa em **-1** e só avança quando chega exatamente o próximo número esperado.

**Exemplo — contadores do Cliente A:**

| Momento | `seq_send` (A) | `seq_recv` (A) | O que acontece |
|---|---|---|---|
| Após a FASE 8 | 0 | -1 | espera receber `seq_no` 0 |
| ENVIA | 0 → 1 | -1 | frame sai com `seq_no` = 0 |
| RECEBE | 1 | -1 → 0 | esperava 0 ✓; decifra |
| ENVIA | 1 → 2 | 0 | frame sai com `seq_no` = 1 |
| RECEBE | 2 | 0 → 1 | esperava 1 ✓; decifra |
| Atacante reenvia o 1º frame de B | 2 | 1 | esperava 2, veio 0 → **rejeitado** |

**Exemplo — contadores do Cliente B (espelho):**

| Momento | `seq_send` (B) | `seq_recv` (B) | O que acontece |
|---|---|---|---|
| Após a FASE 8 | 0 | -1 | espera receber `seq_no` 0 |
| RECEBE | 0 | -1 → 0 | esperava 0 ✓; decifra |
| ENVIA | 0 → 1 | 0 | frame sai com `seq_no` = 0 |
| RECEBE | 1 | 0 → 1 | esperava 1 ✓; decifra |
| Frame com `seq_no` = 3 "do futuro" | 1 | 1 | esperava 2, veio 3 → **rejeitado** |
