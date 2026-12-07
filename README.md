# WhatsUp

## Visão geral

O WhatsUp é uma aplicação de mensageria com criptografia ponta a ponta (E2E). Clientes trocam mensagens cifradas,
enquanto o servidor atua como relay: ele gerencia conexões e encaminha frames, mas não
decifra o conteúdo das mensagens.

O Trabalho Prático 4 estende o TP3 com duas camadas novas de segurança:

1. **Canal de transporte protegido por TLS 1.3:** certificado X.509 emitido pelo **Let's Encrypt**, com verificação de cadeia de ACs. 
2. **Autenticação real de usuários via OAuth 2.0 / OpenID Connect:** Authorization Code + PKCE e validação do ID Token (JWT) pelo servidor.

---

## Como acompanhar as fases no código

As fases do protocolo estão implementadas em mais de um arquivo. Use este mapa.

| Fase | Caminho no código |
|---|---|
| 0 - Credenciais e TLS 1.3 do servidor | `server.main()` chama `load_server_identity()` e `server_context()`|
| 1 - Login Google (PKCE) | `client.main()` chama `run_login()`, `LoopbackCallbackServer`, `exchange_code_for_token()` (capturando `access_token`, `refresh_token` e `id_token`) e `fetch_userinfo()` (usando o `access_token`). |
| 2 - Túnel TLS 1.3 | `client.connect_tls()` usa `client_context()`. |
| 3 - Frame AUTH e validação OIDC | `client.authenticate_with_server()` monta o frame com `auth_frames.py` (`id_token`, `nonce` e `access_token`); `server.authenticate_connection()` valida com `validate_id_token()`, `verify_access_token()` e `authorize_user()` na conexão inicial; `server.verify_message_authorization()` revalida o token a cada mensagem enviada e `server.verify_token_refresh()` valida renovações via `refresh_token` (`WUR1`). |
| 4 - Registro do cliente | `client.main()` gera o ID e o par X25519, monta o registro e chama `send_frame()` em `protocol/framing.py`. |
| 5 - Handshake do servidor | `server.registration()` usa `create_server_handshake_response()` em `protocol/handshake.py`. |
| 6 - Validação do handshake | `client.main()` verifica a resposta com `verify_server_handshake_response()` em `protocol/handshake.py` (fingerprint TLS + RSA-PSS). |
| 7 - Anúncio de peers v2 | `server.registration()` envia anúncios com `create_admin_frame()` de `protocol/admin.py` (versão 2, com e-mail assinado); `client.apply_admin_frame()` valida com `verify_admin_frame()`. |
| 8 - Derivação das chaves E2E | `client.add_peer()` usa `derive_e2e_keys()` em `protocol/crypto.py`. |
| 9 - Envio de mensagem autenticada + E2E | `client.send_chat_message()` cifra com `encrypt_e2e_message()`, empacota com o `id_token` em `encode_authenticated_message()` (`WUM1`) e envia; o servidor valida o token em `verify_message_authorization()` antes de encaminhar o `e2e_frame`. |
| 10 - Recepção de mensagem | `client.receive_messages()` chama `validate_and_decrypt_frame()` em `protocol/crypto.py`. |


## Diagrama de sequência

![](/public/DiagramaDeSequencia.svg)

---

## FASE 0: Credenciais do servidor

O WhatsUp usa dois tipos de criptografia:

- **Assimétrica**: usa um par de chaves pública e privada. Nesta fase, o servidor usa RSA. X25519 também usa chaves assimétricas, mas para os peers derivarem um segredo compartilhado.
- **Simétrica**:  AES-128-GCM cifra o conteúdo das mensagens (E2E); a suite `TLS_AES_128_GCM_SHA256` cifra o túnel.

Agora um certificado X.509 emitido pelo Let's Encrypt (uma AC pública), fixo no disco:

| Arquivo | O que é |
|---|---|
| `certs/tls/fullchain.pem` | Certificado do servidor. Público |
| `certs/tls/privkey.pem` | Chave privada RSA correspondente. |


## FASE 1: Login Google

O cliente executa `run_login()`:

1. **Gera o material do PKCE:** code_verifier, code_challenge = BASE64URL(SHA256(code_verifier)).
2. **Sobe um servidor HTTP loopback** em `127.0.0.1:<porta>/callback` para receber o redirect.
3. **Abre o navegador** na URL de autorização do Google
4. O usuário autentica no Google e o navegador é redirecionado ao loopback com `code` e `state`.
5. Valida o state e responde ao navegador com uma página HTML de sucesso ou erro.
6. **Troca o código no endpoint `/token`:** `POST` com `code`, `code_verifier` e recebe **`access_token` (OAuth 2.0)**, **`refresh_token`** (`access_type=offline`, `prompt=select_account consent`) e **`id_token` (JWT OIDC)**.
7. **Consulta `/userinfo` com o `access_token`:** `fetch_userinfo()` envia `Authorization: Bearer <access_token>` para `https://openidconnect.googleapis.com/v1/userinfo`, confirmando que o perfil retornado corresponde ao `sub` do `id_token`.

### Papel de cada token (OAuth 2.0 vs OIDC)

- **`access_token` (OAuth 2.0):** credencial Bearer usada para consultar APIs protegidas do provedor (como `/userinfo`) tanto pelo cliente após a troca do código quanto pelo servidor na autenticação inicial (`verify_access_token()`) e na renovação.
- **`refresh_token` (OAuth 2.0):** credencial de longa duração usada em `refresh_access_token()` (`grant_type=refresh_token`) para gerar um **novo `access_token`** (e novo `id_token`) sem reabrir o navegador — acionado automaticamente por `ensure_fresh_tokens()` antes da expiração ou manualmente pelo comando `/refresh` no terminal.
- **`id_token` (OIDC):** JWT assinado pelo Google em RS256 com a identidade do usuário, validado criptograficamente pelo servidor via **JWKS** na abertura da sessão e em cada mensagem enviada.


### Conceito: por que PKCE, state e nonce

- **PKCE** (Proof Key for Code Exchange): É um prova criptográfica de que quem troca o código de autorização é o mesmo app que iniciou o login. Extensão do fluxo Authorization Code.

   Com PKCE o cliente cria um par de valores, antes de abrir o login:
   1. **code_verifier**: string aleatória gerada e guardada só no cliente
   2. **code_challenge** = BASE64URL(SHA256(code_verifier))

   ```
   1. Login com code_challenge
   2. Usuário loga, Google guarda code_challenge, devolve o code
   3. Troca código por token, enviando código + code_verifier
   4. Google recalcula SHA256(code_verifier) e compara com o code_challenge
   ```

- **`state`:** garante que o redirect recebido responde a uma solicitação **desta** execução.
- **`nonce`:** vai dentro do ID Token assinado pelo Google. O cliente confere antes de usar o token e o servidor confere de novo ao validar.

## FASE 2: Túnel TLS 1.3

Com o ID Token em mãos, o cliente abre a conexão com `connect_tls()`:

1. **Cria o contexto TLS:** com `minimum_version = TLSv1_3`, `check_hostname = True` e `verify_mode = CERT_REQUIRED`.
2. **Apresenta o hostname:** `server_hostname = WHTS_DOMAIN` 
3. **Valida a cadeia de confiança:** o certificado do servidor deve ser rastreável até uma AC confiável do sistema operacional, no caso **ISRG Root X1**.

A partir daqui, todo byte do protocolo trafega como `TLSv1.3`

### Conceito: cadeia de confiança

O certificado do servidor é assinado por uma AC intermediária do Let's Encrypt, que por sua vez é assinada pela raiz **ISRG Root X1** — já confiável no sistema operacional. O cliente sobe a cadeia até a raiz,
confere validade temporal e verifica que o certificado foi emitido para o hostname conectado.


## FASE 3: Frame AUTH e validação OIDC (Servidor)

Dentro do túnel, o cliente envia o frame AUTH e só avança se o servidor aprovar. 

O wire format segue o padrão de frames do projeto (prefixo de 4 bytes big-endian com o tamanho do payload):

```text
AUTH      (C → S): Pre(4B) || token_len(4B) || id_token (UTF-8) || nonce (43B ASCII) [|| access_len(4B) || access_token (UTF-8)]
AUTH_OK   (S → C): Pre(4B) || 0x01 || email_len(4B) || email (UTF-8)
AUTH_FAIL (S → C): Pre(4B) || 0x00 || reason_len(4B) || reason (UTF-8)
MSG_AUTH  (C → S): Pre(4B) || "WUM1"(4B) || token_len(4B) || id_token (UTF-8) || frame_len(4B) || e2e_frame
REFRESH   (C → S): Pre(4B) || "WUR1"(4B) || access_len(4B) || new_access_token (UTF-8) || id_len(4B) || new_id_token (UTF-8)
```

Ao receber o AUTH, o servidor executa `authenticate_connection()`:

1. **Valida o ID Token** com `validate_id_token()`:
   - **Estrutura:** três segmentos, e o algoritmo do header precisa ser **RS256** (qualquer outro é rejeitado);
   - **Assinatura:** verificada com a chave pública do Google obtida das **JWKS**, selecionada pela `kid` do header;
   - **Claims obrigatórios:** confere `exp`, `iat` (rejeita futuro além do leeway de 60s e tokens com idade superior a 1h), `aud == GOOGLE_CLIENT_ID`, `iss` oficial do Google, `nonce` da sessão e `email_verified is True`.
2. **Valida o Access Token (OAuth 2.0)** com `verify_access_token()`:
   - Quando enviado no frame `AUTH`, consulta o endpoint `https://openidconnect.googleapis.com/v1/userinfo` usando `Authorization: Bearer <access_token>` e confere se o `sub` ativo e o `email_verified` conferem com o `id_token`.
2. **Aplica as políticas** com `authorize_user()`:
   - `ALLOWED_EMAIL_DOMAINS` — só aceita domínios autorizados;
   - `BLOCKED_GOOGLE_SUBS` — bloqueia usuários específicos pelo `sub`;
   - `MAX_SESSIONS_PER_USER` — limita conexões simultâneas do mesmo usuário Google.
3. **Associa a identidade à sessão:** `(google_sub, email, nonce)` é gravado junto do `client_id` na tabela `sessions`.
4. **Responde:** `AUTH_OK` com o e-mail verificado.

### Verificação contínua por mensagem enviada

Além do handshake inicial (`AWAIT_AUTH`), o token OIDC também é **enviado e verificado pelo servidor em cada mensagem de chat** (`MSG_AUTH`):

- No envio, o cliente encapsula o frame E2E cifrado com o seu `id_token` (`encode_authenticated_message()`).
- No relay (`server.handle_client()`), antes de encaminhar qualquer mensagem ao destinatário, o servidor executa `verify_message_authorization()`:
  - revalida assinatura RS256 (JWKS em cache local), expiração (`exp` / `iat`), `aud`, `iss`, `nonce` e `email_verified`;
  - confere que o `sub` do token pertence exatamente ao usuário dono daquela sessão e reaplica bloqueio/domínio;
  - somente se aprovado, extrai o `e2e_frame` intacto e o repassa ao destinatário (`send_frame()`).
- Mensagens enviadas sem envelope `WUM1`, com token adulterado, de outro usuário ou com token expirado são bloqueadas imediatamente (`AUTH_FAIL` + encerramento da conexão) e nunca chegam ao destinatário.

### Conceito: JWKS

**JWKS (JSON Web Key Set)** é o conjunto de chaves públicas que o provedor OIDC publica para que qualquer pessoa
possa verificar as assinaturas dos seus tokens.

### Conceito: o motivo padronizado de cada rejeição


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

## FASE 9: Cifragem E2E com AES-128-GCM e envio autenticado

Com as chaves `key_send` e `key_recv` em mãos, o cliente A escreve para B (criptografia E2E herdada **inalterada** do TP3):

1. **Constrói o nonce:** `nonce = IV_base_send(4B) || seq_send(8B, big-endian)`. O contador embutido garante **nonce nunca repetido**.
2. **Constrói os dados associados AAD:** `sender_id(16B) || recipient_id(16B) || seq_send(8B)`.
3. **Cifra:** `AESGCM(key_send).encrypt(nonce, plaintext, aad)` → ciphertext com a **tag de 16 B** anexada, formando o `e2e_frame`.
4. **Encapsula com o token OIDC:** `encode_authenticated_message(id_token, e2e_frame)` gera o envelope `WUM1 || token_len(4B) || id_token || frame_len(4B) || e2e_frame`.
5. **Envia ao servidor:** o servidor valida o `id_token` em `verify_message_authorization()` (assinatura JWKS, validade, `sub` da sessão), descarta o envelope e **repassa apenas o `e2e_frame` intacto** para `id_b` — continua sem conseguir ler (não tem a chave E2E) nem adulterar (a tag pega na FASE 10).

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