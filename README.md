# Avalanche · Controle financeiro

Aplicação Flask com SQLite persistente, comprovantes privados no banco, senhas com scrypt, convites por e-mail e interface responsiva em português. Não contém usuários predefinidos, senha padrão ou dados demonstrativos.

## Executar

Requer Python 3.12 ou superior. Use o checkout existente; não é necessário worktree.

```sh
cd /workspace/avalanchergt
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest -q
.venv/bin/gunicorn --workers 2 --bind 0.0.0.0:8000 --access-logfile - --error-logfile - app:app
```

O banco e a chave de sessão são criados em `instance/` (ou `DATA_DIR`) com permissões privadas. Preserve esse diretório em disco persistente. A aplicação inicia aguardando o saldo de abertura, sem movimentos nem usuários. Não use filesystem de rede para SQLite; esta versão atende uma instância com múltiplos workers locais. Não há cobrança ou integração bancária automática.

## Produção e primeiro administrador

1. Configure um domínio HTTPS com proxy reverso para a porta 8000. Não exponha essa porta diretamente à Internet. Defina `APP_URL` com a origem HTTPS real e `COOKIE_SECURE=1`.
2. Configure no processo as variáveis `SMTP_HOST`, `SMTP_PORT` (587 por padrão), `SMTP_FROM`, `SMTP_USER` e `SMTP_PASSWORD`. O SMTP usa STARTTLS com verificação de certificado. Guarde a senha no gerenciador de segredos da hospedagem; não a coloque no Git ou no chat. `.env.example` documenta os nomes, mas não é carregado automaticamente. Libere o destino SMTP na rede da hospedagem.
3. Execute, com as mesmas variáveis e `DATA_DIR` do servidor:

   ```sh
   .venv/bin/flask --app app invite-admin
   ```

   O comando envia convite exclusivamente para **fabianoalbers@gmail.com**. A conta só pode entrar após abrir o link do e-mail e escolher senha de pelo menos 12 caracteres. O perfil fica vinculado ao ID do usuário no banco. Tokens são armazenados como SHA-256, expiram em 24 horas e só podem ser usados uma vez. O comando falha e desfaz a criação se o envio falhar.
4. Entre e abra **Caixa → Definir saldo de abertura**. Informe a descrição, valor atual (inclusive zero), data e observação. O saldo não conta como receita.
5. Em **Usuários**, envie convites individuais e atribua Administrador, Tesouraria ou Consulta. Recuperação fica em `/recuperar` e exige acesso à caixa postal.

Não há rota pública para cadastro ou bootstrap administrativo. O convite real não foi enviado durante o desenvolvimento: depende de SMTP e domínio configurados. O servidor local não constitui implantação pública nem validação do envio real.

## Políticas de acesso

- Administrador: todas as operações, acesso a arquivos e auditoria, cancelamento, ajuste e estorno.
- Tesouraria: consultas, arquivos, entradas/saídas, contas e baixas. Sem ajuste, abertura, cancelamento, estorno ou gestão de acesso.
- Consulta: consultas e exportações; arquivos e mutações são negados, mesmo por URL direta.
- As rotas verificam o usuário ativo e confirmado no banco a cada requisição. As operações de escrita têm CSRF. Cookies HttpOnly, SameSite=Lax; Secure em produção.
- Triggers no banco reforçam permissões de escrita, preservam movimentos/auditoria e impedem remover o último administrador ativo. SQLite não é exposto a clientes; somente o servidor possui acesso ao arquivo. A identidade utilizada pelos triggers vem da sessão autenticada, nunca do formulário.
- Comprovantes são BLOBs privados; não ficam em `/static` e não têm URLs públicas. A leitura do conteúdo também é protegida pelo authorizer do SQLite. A rota de download exige Administrador ou Tesouraria. PDF/JPEG/PNG são validados no servidor por conteúdo e extensão, até 10 MB cada, até cinco arquivos por lançamento. Downloads forçados e `nosniff` evitam renderização de documentos na origem da aplicação.
- Baixa integral é serializada com `BEGIN IMMEDIATE`; conta e movimento são gravados atomicamente. O estado e a chave de requisição evitam duplicação. Estorno preserva o original, possui vínculo único e reabre a conta. Abertura única é garantida por índice.
- Valores são centavos inteiros. Datas efetivas não podem anteceder a abertura nem estar no futuro. Vencimento usa America/Sao_Paulo. Abertura, ajustes e estornos são discriminados na conciliação. O saldo acumulado do extrato considera todos os movimentos; filtros de tipo/categoria restringem apenas as linhas. CSV segue os filtros da tela; PDF segue o período e inclui pendências por vencimento.

## Backup e operação

Faça backup consistente usando a API `sqlite3.Connection.backup()` (não copie somente o `.db` enquanto há WAL ativo). Guarde backup criptografado fora da máquina, junto da chave de sessão; restrinja acesso aos operadores autorizados. Teste restauração antes do uso real. Comprovantes acompanham o backup do banco. Não apague o diretório persistente em deploys. Use gerenciador de processos para reiniciar Gunicorn e monitore erros SMTP, espaço em disco e disponibilidade HTTPS.

## Validação

`pytest` usa banco temporário, sem alterar os dados reais. Testa os saldos R$ 1.180 → R$ 980 → R$ 1.380 → R$ 1.580, baixa concorrente, estorno, upload inválido com rollback, login, confirmação de convite com SMTP simulado, filtros CSV, PDF, bloqueio de Consulta, proteção do último administrador e imutabilidade. Envio SMTP real e publicação HTTPS exigem infraestrutura externa e não são simulados como concluídos.

## Publicar na Vercel (destino solicitado)

A configuração `vercel.json` direciona as requisições para Flask. **Na Vercel, SQLite não é usado**: `DATABASE_URL` PostgreSQL e `SECRET_KEY` são obrigatórios. Sem essas variáveis, o deploy falha explicitamente em vez de salvar dados em disco efêmero. Comprovantes ficam em `BYTEA` no PostgreSQL, sob autorização e RLS. JavaScript transfere arquivos em partes de 2 MB, inclusive no download de arquivos grandes, para respeitar o limite de payload da Vercel. Cada arquivo continua limitado a 10 MB e é validado ao concluir o lançamento. Partes abandonadas expiram em uma hora e são removidas no próximo upload.

1. Importe o repositório GitHub na Vercel. Conecte um PostgreSQL persistente, como Neon, pelo Marketplace da Vercel.
2. Defina `DATABASE_URL` (URI PostgreSQL com TLS conforme seu provedor), `SECRET_KEY` (aleatória, pelo menos 32 bytes), `APP_URL` (URL HTTPS de produção), `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM`. Gere SECRET_KEY com `python -c 'import secrets; print(secrets.token_hex(32))'` e armazene diretamente no painel privado da Vercel. Não use segredos no frontend.
3. Inicialize o banco uma única vez a partir de um terminal seguro com `DATABASE_URL` administrativa: `.venv/bin/flask --app app init-db`. O script `schema.postgres.sql` cria tabelas, índices, triggers e política privada de comprovantes. Não faz migração automática destrutiva no deploy.
4. Use em produção um usuário PostgreSQL próprio, sem `SUPERUSER` nem `BYPASSRLS`; não use as credenciais administrativas do provedor na aplicação. O operador do banco pode criar a conta `avalanche_app` com senha forte pelo painel e executar:

   ```sql
   GRANT USAGE ON SCHEMA public TO avalanche_app;
   GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO avalanche_app;
   GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO avalanche_app;
   ```

   Aplique os grants depois da inicialização. As triggers continuam protegendo histórico e acessos. Clientes nunca recebem a URI nem credenciais do banco. A aplicação valida a identidade, configura o contexto da conexão e executa todas as consultas no servidor.
5. Faça o deploy, execute `invite-admin` com a conexão de produção e SMTP configurado e confirme o e-mail. Nenhum saldo será criado automaticamente. Abra **Caixa** e informe o saldo real apenas após a ativação.

Use bancos separados para Preview e Production. Habilite backups e recuperação pontual no provedor PostgreSQL. A suite também pode executar contra um banco PostgreSQL **exclusivo para testes** com `DATABASE_URL=... .venv/bin/python -m pytest -q`; ela limpa as tabelas desse banco. Nunca rode essa suite na conexão de produção.

## Primeiro acesso simplificado (sem SMTP)

Alternativa solicitada pelo responsável: configure `ADMIN_INITIAL_PASSWORD` como **Secret / Production** na Vercel, com uma senha exclusiva de pelo menos 12 caracteres. Após novo deploy, entre com `fabianoalbers@gmail.com` e essa senha. A primeira autenticação correta cria as tabelas, caso ausentes, e o administrador **somente se não houver usuários no banco**. Para criar as tabelas a conexão precisa de permissão DDL no schema public. A senha é armazenada com scrypt; não existe senha padrão. Nenhum saldo é lançado.

Esse modo substitui a confirmação por e-mail do primeiro administrador pela configuração privada do proprietário na hospedagem. Não valida a posse da caixa postal. Convites de outros usuários e recuperação continuam dependendo de SMTP. Após o primeiro acesso, remova `ADMIN_INITIAL_PASSWORD` das configurações da Vercel: a senha persistida no banco continua funcionando. Alterar essa variável nunca redefine ou reativa contas existentes. Um banco com usuários não é modificado por esse mecanismo.

### Credencial individual preparada para o responsável

Por solicitação explícita do responsável, `initial_access.json` contém o verificador scrypt de uma senha aleatória exclusiva de 192 bits, entregue separadamente, com prazo de sete dias para o primeiro uso. Não contém a senha em texto. O primeiro login correto provisiona o administrador fixo apenas se o banco estiver vazio, sob bloqueio transacional. Não permite substituir senhas, elevar perfis ou reativar usuários existentes. Depois da criação, a autenticação usa o registro persistido no banco, independentemente do prazo do provisionamento. Não há senha compartilhada ou cadastro administrativo público. Remova esse arquivo do repositório após confirmar a primeira ativação.
