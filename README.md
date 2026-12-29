# Sentinel Backend

API do **Sentinel Atlas** (Sentinel Code / God's IF). Feeds de inteligência, OSINT, evidências, autorizações, governação e ferramentas de segurança. Só dados reais, sem valores simulados.

- Frontend: https://sentinel-atlas-if.freebuff.site
- Backend no Render: https://sentinel-atlas-nedn.onrender.com (`/api/health`)
- Repo do frontend: `igor1fontes-Panda/sentinel-atlas`

## Estado — 25/12/2026

- Frontend publicado e a responder 200.
- Backend no Render em baixo: `/api/health` devolveu 502 (Bad Gateway). O último deploy falhou na migração porque a password do Neon mudou.
- Para voltar a subir: definir `DATABASE_URL`, `JWT_SECRET`, `CORS_ORIGINS` e `APP_ORIGIN` nas env vars do Render e fazer redeploy. Ver `docs/RENDER_SETUP_STEP_BY_STEP.md` e `docs/DEPLOY_RUNBOOK.md`.

## Stack

- Node.js 22, TypeScript, Express.
- PostgreSQL (Neon) com SQL em `src/db/schema.sql` e migração em `src/db/migrate.ts`.
- JWT para sessões, helmet, CORS com allowlist, rate limit, logs de auditoria.
- Docker (`deploy/backend/Dockerfile`) para o Render.
- Temporal (opcional) para ingestão de feeds.

## Scripts

```bash
npm install
npm run dev            # tsx watch src/index.ts
npm run build          # tsc
npm start              # node dist/index.js
npm run migrate        # aplica src/db/schema.sql
npm run doctor         # verificações de configuração
npm test               # smoke, security e ruflo
npm run typecheck
npm run security:local # typecheck + testes + política de agentes + SBOM
```

## Variáveis de ambiente

| Variável | Obrigatória | Para que serve |
| --- | --- | --- |
| `DATABASE_URL` | sim | Ligação PostgreSQL (Neon). |
| `JWT_SECRET` | sim | Assinatura dos tokens de sessão. |
| `CORS_ORIGINS` | sim | Origens permitidas, separadas por vírgula (ex.: `https://sentinel-atlas-if.freebuff.site`). |
| `APP_ORIGIN` | recomendada | Origem pública da app para links. |
| `PORT` | não | Porta HTTP (predefinição do Render). |
| `RATE_LIMIT_MAX`, `RATE_LIMIT_WINDOW_MS` | não | Limites do rate limiter. |
| `REQUEST_TIMEOUT_MS` | não | Tempo máximo por pedido. |
| `TRUST_PROXY` | não | Confiar no proxy do Render. |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI` | opcionais | Login com Google (OAuth). |
| `DEER_FLOW_URL`, `DEER_FLOW_TOKEN` | opcionais | Integração Deer Flow. |
| `SECURITY_TOOLS_ALLOWED_TARGETS` | não | Alvos permitidos das ferramentas de segurança (por omissão só localhost). |
| `BACKDOOR_GUARDIAN_ENABLED`, `BACKDOOR_GUARDIAN_INTERVAL_MIN` | não | Guardião de integridade. |

Nunca guardar segredos no repositório. Copiar `.env.example` para `.env` no desenvolvimento.

## Rotas principais (todas sob `/api`)

| Rota | Ficheiro | Conteúdo |
| --- | --- | --- |
| `/api/health` | `src/routes/health.ts` | Estado do serviço e da base de dados. |
| `/api/auth` | `src/routes/auth.ts` | Registo, login e sessão. |
| `/api/projects`, `/api/authorizations` | `projects.ts`, `authorizations.ts` | Projectos e autorizações de alvo. |
| `/api/evidence` | `evidence.ts` | Evidências com origem e timestamp. |
| `/api/sources`, `/api/feeds`, `/api/ingest` | `sources.ts`, `feeds.ts`, `ingest.ts` | Fontes, feeds e ingestão. |
| `/api/osint` | `osint.ts` | Consultas OSINT. |
| `/api/events` | `events.ts` | Eventos. |
| `/api/proxy` | `proxy.ts` | Proxy com allowlist. |
| `/api/security-tools` | `securityTools.ts`, `governance.ts` | Ferramentas de segurança e governação (nmap, tshark, nuclei, subfinder, httpx, trivy, CyberChef). |
| `/api/programming` | `programming.ts` | Programação / Ruflo. |
| `/api/deer-flow` | `deerFlow.ts` | Integração Deer Flow. |

## Middleware

`helmet`, política de permissões, CORS, rate limit, resiliência (timeout e erros), guardião de backdoor, auditoria e autenticação JWT.

## Estrutura

```
src/index.ts          entrada Express
src/config.ts         leitura e validação das env vars
src/db/               pool, migrate.ts, schema.sql
src/middleware/       auth, security, rate limit, auditoria, backdoorGuard, resilience
src/routes/           rotas da API
src/services/         serviços (inclui rufloBuild.ts)
tests/                smoke, security e ruflo
temporal/             servidor, worker e starter Temporal
tools/                deploy e scripts de segurança (SBOM, política de agentes)
docs/                 arquitectura, runbook de deploy, setup do Render, segurança
deploy/               Dockerfile e render.yaml alternativos
```

## Deploy no Render

1. Serviço web Docker na raiz do repo (`deploy/backend/Dockerfile`, ver `render.yaml`).
2. Definir as env vars obrigatórias.
3. A entrada corre as migrações e arranca `node dist/index.js`.
4. Verificar `GET /api/health` com `200` e `db:true`.

## Segurança

- Todas as rotas de dados exigem autenticação JWT, excepto health, login e registo.
- Alvos das ferramentas de segurança limitados por `SECURITY_TOOLS_ALLOWED_TARGETS`.
- Relatórios de auditoria em `docs/SECURITY_ARCHITECTURE.md`.
- Reportar vulnerabilidades em privado, nunca em issues públicas.

---

FONTES AI — Technology & Innovation Portfolio 2026

## TypeScript 7.1 e validação de propostas

O projecto usa TypeScript 7.1.2. Os agentes podem validar uma alteração proposta antes de a gravar no ficheiro, com a API de compilador do TypeScript 7.1 (`typescript/sync` e `typescript/fs`):

```bash
npm run check:proposal -- proposal.json
```

`proposal.json` é `{ "caminho/ficheiro.ts": "conteúdo completo novo" }`. O script `scripts/ts-check-proposal.mjs` carrega o projecto real pelo `tsconfig.json`, aplica uma camada em memória e mostra só os erros novos. Não escreve nada no disco. Código 0 sem erros, 1 com erros, 2 erro de uso. Ver `AGENTS.md`.
