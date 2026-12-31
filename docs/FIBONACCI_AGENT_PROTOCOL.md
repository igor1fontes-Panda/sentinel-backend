# Linguagem Fibonacci dos agentes (FIB1)

Versao da app: **1.17.7**  
Ficheiro: `sentinel-characters/fib-protocol.js`  
Estado: implementado, testado no preview local. Ligado ao chat e ao `teamAsk` em `agents.js` / `app.js`.

## 1. Objetivo

Dar aos seis agentes uma linguagem unica, curta e verificavel, baseada em numeros de Fibonacci. A linguagem funciona offline e online, nao inventa resultados e nao substitui as verificacoes de seguranca.

## 2. Pesos Fibonacci

| Agente | Peso | Funcao | Tom |
|---|---:|---|---|
| Jarvis | F1 | comandos da app, feeds, saude do backend | caloroso e exato |
| Ultron | F2 | defesa, Guardian, incidentes | calmo e firme |
| Artemis | F3 | ponte Android, perfis flash/pro | claro e direto |
| Decepticon | F5 | planear, recon, triagem, handoff, verificar, relatorio | focado e tatico |
| Sentinel | F8 | seguranca contra burlas, phishing, protecao do utilizador | estavel e protetor |
| Buffy | F13 | factos, pesquisa, respostas simples | curioso e simples |
| Utilizador | F0 | pedido direto no chat | -- |

## 3. Envelope FIB1

```text
FIB1|fromWeight>toWeight|intentCode|priority|fromStage|online/offline|base64url(text)
```

Exemplo real (Decepticon F5 a pedir handoff ao Jarvis F1):

```text
FIB1|5>1|D|1|1|online|cmV2aWV3IG5leHQgYXBwIHN0ZXA
```

- `fromWeight` e `toWeight`: peso Fibonacci do remetente e do destinatario. `0` = utilizador.
- `intentCode`: `A` pergunta, `S` estado, `H` ajuda/protocolo, `P` plano, `R` recon, `T` triagem, `D` handoff, `V` verificar, `O` relatorio, `G` seguranca, `Y` sincronizacao.
- `priority`: `1` alto, `2` normal, `3` baixo.
- `fromStage`: estagio de crescimento do remetente no momento do envio.
- `online/offline`: modo real do browser.
- `text`: texto UTF-8 em base64url, limitado a 500 caracteres.

Cada resposta de `teamAsk` leva `r.fib` com o frame, pesos, intencao, modo, se foi bloqueada e o estagio. O chat mostra `FIB origem>destino · L<estagio>` e o cabecalho mostra `funcao · F<peso> · L<estagio> <nome>`.

## 4. Protocolo de crescimento evolutivo

O crescimento e por agente e conta apenas respostas reais e nao bloqueadas. Os limites sao numeros de Fibonacci:

| Estagio | Nome | Respostas reais | Significado |
|---:|---|---:|---|
| L0 | Seed | 0 | respostas diretas |
| L1 | Link | 1 | usa o frame FIB1 |
| L2 | Relay | 2 | encaminha para o dono certo |
| L3 | Steward | 3 | verifica antes de reportar |
| L4 | Architect | 5 | planos pequenos com limites claros |
| L5 | Guardian | 8 | verificacoes extra de seguranca |
| L6 | Evolved | 13 | trabalha com toda a equipa |
| L7 | Apex | 21 | revê e orienta a equipa |

O estado fica em `localStorage["sentinel.fib.v1"]` e sobrevive a offline/online. O frame regista o modo real; acoes que precisam de rede continuam a falhar honestamente sem rede. O progresso nunca e enviado para servidores por este protocolo.

## 5. Protecao do utilizador

- Acao bloqueada (`BLOCKED`) nao conta como sucesso e aumenta `blocked`.
- Erros (`Error:`) nao contam como crescimento.
- As verificacoes de seguranca aplicam-se em todos os estagios, nao sao desbloqueadas com o crescimento.
- O Decepticon mantem o bloqueio de exploits, payloads, shells, C2, roubo de credenciais, movimento lateral e persistencia.
- Escopo externo continua a exigir autorizacao explicita.
- Wifiphisher nao foi instalado nem copiado.

## 6. Humanizacao

Cada agente tem um tom e uma saudacao propria em portugues ou ingles (`FibAgents.greeting(id, lang)`). O chat usa a lingua ativa da app. O crescimento actualiza o cabecalho em tempo real. As respostas factuais nao sao alteradas para nao misturar personalidade com prova.

## 7. Comandos

No chat do Decepticon:

- `fib` -- mapa, sintaxe, crescimento, protecao.
- `fib status` -- estado por agente, guardado localmente.
- `fib levels` -- escada de crescimento.
- `fib frame` -- exemplo e codigos de intencao.

Tambem disponivel em `window.FibAgents` (`encode`, `decode`, `attach`, `stageFor`, `report`).

## 8. Revisao das fontes

| Fonte | O que foi usado | O que ficou de fora |
|---|---|---|
| `mattpocock/skills` | disciplina de triagem antes de mexer, handoff com contexto fresco, TDD e revisao | copiar skills ou criar dependencias novas |
| `BitterSecurity/Decepticon` v2.2.2 | OPPLAN seguro, escopo/RoE, verificacao read-only, relatorio honesto | exploits, payloads, shells, C2, roubo de credenciais, movimento lateral, persistencia |
| `google/artemis` | ideias dos perfis `flash` (rapido) e `pro` (planear + verificar), ja presentes na ponte Artemis | nova conta ou servico externo sem ponte configurada |
| `KnowifyLab/Understand-Anything` v2.10.6 | frescura e evidencia primeiro; checagens locais rapidas e sem dados simulados | copiar a app ou o modelo de linguagem |
| `wifiphisher` | nada | rejeitado: phishing Wi-Fi ofensivo, precisa de `sudo` e hardware Wi-Fi, fora de uma PWA defensiva |

## 9. Verificacoes desta versao

- `node --check` em `fib-protocol.js`, `agents.js`, `app.js`, `sw.js`, `knowledge.js`: OK.
- `npm test`: 37 passados, 0 falhados.
- `npm run build`: OK.
- Browser no preview local: versao 1.17.7, pesos `[1,2,3,5,8,13]`, round-trip UTF-8 OK, `fib` em 1 ms, `recon` 923 ms, `status` do Sentinel 247 ms, `sync` do Ultron 0 ms, `help` do Jarvis 0 ms, matematica da Buffy 1 ms.
- Bloqueio testado: `handoff jarvis run exploit payload` devolve `BLOCKED`, `fib.ok=false`, `fib.blocked=true`; o contador `ok` do Decepticon nao subiu e `blocked` ficou em 1.
- UI: cabecalho `orchestrator · F5 · L4 Architect`; resposta com etiqueta `FIB 0>5 · L4`; sem erros visiveis no painel.
- O preview local em Python nao serve `/api/proxy`; o recon mostra "Backend not reachable: Failed to fetch" nesse preview. Isso e real e nao foi escondido. O backend de producao respondeu HTTP 200 com `db=true` e `missingEnv=[]` a 2026-12-31.

## 10. Limites

- O crescimento mede respostas concluidas, nao inteligencia nem certificacao.
- O estado e local desse browser; limpar dados do site reinicia a escada.
- O protocolo nao garante rede, backend, ponte Artemis nem feeds externos.
- A publicacao no Sites ficou bloqueada porque o site `Sentinel Atlas v2` foi publicado por outro chat; precisa de confirmacao explicita do utilizador para substituir.
