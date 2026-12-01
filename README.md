# Agente CTI — pesquisa de ameaças com Kill Chain, Diamond Model e MITRE ATT&CK

Agente de Cyber Threat Intelligence que pesquisa na web tudo o que encontrar sobre um **grupo de ameaça**, um **malware**
ou um **ataque/campanha**, centraliza e avalia as fontes e organiza o resultado na **Cyber Kill Chain**, no **Diamond Model**
e no **MITRE ATT&CK**. Você usa o agente por uma interface web local (`http://127.0.0.1:8765`).

Não há dependências externas: só **Python 3.9+** (biblioteca padrão) e uma chave de API da **Anthropic**, da **OpenAI**, do **Google Gemini** ou da **DeepSeek**.

## Instalação e uso

```bash
cd cti-agent
python run.py               # abra http://127.0.0.1:8765
```

Na primeira abertura o site vai direto para **⚙ Configurações**. Cole a chave da API, clique em **Testar conexão** e
depois em **Salvar**. Tudo o que pode ser configurado é editado por essa página e gravado no arquivo `.env`
(com permissão só de leitura para o seu usuário). Se preferir, você ainda pode editar o `.env` à mão.

Na primeira execução, o agente baixa a base oficial do MITRE ATT&CK (STIX, cerca de 45 MB) do GitHub
`mitre-attack/attack-stix-data` e monta um índice local em `data/attack/`. A base é atualizada a cada 30 dias, e também
pode ser atualizada manualmente pelo link no rodapé da barra lateral.

## Como o agente trabalha

| Fase | O que acontece |
|---|---|
| 1. Base ATT&CK | Procura o alvo na base local (grupos, softwares, campanhas e aliases). |
| 2. Banco de dados local | Procura investigações anteriores sobre o alvo (por nome, aliases, malware, vínculos ou IOC) e monta um dossiê com o que já se sabe. As fontes antigas são renumeradas na investigação nova. |
| 3. Pesquisa web *(opcional)* | Sub-agentes em paralelo (perfil, TTPs, infraestrutura, campanhas e detecção). Se o banco já tem dados, eles evitam reler fontes conhecidas e priorizam novidades e lacunas. |
| 4. Estruturação | Kill Chain, Diamond Model, ATT&CK, **matriz de vínculos**, IOCs, CVEs, linha do tempo, divergências e lacunas, com cada afirmação ligada às fontes [S#]. |
| 5. Validação | IDs e táticas ATT&CK conferidos na base oficial; vínculos completados com as relações "usa" documentadas no ATT&CK. |

Na tela **Nova investigação**, o operador escolhe as fontes: **banco local**, **pesquisa web** ou ambas. Sem a web
não há buscas: o relatório é montado só com o banco e o ATT&CK, e o único custo é o do modelo que estrutura o relatório.

### Banco de dados

Tudo fica em `data/cti.db` (SQLite, nativo do Python): investigações, fontes, entidades, técnicas, IOCs, vínculos,
perguntas e relatórios personalizados. A página **Base de conhecimento** busca em tudo isso, por exemplo para saber se
um domínio já apareceu em alguma investigação. Investigações da versão anterior (arquivos JSON) são migradas
automaticamente na primeira execução; os originais ficam em `data/investigations_json_migrados/`.

### Interface

- O menu lateral recolhe para uma barra de ícones; a preferência fica salva no navegador.
- Abas da investigação: Resumo, Kill Chain, Diamond Model, MITRE ATT&CK, **Matriz de vínculos** (em matriz, grafo ou
  lista), Indicadores, Linha do tempo, Fontes, **Relatório personalizado**, Dossiês, Perguntar e Log.

### Relatório personalizado

O operador define o relatório por **opções** (modelos prontos, seções, público, nível de detalhe, idioma, TLP,
escopo das técnicas, defang, autor) e/ou por **texto livre** ("uma página para a diretoria sobre o risco para bancos
brasileiros"). Há dois modos:
- **Automática:** monta as seções na hora, sem custo.
- **Redigida pela IA:** escreve o texto a partir dos dados da investigação, sem nova pesquisa, mantendo as referências [S#].

Os relatórios ficam salvos no banco e podem ser copiados, baixados em `.md` ou `.html`, ou impressos/salvos em PDF.

## Login e usuários

- **Primeiro acesso:** ao iniciar sem usuários, o servidor mostra no terminal um **código de configuração**. Abra o site,
  informe o código e crie o administrador. Também dá para criar o administrador pelas variáveis `CTI_ADMIN_USER` e
  `CTI_ADMIN_PASSWORD`; nesse caso, apague a senha da configuração depois do primeiro acesso.
- **Papéis:** *Administrador* gerencia Configurações (chaves, modelos padrão, limites, segurança) e usuários. *Analista*
  investiga, pergunta e gera relatórios.
- **Usuários criados pelo administrador** recebem uma senha temporária e precisam trocá-la no primeiro acesso.
  A troca de senha encerra as outras sessões do usuário.
- **Proteções:**
  - senhas com PBKDF2-SHA256 (310 mil iterações) e mínimo de 10 caracteres;
  - cookie de sessão `HttpOnly` + `SameSite=Strict` (+ `Secure` e prefixo `__Host-` com HTTPS);
  - o banco guarda só o hash do token da sessão;
  - bloqueio de 15 minutos após 5 tentativas erradas (por IP e por usuário);
  - verificação de host e de origem, e JSON obrigatório nas requisições que alteram dados (contra CSRF e DNS rebinding).

## HTTPS (TLS)

Em **Configurações → Segurança → HTTPS**, ative o TLS e reinicie o servidor.

- **Sem certificado informado:** o agente gera um certificado autoassinado em `<pasta de dados>/tls`, válido para
  `localhost`, `127.0.0.1` e os *Hosts permitidos*. O navegador avisa na primeira vez; confira a impressão digital
  SHA-256 mostrada no terminal. Para gerar o certificado, ele usa o OpenSSL ou o pacote Python `cryptography`. No Windows,
  se nenhum dos dois existir, rode `pip install cryptography` ou gere um certificado com o
  [mkcert](https://github.com/FiloSottile/mkcert), que já fica confiável no navegador.
- **Certificado próprio:** informe os caminhos do certificado (cadeia completa) e da chave.
- **Configuração aplicada:** TLS 1.2 ou superior, só cifras com sigilo futuro (ECDHE + AES-GCM/ChaCha20), e HSTS.
- **Acesso por outras máquinas:** use *Endereço* `0.0.0.0`, ative o TLS e inclua o nome/IP do servidor em
  *Hosts permitidos*.

## Docker

```bash
cp .env.docker.example .env.docker      # defina CTI_ADMIN_USER / CTI_ADMIN_PASSWORD
docker compose up -d --build
docker compose logs -f cti              # endereço, impressão digital do certificado (e código de 1º acesso, se usado)
```

Abra **https://localhost:8443**.

- **Dados:** banco, base ATT&CK, certificado e `.env` salvo pelo site ficam no volume `cti-data`, gerenciado pelo Docker
  e portanto fora do Google Drive.
- **Endereço, porta, TLS e pasta de dados** vêm do `docker-compose.yml` e aparecem bloqueados no site.
- **Rede local:** por padrão, só o próprio computador acessa (`127.0.0.1:8443`). Para liberar na rede, troque a porta
  para `"8443:8765"` e inclua o IP/nome do servidor em `CTI_ALLOWED_HOSTS` no `.env.docker`.
- **Certificado próprio:** monte a pasta (`./certs:/certs:ro`) e defina `CTI_TLS_CERT` e `CTI_TLS_KEY`.
- **Proteções do contêiner:** roda como usuário sem privilégios, com sistema de arquivos somente leitura (exceto `/data`
  e `/tmp`), sem *capabilities*, com `no-new-privileges`, limites de memória e processos, e *healthcheck* em `/healthz`.
- **Backup:** `docker run --rm -v cti-agent_cti-data:/data -v "$PWD":/backup alpine tar czf /backup/cti-data.tgz -C /data .`
  (com o serviço parado: `docker compose stop`).

## Teste de segurança

`tests/teste_seguranca.py` (só biblioteca padrão) verifica, com o servidor rodando:

- **Travessia e enumeração de pastas:** ~30 variações (`../`, `%2e`/`%2f`/`%5c`, dupla codificação, `\`, `C:\`,
  caminhos UNC, byte nulo, `::$DATA`, UTF-8 inválido) tentando ler `config.py`, `.env`, `cti.db`, a chave TLS e arquivos
  do sistema; listagem de diretórios; métodos HTTP inesperados; e se recursos existentes e inexistentes respondem igual
  sem login.
- **SQL injection no login:** ~20 payloads em usuário e senha, testados no código real com um banco temporário e via HTTP.
  Também testa tipos inesperados no JSON, outras entradas que chegam ao banco e enumeração de usuários pelo tempo de
  resposta.
- **Com `--usuario`/`--senha`:** tipos inesperados em todas as rotas autenticadas.

```bash
python tests/teste_seguranca.py --url https://localhost:8443 --usuario admin --senha "sua senha"
```

O teste de SQL injection via HTTP aciona de propósito o bloqueio de tentativas, e o login fica bloqueado para o seu IP
por 15 minutos (ou até reiniciar o servidor). O script não altera dados.

## Provedores de modelos

Na tela **Nova investigação**, escolha o provedor e o modelo da pesquisa web e do relatório. Os valores vêm pré-preenchidos com os padrões de **Configurações → Modelos padrão** (ou com a última escolha). Cada investigação guarda os modelos usados; perguntas, relatórios personalizados e reprocessamentos usam esses mesmos modelos. As funções podem usar provedores diferentes, por
exemplo pesquisa com Gemini e relatório com Claude.

| Provedor | Pesquisa web usada | Observações |
|---|---|---|
| Anthropic (Claude) | `web_search` + `web_fetch` da API | Limite exato de buscas e leituras por frente. |
| OpenAI | ferramenta `web_search` da Responses API (modo background) | O limite é aproximado (`max_tool_calls`). O "esforço de raciocínio" fica em Avançado. |
| DeepSeek | `deepseek_web_search` (deep thinking search) pelo endpoint compatível com a Messages API | Use o modelo `deepseek-flash`. Busca, abre e consulta páginas sozinha (até ~20 chamadas por rodada); não aceita limite exato nem domínios bloqueados (o agente pede no prompt). Pela documentação, as ferramentas de busca não são cobradas, só os tokens. |
| Google Gemini | Google Search grounding + URL context | O número de buscas é decidido pelo modelo; os links de redirecionamento do Google são convertidos no endereço real quando possível. |

Cada provedor cobra a busca web à parte, além dos tokens. O relatório estruturado usa o modo de saída em JSON de cada
API, com reserva automática caso o modelo recuse o esquema. O botão **Testar**, ao lado de cada chave, faz uma chamada
mínima para validar a chave e o modelo.

## Limites de contexto e de taxa

Em **Configurações → Limites e consumo**:

- **Janela de contexto (relatório e pesquisa):** 0 = automático (Claude e OpenAI 200 mil, Gemini 1 milhão; a busca da
  OpenAI fica limitada a 128 mil). O agente usa a janela para:
  - dosar quantas páginas cada frente lê e quanto de cada página;
  - encerrar a frente perto do limite e escrever o dossiê com o que já coletou (se a API recusar por tamanho, faz o
    mesmo; se não houver material, repete a frente com menos buscas);
  - reduzir a lista de fontes e técnicas e, se preciso, resumir os dossiês antes de montar o relatório.
- **Tokens de entrada por minuto (por provedor):** informe o limite da sua conta (ex.: 500000 no Console da Anthropic →
  Limits). O agente espera antes de enviar uma chamada que passaria do limite, em vez de tomar erro 429.
- **Cache de prompt (Claude):** a continuação das pesquisas, a parte fixa do relatório e o contexto das perguntas vão
  para o cache. Leituras de cache custam bem menos e não contam no limite de tokens por minuto da Anthropic.

Mantenha a **pasta de dados** fora de pastas sincronizadas (Google Drive, OneDrive): o banco SQLite pode corromper
durante a sincronização.

## Configuração (página ⚙ Configurações ou `.env`)

As mudanças valem na hora para as próximas investigações. Só **endereço e porta** exigem reiniciar o servidor; a página
avisa quando for o caso. Se você alterar as matrizes ATT&CK, a base é baixada e reindexada em segundo plano. Os valores
do `.env` têm prioridade sobre as variáveis de ambiente do sistema.

| Variável | Padrão | Descrição |
|---|---|---|
| `ANTHROPIC_API_KEY` | — | Chave da API (obrigatória). |
| `CTI_MODEL` | `claude-opus-5-5` | Modelo que estrutura o relatório e responde às perguntas. |
| `CTI_RESEARCH_MODEL` | igual a `CTI_MODEL` | Modelo dos sub-agentes de pesquisa. Um modelo mais barato (ex.: `claude-sonnet-5-5`) reduz o custo. |
| `CTI_PORT` / `CTI_HOST` | `8765` / `127.0.0.1` | Endereço do servidor. Mantenha em `127.0.0.1`. |
| `CTI_MAX_PARALLEL` | `2` | Sub-agentes simultâneos. Use `1` se aparecerem erros 429. |
| `CTI_REPORT_MAX_TOKENS` | `32000` | Tamanho máximo do relatório estruturado. |
| `CTI_ATTACK_DOMAINS` | `enterprise-attack` | Também aceita `mobile-attack` e `ics-attack`. |
| `CTI_BLOCKED_DOMAINS` | — | Domínios que nunca devem ser usados como fonte. |

As profundidades (buscas e leituras por frente) ficam em `DEPTHS`, no arquivo `cti_agent/config.py`. Os textos de cada frente de
pesquisa e os prompts ficam em `cti_agent/frameworks.py`.

## Custo e tempo

Uma investigação "Padrão" faz 4 frentes × até 8 buscas e 5 leituras completas, mais a estruturação. Em geral leva de
5 a 15 minutos. O consumo de tokens e de buscas aparece no card "Cobertura". Para economizar, use a profundidade "Rápida"
ou um `CTI_RESEARCH_MODEL` mais barato.

## Segurança

- O servidor só escuta em `127.0.0.1`. Ele recusa requisições de outras origens (proteção contra CSRF e DNS rebinding) e
  escapa todo conteúdo vindo da web antes de exibi-lo.
- Os prompts tratam o conteúdo das páginas como dado não confiável. O agente não tem ferramentas locais, então uma página
  maliciosa pode no máximo distorcer o texto do relatório. Por isso, toda afirmação fica ligada à fonte para conferência.
- IOCs aparecem com defang na interface.

## Limitações

- O agente só conhece o que está publicado em fontes abertas e no ATT&CK. A confiabilidade das fontes é uma avaliação do
  modelo e deve ser revisada por um analista.
- As técnicas "da pesquisa" foram mapeadas pelo modelo a partir dos relatórios. Confira o procedimento e a fonte antes de
  usar em detecção.

## Estrutura

```
run.py                     ponto de entrada
cti_agent/config.py        configuração e profundidades
cti_agent/llm.py           cliente da Messages API da Anthropic (streaming, retentativas, pause_turn)
cti_agent/providers.py     camada de provedores: Anthropic, OpenAI e Gemini (pesquisa, JSON, chat)
cti_agent/attack_kb.py     download/índice da base MITRE ATT&CK (STIX) e consultas
cti_agent/frameworks.py    Kill Chain, Diamond, frentes de pesquisa, esquema do relatório e prompts
cti_agent/agent.py         pipeline (ATT&CK → banco → web), fontes, validação, vínculos, Navigator, perguntas
cti_agent/store.py         banco SQLite, base de conhecimento e migração
cti_agent/reports.py       relatórios personalizados (opções ou texto livre)
cti_agent/export.py        Markdown por seções e CSV
cti_agent/server.py        servidor HTTP/HTTPS + SSE, controle de acesso
cti_agent/auth.py          usuários, senhas, sessões, bloqueio de tentativas
cti_agent/tls.py           certificado (próprio ou autoassinado) e contexto TLS
Dockerfile, docker-compose.yml, .env.docker.example
tests/teste_seguranca.py   teste de travessia de pastas, SQL injection e entradas inválidas
cti_agent/static/          interface web (HTML/CSS/JS puro)
cti_agent/static/fonts/    Fira Sans e Anonymous Pro (licença SIL OFL, textos inclusos)
data/                      banco cti.db e base ATT&CK
```
