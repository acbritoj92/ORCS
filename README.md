# ORION CYBER SECURITY (ORCS)

[![Testes](https://github.com/acbritoj92/ORCS/actions/workflows/tests.yml/badge.svg)](https://github.com/acbritoj92/ORCS/actions/workflows/tests.yml)

**ORION CYBER SECURITY**, sigla **ORCS**. Agente experimental de detecção comportamental, monitor de ransomware e contenção de rede,
em Python.** Projeto pessoal, em desenvolvimento ativo.

Ele observa processos e conexões, aprende o "normal" da máquina (IsolationForest), vigia
pastas contra criptografia em massa e, quando a evidência é forte, pode suspender o processo
suspeito e conter a rede — sempre com prazo e restauração automática. Por padrão ele instala
em **modo observação: só alerta**, sem suspender nem isolar nada.

O que ele **não** é: não é antivírus comercial e não substitui backup. Tem um comando de
análise local de URL/e-mail suspeito sob demanda (`orcs phishing`, veja abaixo), mas não
monitora caixa de entrada nem navegador em tempo real — não é anti-phishing no sentido
clássico. O caminho testado de
verdade é o Linux; no Windows há validação automatizada do instalador e do isolamento
num runner real do GitHub Actions (não substitui máquina de usuário comum) e no macOS o
isolamento ainda não foi validado em máquina real — leia [Limitações](#limitações-leia-antes-de-confiar) antes de confiar.

![Painel do ORCS: veredito, últimas 24 horas, saúde do serviço e alertas](docs/dashboard.png)

*O painel local (somente leitura), com dados fictícios de exemplo: um alerta crítico de
ransomware, um IP bloqueado e a saúde de cada verificação. Nenhum dado real na imagem.*

![Demonstração simulada: arquivo-isca alterado, alerta crítico e processo suspenso de forma reversível](docs/demo.gif)

*Demonstração simulada em terminal, com dados fictícios: arquivo-isca alterado → alerta
crítico → processo suspenso (reversível). Os comandos são os reais deste README; sem
`--auto-respond`, o padrão é só alertar.*

Documentos do projeto: [CHANGELOG](CHANGELOG.md) · [como contribuir](CONTRIBUTING.md) ·
[ROADMAP](ROADMAP.md)

## Instalação

```
pip install -r requirements.txt
```

## Uso

```
python -m orcs learn --minutes 10         # aprende o "normal" (rode em máquina limpa)
python -m orcs run                        # monitora continuamente (só alerta)
python -m orcs run --auto-respond         # + suspende ameaças CRÍTICAS (reversível)
python -m orcs run --watch ~/Documentos ~/Fotos --auto-respond --auto-isolate
                                               # + vigia essas pastas contra ransomware
python -m orcs scan                       # varredura única
python -m orcs status                     # modelo ativo, alertas e ações recentes
python -m orcs verdict 3 falso_positivo   # ensina que o alerta 3 era normal
python -m orcs verdict 5 confirmado       # confirma que o alerta 5 era ataque
python -m orcs allow nome_do_processo     # ignora pelo nome (fraco: malware renomeado passa)
python -m orcs allow path:/usr/bin/git    # ignora só esse executável (caminho exato)
python -m orcs allow sha256:<hash>        # ignora só esse binário (hash do executável)
python -m orcs suspend 5 | resume 5 | kill 5   # age sobre o processo do alerta 5
python -m orcs update | rollback          # atualização do modelo / voltar ao anterior

python -m orcs isolate --dry-run          # mostra os comandos de firewall, sem executar
python -m orcs isolate --allow 192.168.0.10 --timeout 600
python -m orcs isolate --keep-remote-sessions   # não derruba SSH/RDP abertos agora
python -m orcs isolation-status
python -m orcs restore-network

python -m orcs service install --dry-run --watch ~/Documentos --auto-respond
                                               # mostra o arquivo de serviço e os comandos
sudo python -m orcs service install --watch ~/Documentos --auto-respond
python -m orcs service status | uninstall [--purge]
python -m orcs integrity verify           # o código confere com o manifesto assinado?
python -m orcs audit verify               # a trilha de auditoria foi adulterada? (todos os segmentos)
python -m orcs audit anchor               # âncora a guardar FORA deste computador
python -m orcs audit rotate               # rotaciona o log agora (a cadeia continua)
python -m orcs keys list | export | trust ARQUIVO.pub

python -m orcs dashboard                  # painel no navegador (somente leitura)

sudo python -m orcs run --auto-respond --auto-isolate --net-defense max
                                               # defesa de rede no modo máximo (veja abaixo)
python -m orcs block 203.0.113.9 --timeout 600     # bloqueia só esse IP (--dry-run ensaia)
python -m orcs blocks | unblock [IP...]            # lista / remove bloqueios

python -m orcs phishing https://exemplo.com/login  # analisa URL suspeita (sem acessar)
python -m orcs phishing --eml suspeito.eml         # analisa arquivo .eml
python -m orcs phishing --texto                    # lê texto colado (Ctrl+D encerra)

python -m orcs reputation status                   # feed de reputação: desligado por padrão
python -m orcs run --reputation-feed https://exemplo.org/lista.txt   # OPT-IN, URL sua
python -m orcs reputation check 203.0.113.9        # este IP consta do feed configurado?
python -m orcs update-check                        # só informa se há versão nova (não baixa nada)
```

Dados ficam em `~/.orcs/` (ou em `$ORCS_HOME`), com permissão 0700.
Isolar a rede e agir em processos de outros usuários exige administrador/root.

## Monitor de ransomware

Vigia as pastas passadas em `--watch` e combina cinco sinais (nenhum sozinho é confiável):

1. **Arquivos-isca**: dois arquivos com nomes aleatórios por instalação (conteúdo Office
   válido, no começo e no fim da ordem alfabética) são criados em cada pasta. O hash esperado
   fica gravado: se um mudar, sumir ou for renomeado — inclusive com o agente desligado — o
   alerta é crítico na próxima subida, sem re-baseline silencioso.
2. **Mudança em massa** de arquivos numa janela curta, e acúmulo lento numa janela longa
   (10 min): criptografar poucos arquivos por vez também soma evidência.
3. **Entropia**: arquivos de texto/dados que viraram dados aleatórios (criptografados),
   amostrando início, meio e fim (cabeçalho preservado não esconde o corpo cifrado).
   Formatos naturalmente comprimidos (zip, jpg, mp4, docx...) são ignorados.
4. **Renomeação típica**: `foto.jpg` → `foto.jpg.locked`, extensões conhecidas de ransomware.
5. **Bilhete de resgate** (`HOW_TO_DECRYPT_FILES.txt` e parecidos).

Só evidência combinada vira incidente crítico. Mudança em massa sozinha (um `git checkout`, uma
atualização) não dispara nada; um bilhete de resgate sozinho gera apenas aviso.

No incidente crítico, o agente identifica os processos que mais escreveram em disco com arquivos
abertos (ou diretório de trabalho) dentro das pastas vigiadas e, com `--auto-respond`, os
**suspende**. Com `--auto-isolate`, também isola a rede (com tempo limite).

## Isolamento de rede

Corta tudo, exceto loopback (127.0.0.0/8, ::1) e os IPs de `--allow`. Impede vazamento de dados
e comunicação com o atacante. **Não impede** a criptografia local: quem faz isso é a suspensão
do processo.

Salvaguardas:
- **Sempre tem prazo** (padrão 15 min; entre 30 s e 24 h). A rede volta sozinha, por duas vias:
  o loop do agente e um processo `failsafe` separado, que restaura mesmo se o agente morrer.
- Usa estruturas próprias (tabela nft / cadeias iptables / regras com prefixo), então restaurar
  remove só o que o ORCS criou, sem tocar nas regras do usuário.
- Se qualquer passo falhar, tudo é desfeito na hora.
- IPs liberados são validados; nenhum comando passa por shell.
- A limpeza prévia nunca reimporta backups antigos de firewall.
- Avisa quando há sessões SSH/RDP abertas, que seriam derrubadas.

| Sistema | Mecanismo | Situação dos testes |
|---|---|---|
| Linux | `nft` (ou `iptables`) | Testado de verdade em namespace de rede descartável, inclusive o disparo automático por um shell reverso real |
| Windows | `netsh advfirewall` (export/import do backup) | Validado em runner Windows real do GitHub Actions ([docs/validacao-windows.md](docs/validacao-windows.md)); máquina de usuário comum ainda não |
| macOS | `pf` | Só comandos gerados (modo simulado) |

No Windows, restaurar reimporta o backup feito no início: mudanças de firewall feitas durante o
isolamento são descartadas.

## Defesa contra conexões estranhas

Além das regras por nome de processo, o agente olha o que cada processo FAZ na rede:

| Regra | O que pega |
|---|---|
| `shell_com_conexao` | shell, `nc` ou `socat` segurando uma conexão (sinal clássico de shell reverso). Para fora: gravidade 5; só local: 4 |
| `servico_oculto_escutando` | programa suspeito (shell, executável apagado ou de `/tmp`) aceitando conexões de fora (shell "bind", backdoor) |
| `exe_apagado_com_rede` | executável removido do disco e ainda na rede (malware sem arquivo) |
| `varredura_de_portas` / `varredura_de_hosts` | uma máquina sondada em 20+ portas; 20+ máquinas da rede local (ou 40+ da internet, fora 80/443) na mesma porta |
| `possivel_beacon` | reconexões regulares (5+) para o mesmo IP público: comando e controle |
| (regras antigas) | shell reverso na linha de comando, portas de backdoor, mineradores, programas de `/tmp` com rede |

Nenhuma regra, sozinha, é prova. Quem decide cortar a rede é a **política de contenção**, que soma
pontos de regras DIFERENTES sobre o mesmo alvo (um processo, identificado por pid + instante de
criação quando conhecido, ou um IP remoto) numa janela de 2 min:
gravidade 5 = 100 pontos, 4 = 60, 3 = 30. A mesma regra repetida não soma pontos.

| `--net-defense` | Decide a contenção quando... | Suspende (com `--auto-respond`) |
|---|---|---|
| `off` | nunca | nunca automaticamente pelas regras de rede |
| `balanced` (padrão) | >= 90 pontos: um achado crítico, ou gravidade 4 + 3, ou três de gravidade 3 | gravidade 5 **corroborada** |
| `max` | >= 60 pontos: qualquer achado grave (4), ou dois de gravidade 3 | gravidade 4 ou mais **corroborada** |

**Suspensão exige corroboração.** Um único achado crítico (um `socat` proxy legítimo segurando um
socket, um socket herdado de socket-activation) bloqueia o IP envolvido na resposta graduada e
alerta, mas **não suspende o processo sozinho**. Suspender exige uma segunda regra distinta sobre o
mesmo processo na janela, ou a regra forte persistindo em ciclos de observação distintos.

**Grupo por IP não suspende inocentes.** Sinais de programas diferentes falando com o mesmo IP
(CDN/proxy) podem bloquear **aquele IP** — e só ele —, mas nunca suspendem quem só entrou no grupo
pelo IP, e a soma entre processos distintos nunca isola a rede inteira sozinha. Sem nenhum sinal
grave (gravidade 4+) no grupo, sinais fracos de processos diferentes nem bloqueiam o IP. Só é
suspenso quem tem evidência própria forte e corroborada, como acima.

**Listener isolado só alerta.** Um programa suspeito escutando (`nc -l` de teste), sem IP remoto e
sem corroboração, não isola a rede inteira nem suspende o processo. Se persistir em ciclos
distintos, o processo é suspenso (com `--auto-respond`), ainda sem isolar tudo; isolar a partir de
um listener exige corroboração de outra regra.

Um sinal fraco sozinho (uma porta suspeita, um programa de `/tmp`) nunca isola, nem no `max`.
Sem `--auto-isolate`, o agente só registra o alerta "isolamento recomendado".

**Resposta graduada (`--net-response`, padrão `graduated`).** Cortar a rede inteira por causa de um
IP é caro; por isso a primeira resposta é **bloquear só os IPs envolvidos** (regras próprias, com
prazo de 1 h por padrão, `--block-timeout`): o computador continua na rede e o invasor perde a
conversa. A rede inteira só é isolada quando:
- a evidência do **mesmo processo** é forte (>= 150 pontos: ex. shell com conexão **e** `/dev/tcp`
  na linha de comando) — a soma de processos diferentes no mesmo IP não conta para isso;
- não há IP para bloquear e há corroboração (ex.: shell "bind" escutando **e** outra regra sobre o
  mesmo processo; listener isolado, sozinho, só alerta);
- o mesmo alvo insiste: outro processo fala com um IP já bloqueado, o processo bloqueado aparece com
  outro IP, ou há mais de 3 IPs distintos em 10 min;
- não foi possível bloquear (IP protegido, falha do firewall).
`--net-response isolate` isola tudo a cada decisão (comportamento anterior), exceto listener
isolado, que continua só alertando; `block` nunca isola tudo. Em todos os modos, a suspensão de
processo continua exigindo corroboração própria, como acima.

Quando o limite de isolamentos por hora é atingido, a decisão cai para bloqueio de IP (ou só alerta
se não houver IP), nunca para "nada".

O bloqueio nunca atinge: loopback, multicast, endereços do próprio computador, o roteador padrão, os
servidores DNS e os IPs de `--isolate-allow`; só endereços individuais (nada de faixas) e no máximo 50
ao mesmo tempo. O painel mostra os IPs bloqueados na linha "Rede".

Travas, porque isolar a rede também é uma arma contra você (basta provocar o gatilho):
- **No máximo 3 isolamentos por hora**; depois disso só bloqueia IP ou alerta.
- Todo isolamento e todo bloqueio têm prazo e restauração automática (veja "Isolamento de rede").
- A mesma evidência nunca decide duas vezes.
- Sessões SSH/RDP abertas continuam liberadas, **menos** a do IP envolvido no ataque.
  `--isolate-allow IP...` mantém outros IPs liberados (ex.: o roteador, o seu celular).
- Processos na lista `allow` são ignorados por completo.

Limites: o bloqueio de IP impede pacotes novos; uma conexão já aberta só morre por tempo esgotado
(a suspensão do processo, com `--auto-respond`, cobre esse intervalo). Os bloqueios só expiram enquanto
o agente roda (ou com `unblock`): se o agente e o supervisor forem parados, ficam até alguém remover.
No macOS (pf) os bloqueios são anexados ao `/etc/pf.conf` e isolar a rede depois os substitui.
Tráfego cifrado que imita o normal (um C2 em HTTPS para um site comum, sem periodicidade)
não é visto por regra nenhuma daqui. Beacon só é percebido se a conexão ficar aberta mais que o
intervalo do ciclo. Um atacante com `root` desfaz o isolamento. No `max` há risco real de falso
positivo (ex.: ferramenta de administração que varre a rede local): use `--isolate-timeout` curto
no início e acompanhe os alertas de fonte `rede` no painel.

## Resposta a incidentes

- O modo automático **só suspende** (reversível), só para severidade 5 **corroborada** (segunda
  regra distinta sobre o mesmo processo, ou a regra forte persistindo em ciclos distintos; no
  `--net-defense max`, gravidade 4 corroborada também suspende). Um achado crítico isolado alerta
  e, na resposta graduada, bloqueia o IP — não suspende o processo sozinho.
- `kill` é sempre manual e pede confirmação.
- Nunca age sobre processos críticos do sistema, sobre o próprio agente **nem sobre qualquer
  processo que o iniciou** (terminal, shell, sudo), e confere o nome do processo antes de agir
  para não atingir outro programa que reaproveitou o mesmo PID (quando o instante de criação do
  processo é conhecido, ele também é conferido).
- Toda ação fica registrada (`status`) e pode ser desfeita (`resume`, `restore-network`).

## Proteção do próprio agente

Um antivírus precisa resistir ao primeiro movimento de um malware: desligá-lo, trocar seus
arquivos ou apagar o rastro. Quatro camadas:

1. **Modelos assinados (Ed25519).** O modelo é gravado com `joblib`, que usa `pickle`, e carregar
   um pickle *executa código*. Antes, quem escrevesse na pasta de modelos executava código dentro
   do agente (comprovado por um teste que falhava). Agora nenhum byte chega ao `pickle` antes da
   assinatura ser verificada, sobre os mesmos bytes que serão carregados. O limiar de detecção fica
   no meta assinado, então editá-lo para "cegar" o detector invalida tudo. Ponteiro apagado ou
   forjado: volta sozinho para a versão válida mais nova e gera alerta crítico.
2. **Integridade do código.** Manifesto assinado com o hash de cada arquivo executável. Acusa
   arquivo modificado, ausente, **inesperado** (um `json.py` plantado sequestraria `import json`) e
   link simbólico. A árvore instalada precisa ser do root e não gravável por mais ninguém.
3. **Supervisor.** É ele que roda como serviço. Confere o código antes de iniciar o agente (código
   adulterado nunca é executado), reinicia o agente se morrer (espera crescente), e o mata e
   reinicia se parar de dar sinal de vida: inclusive se for **congelado com SIGSTOP**. Executa o
   agente com `python -I -X pycache_prefix=...`: sem `PYTHONPATH`, sem `LD_PRELOAD`, sem ler
   `.pyc` de dentro da árvore. Reverifica o código periodicamente: política `stop` (padrão) derruba
   o agente; `alert` só avisa. Em ambas, código adulterado nunca é reiniciado.
4. **Auditoria à prova de adulteração, com rotação.** Alertas, ações, verdictos e eventos do
   supervisor entram num log em cadeia (HMAC). Editar, apagar do meio, reordenar ou inserir
   entradas é detectado. Cortar o **final** do arquivo não é detectável sozinho: guarde a
   `audit anchor` em outro lugar e passe-a a `audit verify --anchor`. O log rotaciona por
   tamanho (padrão 5 MB) ou idade do segmento (90 dias) para `audit.log.1`, `.2`... sem
   reiniciar a numeração nem a cadeia: o segmento novo abre com um marcador encadeado no MAC
   anterior, `audit verify` valida todos os segmentos retidos como uma cadeia só, e a retenção
   (5 segmentos / 365 dias, teto de disco de ≈30 MB) registra a âncora de cada trecho podado
   nesse marcador. Limite honesto: o conteúdo podado não volta, e uma âncora externa anterior
   à poda não confere mais — o `verify` diz isso em vez de fingir que conferiu. Ajuste por
   `ORCS_AUDIT_MAX_BYTES`, `ORCS_AUDIT_MAX_AGE_DAYS`, `ORCS_AUDIT_KEEP_SEGMENTS` e
   `ORCS_AUDIT_RETENTION_DAYS` (0 desliga cada critério).

**Serviço:** `service install` copia só o necessário para `/opt/orcs`, ajusta dono e permissões,
cria a chave local, assina o manifesto, grava o arquivo do serviço e o inicia. Recusa instalar se a
árvore for gravável por outros. O arquivo do systemd é endurecido (`ProtectSystem=strict`,
capacidades mínimas, `Restart=always`) e todo valor embutido é validado: um caminho com quebra de
linha não consegue injetar diretivas.

| Sistema | Serviço | Situação dos testes |
|---|---|---|
| Linux | systemd | Arquivo validado com `systemd-analyze verify`; supervisor testado com processos reais |
| macOS | launchd (plist) | Só sintaxe e conteúdo. **Nunca executado** |
| Windows | Agendador de Tarefas (XML) + `icacls` | Instalação silenciosa e tarefa rodando validadas em runner Windows real |

## Painel

`python -m orcs dashboard` imprime um link (`http://127.0.0.1:8765/?token=...`) e abre um painel
com o veredito do momento, a faixa das últimas 24 horas, a saúde do serviço (agente, código,
auditoria, modelo de IA, rede, supervisor) e as listas de alertas, ações e auditoria, com filtro
por gravidade e busca. Atualiza a cada 5 s (dá para pausar).

O painel **só mostra**: não suspende nem encerra nada (isso continua na linha de comando). Ele nunca
diz "tudo certo" por falta de dados: sinal de vida velho, código adulterado, auditoria quebrada ou
modelo inválido aparecem como crítico mesmo sem nenhum alerta.

Segurança do painel: escuta só em `127.0.0.1` (não há opção para mudar); token aleatório por
execução, trocado por cookie `HttpOnly`/`SameSite=Strict`; confere `Host`, `Origin` e
`Sec-Fetch-Site` (barra DNS rebinding e páginas de outros sites); só `GET`/`HEAD` e duas rotas;
CSP com nonce por resposta; a página nunca monta HTML a partir de texto (nomes de processo e linhas
de comando vêm de quem pode ser o atacante, e aparecem como texto puro); o banco abre em modo
somente leitura e o modelo é só verificado, nunca carregado.

Limites: qualquer programa rodando com o **seu** usuário pode ler o token do terminal ou o cookie do
navegador. É um painel local, não um serviço de rede: não o exponha por túnel ou proxy.

## Como a auto-atualização do modelo funciona

Depois de alertas, o agente tenta retreinar. O candidato é treinado no baseline antigo e
validado no trecho mais recente (split temporal, sem vazamento entre treino e teste), e só
é ativado se:

1. Falsos positivos no conjunto de teste normal ≤ 3%.
2. Continua detectando ≥ 90% dos ataques já confirmados.
3. Não muda bruscamente o comportamento em relação ao modelo atual (deriva ≤ 3 pontos
   percentuais por atualização, com teto acumulado na semana).

O modelo ativado é exatamente o que foi validado (sem retreinar depois da prova). Quando já
há um modelo ativo, o candidato ainda passa por **quarentena de 24h** (shadow): fica
gravado e assinado, é revalidado contra os dados do dia seguinte e só então entra. O
primeiro modelo (sem nenhum ativo) entra direto.

Alertas nunca viram "normal" automaticamente (evita envenenamento do modelo). Só entram no
baseline: períodos de aprendizado — excluindo quem disparou regra grave durante o aprendizado
— e falsos positivos marcados por você.

> **Migração de schema de features (v2):** os valores das features mudaram de escala.
> Baseline e modelo de versões antigas são recusados/ignorados em vez de pontuar errado em
> silêncio: após atualizar, rode `learn` de novo para reaprender o normal.

## Análise de URL/e-mail suspeito (`orcs phishing`)

Recebeu um link ou e-mail estranho? Analise **antes** de clicar:

```
python -m orcs phishing https://secure.itau-seguro.xyz/login
python -m orcs phishing --eml suspeito.eml
python -m orcs phishing --texto        # cola o texto da mensagem, Ctrl+D encerra
```

A análise é **100% local**: nenhuma requisição de rede, nenhum feed externo, nenhum dado
sai da máquina. O link nunca é acessado e anexo nunca é executado nem extraído — só o
texto da URL/e-mail e o nome dos anexos são olhados. São heurísticas explicáveis, cada
uma com pontos e descrição: punycode/homógrafo (letra cirílica imitando latina),
typosquatting de marcas conhecidas (bancos/serviços BR e globais, distância de edição),
marca dentro de domínio alheio ou só no subdomínio, IP no lugar de domínio, `@` na URL,
encurtador, TLD barato/grátis, subdomínios/hífens/dígitos excessivos, URL muito longa,
sem HTTPS e porta estranha. No e-mail, também: remetente que se apresenta como uma marca
mas vem de outro domínio, `Reply-To` divergente, autenticação (SPF/DKIM/DMARC) que
falhou, texto do link mostrando um domínio e apontando para outro, urgência/ameaça,
pedido de senha/código/dados bancários e anexo executável, com macro ou dupla extensão.

O veredito é a soma dos pontos: **provavelmente legítimo** (sai com código 0),
**suspeito** ou **provavelmente phishing** (código 1; uso errado sai com 2, o que serve
para scripts). `--json` dá a saída estruturada e `--registrar` grava suspeito/phishing
como alerta no banco do ORCS (só host, veredito e sinais — sem o texto do e-mail nem a
URL inteira).

**Honestamente:** é heurística, não verdade. Sem feed de reputação e sem consultar nada
fora, ela pode errar nos dois sentidos — domínio novo e legítimo pode parecer suspeito
(encurtador e punycode legítimos já nascem "suspeitos", porque escondem o destino), e
phishing bem feito, em domínio limpo, pode passar. Não substitui o filtro de e-mail do
seu provedor, antivírus nem conferir o domínio antes de digitar senha. Na dúvida, não
clique: abra o site/app oficial por conta própria.

## Feed de reputação de IPs (opt-in) e `update-check`

**Desligado por padrão, sem feed embutido.** O ORCS só consulta um feed de reputação se
você configurar a URL: `run --reputation-feed https://...` ou `ORCS_REPUTATION_FEED_URL`.
Formato: texto com um IP ou CIDR por linha, como as listas abertas comuns. A lista fica
em cache local com TTL (padrão 24 h, `--reputation-ttl-hours`).

O desenho é de desconfiança do próprio feed, porque lista de terceiro pode estar errada
ou envenenada:

- IP do feed gera **sinal fraco** (gravidade 3, 30 pontos): alerta e soma na contenção,
  mas está abaixo de qualquer limiar sozinho — **nunca isola nem bloqueia só pelo feed**.
  Só com corroboração de outra regra a contenção existente pode agir, e o feed nem conta
  como corroboração para suspensão automática de processo.
- **Falha = nenhum sinal novo**: sem rede, feed quebrado/vazio ou cache vencido sem
  renovação, a lista é descartada e fica só o log. Nada de bloquear com lista velha.
- Entradas privadas/loopback/reservadas e redes largas demais (`/0`–`/15`) são
  descartadas na leitura: um feed envenenado não marca a sua rede local nem a internet
  inteira como suspeita. Só `https://` (http só em loopback, `file://` local), com teto
  de tamanho/tempo e sem credencial embutida na URL.
- `orcs reputation status|update|check IP` mostra o estado, renova o cache e consulta um
  IP. Qualidade da lista é responsabilidade de quem escolheu a fonte: o ORCS não avalia
  nem endossa feed nenhum.

**`orcs update-check`** é o outro lado da mesma moeda: comando manual que consulta a API
pública de releases do GitHub e só **informa** se há versão nova, com o link. Não baixa
nem executa nada, e nada roda sozinho no agente. Auto-atualização do software de verdade
continua **não implementada de propósito** — sem chave de assinatura de release nem
assinatura de código, um atualizador automático seria um canal de execução remota. O
desenho seguro completo e os pré-requisitos estão em
[docs/auto-atualizacao.md](docs/auto-atualizacao.md).

## Limitações (leia antes de confiar)

- **Não substitui backup.** O monitor consulta as pastas a cada ciclo do agente: parte dos
  arquivos já foi criptografada quando ele detecta. Na demonstração (ciclo de 1 s, 80 arquivos),
  8 foram afetados antes da suspensão. Ciclos menores e arquivos-isca reduzem isso, mas não zeram.
- A atribuição do culpado precisa enxergar o processo: sem privilégios, processos de outros
  usuários ficam invisíveis. Ransomware que injeta código em processos legítimos pode apontar o
  processo errado ou nenhum.
- Windows: isolamento validado em runner real do GitHub Actions, não em máquina física de
  usuário comum. macOS: nunca executado em máquina real, só modo simulado. Teste com
  `--dry-run` e com prazo curto antes de ligar `--auto-isolate`.
- Isolar bloqueia também DNS e atualizações; só o que estiver em `--allow` passa.
- **Quem já é root/administrador vence tudo isto.** Pode parar o serviço, trocar a chave de
  confiança e assinar o que quiser. A proteção vale contra processos *sem* privilégio, corrupção
  acidental e adulteração casual; contra root, o que sobra é o rastro na auditoria (e só se a
  âncora estiver guardada fora do computador).
- A primeira linha de código executada é verificada por... nada além das permissões do sistema de
  arquivos: o manifesto é conferido por código que também está em disco. Por isso a árvore
  instalada tem de ser do root e não gravável.
- Um modelo antigo, mas válido, pode ser reposto no lugar de um novo (ataque de *downgrade*): a
  assinatura prova autenticidade, não atualidade.
- Reverificação periódica (padrão 30 s): há uma janela entre alterar um arquivo e o supervisor
  perceber. Na política `stop`, adulterar o código também *desliga* o agente: é o preço de nunca
  executar código suspeito.
- Treinado só no seu próprio "normal"; não vem com dados de ataques reais.
- O `orcs phishing` é heurística local sob demanda: sem feed externo, erra nos dois
  sentidos e não vigia caixa de entrada nem navegador. Não substitui filtro de e-mail.
- O feed de reputação (se você ligar) é dado de terceiro: pode estar errado ou
  envenenado. Por isso ele é sinal fraco corroborável, nunca decisão sozinha — mas um
  alerta dele, sozinho, também não prova nada sobre aquele IP.

## Diagnóstico, notificações e manutenção

- `python -m orcs doctor` — confere Python, dependências, privilégios, firewall, pasta de
  dados (permissões), chaves, integridade do código, modelo assinado, auditoria, aprendizado e se
  o agente está vivo. Só lê; cada problema vem com "como resolver". Sai com código 1 se algo falhar.
- `python -m orcs selftest [--firewall]` — prova que a proteção funciona *nesta* máquina:
  um processo real com conexão é visto, um shell com conexão é detectado, o monitor de ransomware
  reage a um arquivo-isca, a contenção decide bloquear o IP, modelo adulterado é recusado e o painel
  exige token. Com `--firewall`, bloqueia e desbloqueia de verdade um IP de documentação (precisa de root).
- Notificações na área de trabalho para alertas críticos e rede cortada (limite de 1 por 30 s por
  assunto e 12 por hora; o excedente vira um aviso de resumo). `notify-test` testa; `run --no-notify` desliga.
- Coleta de conexões em lote (≈14x mais rápida) com atribuição correta de sockets herdados.
- Retenção automática: o banco é podado diariamente (90 dias / limites de tamanho; alertas já
  rotulados só saem pelo limite de tamanho).
- Instalação: `pip install .` cria o comando `orcs`; `orcs --version`.

## O que ainda falta (honestamente)

- Windows: há validação automatizada do instalador num Windows real do GitHub Actions ([docs/validacao-windows.md](docs/validacao-windows.md)), mas ela não substitui o teste numa máquina física/VM de usuário comum. macOS: isolamento e bloqueio nunca rodaram em máquina real.
- Sem base de ataques reais para treino/validação e sem teste de intrusão independente.
- Sem assinatura de código, instalador gráfico nem auto-atualização do próprio software
  (só `update-check` manual; desenho seguro em [docs/auto-atualizacao.md](docs/auto-atualizacao.md)).
- Tráfego cifrado que imita tráfego normal é invisível; root vence tudo.

## Testes

```
python tests/run_all.py            # tudo (funciona sem pytest; ~2 min)
python tests/run_all.py ransom     # só o que casar com o filtro
```

Inclui um ransomware simulado de verdade (processo que sobrescreve e renomeia arquivos de uma
pasta temporária) e um cenário real de isolamento dentro de `unshare --net`, onde as regras de
firewall são aplicadas e somem junto com o namespace. Esse teste é pulado se não houver root,
`unshare` ou `nft`/`iptables`. Os testes do supervisor usam processos de verdade: matar, travar,
congelar (SIGSTOP), adulterar o código em execução e envenenar o `PYTHONPATH`.

## Autor

Antonio Carlos de Brito Junior — Guaratinguetá, SP
LinkedIn: https://www.linkedin.com/in/antonio-carlos-80433b255

## Licença

MIT — veja o arquivo [LICENSE](LICENSE).
