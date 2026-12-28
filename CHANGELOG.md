# Changelog

Mudanças relevantes do ORION CYBER SECURITY (ORCS), da mais recente para a mais antiga.
O formato segue, de forma simplificada, o [Keep a Changelog](https://keepachangelog.com/pt-BR/);
as versões seguem [SemVer](https://semver.org/lang/pt-BR/) na medida do possível para um
projeto experimental.

## [Não lançado]

### Alterado

- Nome oficial do projeto: **ORION CYBER SECURITY**, sigla **ORCS** (repositório,
  comando e caminhos continuam `ORCS`/`orcs`, sem quebrar links).

## [0.11.0] - 2026-12-28

### Adicionado

- **Rotação do log de auditoria** sem quebrar a cadeia HMAC: o segmento ativo
  (`audit.log`) rotaciona por tamanho (padrão 5 MB) ou idade (90 dias) para
  `audit.log.1`, `.2`..., com retenção com teto (5 segmentos / 365 dias, ≈30 MB).
  Numeração e cadeia não reiniciam: o segmento novo abre com marcador
  `audit_segment_start` encadeado no MAC anterior, registrando motivo e a âncora
  de cada trecho podado pela retenção. `audit verify` valida todos os segmentos
  retidos como uma cadeia só (adulterar ou apagar um rotacionado é detectado) e
  `orcs audit rotate` rotaciona na hora. Configuração por `ORCS_AUDIT_MAX_BYTES`,
  `ORCS_AUDIT_MAX_AGE_DAYS`, `ORCS_AUDIT_KEEP_SEGMENTS` e
  `ORCS_AUDIT_RETENTION_DAYS` (0 desliga cada critério). Limite honesto: conteúdo
  podado não volta e âncora externa anterior à poda não confere mais — o `verify`
  aponta isso em vez de fingir que conferiu. A trava de escrita saiu do arquivo do
  log para um `audit.lock` próprio, para a renomeação da rotação não abrir corrida
  entre escritores.
- **Feed de reputação de IPs opt-in, desligado por padrão**: sem feed embutido nem
  URL padrão — só baixa se o dono configurar `run --reputation-feed URL` ou
  `ORCS_REPUTATION_FEED_URL` (https; http só em loopback; `file://` local). Cache
  local com TTL (padrão 24 h), formato texto um IP/CIDR por linha. IP do feed gera
  sinal fraco (gravidade 3): alerta e soma 30 pontos na contenção, abaixo de
  qualquer limiar sozinho — nunca bloqueia/isola só pelo feed, e nem conta como
  corroboração para suspensão automática; só com outra regra a contenção existente
  pode agir. Falha de rede/feed quebrado/cache vencido = nenhum sinal novo, só log
  (lista velha é descartada). Entradas privadas/loopback/reservadas e redes largas
  demais são descartadas na leitura (feed envenenado não marca a rede local).
  Comandos `orcs reputation status|update|check IP`. Qualidade da lista é de quem
  escolheu a fonte; o ORCS não endossa feed nenhum.
- **`orcs update-check`**: comando manual que consulta a API pública de releases do
  GitHub e só informa se há versão nova, com o link. Não baixa nem executa nada e
  nada roda sozinho no agente. Auto-atualização do software continua **não
  implementada de propósito** (sem chave de assinatura de release nem assinatura de
  código, seria um canal de execução remota); o desenho seguro completo e os
  pré-requisitos estão em `docs/auto-atualizacao.md`.

## [0.10.0] - 2026-12-28

### Adicionado

- **Análise local de URL/e-mail suspeito** (`orcs phishing URL`, `--eml arquivo.eml`,
  `--texto` pela entrada padrão): heurísticas explicáveis em pt-BR, cada sinal com
  pontos e descrição, veredito provável legítimo/suspeito/provavelmente phishing e
  códigos de saída 0/1/2 para scripts. **Nenhuma requisição de rede**: sem feed externo,
  o link nunca é acessado e anexo nunca é executado nem extraído.
  - URL: punycode/homógrafo (alfabetos misturados), typosquatting de marcas conhecidas
    (bancos/serviços BR e globais, distância de edição com transposição), marca
    disfarçada (leet/homógrafo), marca em domínio alheio ou só no subdomínio, IP
    (inclusive ofuscado) no lugar de domínio, `@` na URL, encurtadores, TLD
    barato/grátis, subdomínios/hífens/dígitos excessivos, URL muito longa, esquema
    não-HTTPS e porta estranha. Domínios oficiais das marcas e provedores grandes
    conhecidos não disparam sinal de imitação.
  - E-mail (`.eml` ou texto colado): remetente que se apresenta como marca mas vem de
    outro domínio, domínio do remetente analisado, `Reply-To`/`Return-Path`
    divergentes, SPF/DKIM/DMARC com falha no `Authentication-Results`, texto do link
    divergindo do destino, urgência/ameaça, pedido de senha/código/dados bancários e
    anexo executável, com macro, compactado ou dupla extensão.
  - `--json` para saída estruturada e `--registrar` para gravar suspeito/phishing como
    alerta no banco (sem features, nunca entra no treino; só host/veredito/sinais, sem
    texto do e-mail nem URL inteira). A contenção existente não muda.
  - Limite honesto: heurística local pode errar nos dois sentidos; não substitui filtro
    de e-mail/antivírus e não vigia caixa de entrada nem navegador em tempo real.

## [0.9.1] - 2026-12-28

Correções a partir da **primeira validação em Windows real** (runner do GitHub Actions,
instalador da v0.9.0): 8 passos passaram — administrador, SHA256 do instalador, instalação
silenciosa, tarefa agendada rodando, `doctor`, `selftest --firewall`, bloquear/desbloquear
IP e desinstalação limpa. Dois falharam, e são os dois itens abaixo.

### Corrigido

- **Isolamento repetido no Windows:** o `netsh advfirewall export` não sobrescreve arquivo
  existente, e o `fw_backup.wfw` do isolamento anterior sobrava no disco — o segundo
  isolamento morria no export. Agora o export vai para um arquivo temporário único e é
  renomeado atomicamente por cima do backup antigo; o restore apaga o backup depois de
  importar (e mantém se o import falhar, para nova tentativa); backup órfão sem isolamento
  ativo é descartado na reconciliação.
- **Regra de bloqueio explícita no isolamento Windows** (`ORCS_ISOLATION_BLOCK_*`): o
  `blockoutbound` sozinho é só a ação padrão e uma regra allow pré-existente furava o
  isolamento. A correção já estava no código depois da v0.9.0; esta versão é a primeira
  release que a leva no instalador, e o script de validação confere a regra pelo nome.

## [0.9.0] - 2026-12-28

Rodada de endurecimento depois de uma revisão técnica completa do código. O foco não foi
detecção nova: foi fechar frestas de falso positivo, de estado e de aprendizado, e deixar o
projeto apresentável para quem chega de fora. Windows e macOS continuam **sem validação em
máquina real** — nada aqui muda isso.

### Contenção sem fogo amigo

- Um achado crítico isolado (ex.: um `socat` legítimo segurando um socket) não suspende mais
  o processo sozinho: alerta e, na resposta graduada, bloqueia o IP envolvido. Suspender
  exige corroboração — uma segunda regra distinta sobre o mesmo processo, ou a regra forte
  persistindo em ciclos de observação distintos.
- Sinais de programas diferentes falando com o mesmo IP (CDN/proxy) podem bloquear aquele IP,
  mas nunca suspendem quem só entrou no grupo pelo IP, e a soma entre processos distintos não
  isola a rede inteira sozinha.
- Listener suspeito isolado (um `nc -l` de teste) só alerta; não corta mais a rede inteira.

### Estado × firewall

- Lock entre agente e linha de comando, escrita atômica do estado e reconciliação na subida:
  regra de firewall do ORCS sem estado correspondente é removida e auditada, em vez de o
  agente acreditar numa coisa e o firewall fazer outra.
- Bloqueio de IP ganhou failsafe próprio, como o isolamento já tinha.
- Desinstalar restaura o firewall antes de apagar qualquer coisa (`--purge` incluído).
- Loop do agente blindado: uma etapa que falha não derruba mais o monitoramento inteiro, e o
  atualizador de modelo não repete a tentativa cara a cada ciclo depois de uma falha.

### Aprendizado e identidade

- A memória de alertas já vistos expira (antes crescia sem limite e um PID reaproveitado
  gerava falso negativo permanente); ameaça persistente volta a disparar contenção após o
  resfriamento, sem gravar alerta duplicado.
- `learn` não aprende mais com processo que dispararia regra grave durante o aprendizado.
- Atualização de modelo com divisão temporal (sem vazamento entre treino e teste), ativação
  do modelo exatamente como validado, teto de deriva acumulado e **quarentena de 24 h**
  (shadow) antes de um modelo novo entrar.
- Vereditos validados na fronteira: repetir o mesmo veredito não injeta linhas duplicadas no
  baseline.
- Lista de permissão por identidade, não só por nome: `allow path:/caminho/exato` e
  `allow sha256:<hash>`; renomear um programa para um nome permitido não basta mais para
  passar despercebido. O nome sozinho continua aceito, documentado como fraco.
- Schema de features versionado (v2): baseline e modelo antigos são recusados em vez de
  pontuar errado em silêncio — após atualizar, rode `learn` de novo.
- Regras com corpus permanente de falsos positivos/negativos nos testes (app legítimo em
  pasta de usuário não alerta; impostor com o mesmo nome fora da pasta esperada alerta;
  PowerShell codificado em qualquer abreviação e minerador em `stratum+ssl` não escapam) e
  redação de segredos da linha de comando antes de gravar no banco.

### Monitor de ransomware

- Janela longa (10 min) além da curta: criptografar poucos arquivos por vez
  (*low-and-slow*) também acumula evidência.
- Entropia amostrada no início, meio e fim do arquivo: cabeçalho preservado não esconde mais
  o corpo cifrado.
- Arquivos-isca com nomes aleatórios por instalação, conteúdo Office válido e hash conferido
  na subida — isca adulterada com o agente desligado vira alerta crítico, sem re-baseline
  silencioso.

### Diagnóstico, manutenção e distribuição

- `python -m orcs doctor`: confere Python, dependências, privilégios, firewall, permissões,
  chaves, integridade, modelo, auditoria e se o agente está vivo — só lê, e cada problema
  vem com "como resolver".
- `python -m orcs selftest [--firewall]`: prova nesta máquina que a proteção funciona
  (processo com conexão é visto, shell com conexão é detectado, isca dispara o monitor,
  contenção decide, modelo adulterado é recusado, painel exige token).
- Notificações na área de trabalho para alertas críticos e rede cortada, com limite de taxa
  para não virar spam.
- Coleta de conexões em lote (bem mais rápida) e retenção automática do banco
  (90 dias / limites de tamanho, sem perder o que ensina o modelo).
- Referências quebradas do instalador Windows corrigidas, com teste que garante que todo
  arquivo citado pelo instalador existe no repositório.
- CI de testes a cada push/pull request, este changelog, guia de contribuição, roadmap
  público e templates de issue.
- Performance medida: métricas de duração por etapa do ciclo em `status`/`doctor`, caches
  no coletor e na IA, varredura de ransomware com backoff adaptativo (canário conferido em
  todo poll) e SQLite em WAL com commits em lote.
- CLI com exit codes corretos em falha, `--home` consistente em todos os comandos,
  `orcs canary-reset` para restaurar iscas apagadas/alteradas, token do failsafe fora do
  argv (vai por stdin) e notificação Windows via toast com fallback.
- Dependências com faixas de versão seguras; release do instalador só em tag `vX.Y.Z`,
  com hash SHA256 publicado (sem mais "versão de teste" como latest).

## [0.8.0] — primeira versão pública

- Detecção comportamental com IsolationForest treinado no "normal" da própria máquina
  (sem dados de ataques reais; anomalia só alerta, nunca suspende sozinha).
- Monitor de ransomware com cinco sinais combinados: arquivos-isca, mudança em massa,
  entropia, renomeação típica e bilhete de resgate.
- Defesa de rede por comportamento (shell com conexão, serviço oculto escutando, executável
  apagado com rede, varredura de portas/hosts, beacon) com política de contenção por
  evidência e resposta graduada: bloquear o IP antes de isolar a rede inteira.
- Isolamento de rede com prazo sempre, restauração automática por duas vias (loop do agente
  e processo failsafe separado) e estruturas próprias de firewall, para desfazer só o que o
  ORCS criou. Testado de verdade no Linux; Windows/macOS só com comandos gerados em modo
  simulado.
- Suspensão reversível de processo suspeito com `--auto-respond`; por padrão, modo
  observação (só alerta).
- Proteção do próprio agente: modelos assinados com Ed25519 (nenhum byte chega ao `pickle`
  antes da verificação), manifesto de integridade do código, supervisor que reinicia o
  agente e detecta congelamento (SIGSTOP) e auditoria em cadeia HMAC.
- Painel local somente leitura (`127.0.0.1`, token por execução), que nunca diz "tudo certo"
  por falta de dados.
- Instalador Windows (Inno Setup + Python embutido) subindo em modo observação — ainda não
  validado em máquina Windows real e sem assinatura de código.
- Licença MIT.
