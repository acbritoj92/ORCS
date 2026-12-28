# Roadmap

Para onde o ORION CYBER SECURITY (ORCS) vai, na ordem em que faz sentido para um projeto experimental mantido por
uma pessoa. Sem datas prometidas: item sai da lista quando estiver testado, não quando o
calendário mandar. O ponto de partida honesto é a seção
[Limitações](README.md#limitações-leia-antes-de-confiar) do README — este roadmap é, em
grande parte, ela virando trabalho.

## Agora — provar que funciona fora da máquina do autor

- [ ] Validar o instalador em Windows real (ou VM limpa): instalar, modo observação,
      painel, desinstalar e conferir que regras de firewall e tarefa agendada somem.
      Documentar o resultado como ele for, inclusive o aviso do SmartScreen por falta de
      assinatura de código.
- [ ] Release versionada com instalador anexado, hash SHA-256 publicado e notas honestas
      (modo observação, Windows em validação) — em vez de build de teste como download.
- [ ] Validar isolamento e bloqueio de IP no Windows com regra `allow` pré-existente, e
      redesenhar a restauração sem reimportar o backup inteiro do firewall. Enquanto isso
      não acontecer, Windows continua documentado como não validado.
- [ ] macOS: isolamento/bloqueio via âncora própria do `pf` em vez de mexer no ruleset
      inteiro, testado numa máquina real.

## Em seguida — confiança e medição

- [ ] Medir o custo do ciclo de monitoramento numa máquina comum (duração de cada etapa,
      falsos positivos por dia) e aliviar o polling onde ele pesar: hoje ninguém sabe quanto
      o agente custa na máquina de quem usa.
- [ ] Corpus maior de falsos positivos reais (backup, sincronização, IDE, `git checkout`,
      torrent, ferramentas de administração) como testes negativos permanentes.
- [x] Rotação do log de auditoria com teto de tamanho/idade e retenção, sem quebrar a
      cadeia de verificação (v0.11.0): segmentos encadeados por marcador HMAC, `audit
      verify` valida todos os retidos e a poda registra a âncora do trecho removido.
- [ ] Política de segurança pública (canal privado para vulnerabilidade) e dependências
      travadas com hash; ações do CI pinadas por SHA.
- [ ] Assinatura de código do instalador, quando houver usuários reais que justifiquem o
      custo do certificado. Até lá, hash publicado e aviso claro.

## Depois — detecção e arquitetura

- [x] Feed de reputação de IPs **opt-in** (v0.11.0): desligado por padrão, URL definida
      pelo dono (sem feed embutido), cache local com TTL, falha sem sinal novo e sinal
      fraco que nunca decide contenção sozinho. O agente não depende de nuvem: sem
      configuração, nenhuma requisição é feita.
- [ ] Base de ataques reais para validar detecção e, um dia, teste de intrusão independente.
      Hoje o modelo aprende só o "normal" da máquina e o recall não é medido — isso está
      declarado no README e continua verdade até este item sair.
- [ ] Separar privilégio: supervisor com as chaves, agente sem privilégio pedindo ações a um
      ajudante com interface estreita. Hoje comprometer o agente compromete as chaves dele.
- [ ] Monitor de ransomware orientado a eventos do sistema de arquivos (com o polling atual
      como reserva), para detectar antes de mais arquivos serem afetados. Mesmo assim:
      **não substitui backup**, e isso não muda.
- [ ] Auto-atualização do próprio software, assinada e com volta atrás — hoje só o modelo se
      atualiza. Desenho seguro e pré-requisitos (chave de release offline, assinatura de
      código, manifesto assinado, rollback) em [docs/auto-atualizacao.md](docs/auto-atualizacao.md);
      enquanto eles não existirem, só o `orcs update-check` manual (informa, não baixa nada).
- [x] Análise local de URL/e-mail suspeito sob demanda (`orcs phishing`, v0.10.0):
      heurísticas explicáveis, sem rede e sem feed externo. Não é proteção em tempo real
      de caixa de entrada/navegador, e o ORCS continua sem se anunciar como anti-phishing
      no sentido clássico.

## Fora de escopo (por decisão, não por esquecimento)

- Virar antivírus comercial ou prometer proteção total: sem base de assinaturas, sem feed de
  reputação e sem teste independente, essa promessa seria falsa.
- App mobile ou reescrita em outra linguagem: dispersa o pouco tempo de manutenção.
- Coletar telemetria dos usuários: o agente é local por desenho.
