# Auto-atualização do ORION CYBER SECURITY (ORCS) — desenho seguro (e por que ainda não existe)

**Estado atual (v0.11.0): não há auto-atualização.** O ORCS nunca baixa nem executa
código novo sozinho. O que existe é `orcs update-check`: comando manual que consulta
a API pública de releases do GitHub, diz se há versão nova e mostra o link — baixar,
conferir o hash SHA-256 publicado e instalar continua sendo ato do dono.

Isso é decisão, não esquecimento. Um atualizador automático de um agente de segurança
que roda com privilégio é, ele mesmo, o alvo mais valioso do sistema: quem comprometer
o canal de atualização executa código em todas as máquinas com ORCS, com os privilégios
do serviço. Implementar download-e-executa sem a infraestrutura abaixo seria trocar
um inconveniente (atualizar na mão) por um risco estrutural.

## O que falta hoje (pré-requisitos)

1. **Chave de assinatura de release** dedicada (Ed25519), gerada e guardada **fora**
   do repositório e do CI — idealmente offline. Hoje o projeto não tem essa chave;
   a chave local de cada instalação (`orcs keys`) assina modelo/manifesto daquela
   máquina, não releases do autor.
2. **Assinatura de código do instalador Windows** (certificado Authenticode), para o
   SmartScreen e para o sistema operacional também verificarem o binário. Sem isso,
   mesmo um download íntegro chega "de editor desconhecido".
3. **Processo de release reproduzível e assinado**: build a partir de tag, artefatos
   com hash, manifesto de release assinado com a chave do item 1, publicado junto.

## Desenho quando os pré-requisitos existirem

### Confiança

- A chave **pública** de release vai embutida no código (pinada), com uma segunda
  chave de reserva também pinada para rotação se a principal vazar — modelo TUF
  simplificado: manifesto de release assinado, com prazo de validade curto
  (ex.: 30 dias) para um manifesto velho capturado não valer para sempre.
- O manifesto lista: versão, hash SHA-256 de cada artefato, tamanho, URL de download
  e versão mínima a partir da qual a atualização é permitida. **Anti-downgrade:**
  versão menor ou igual à instalada nunca é aplicada automaticamente (voltar atrás é
  ato manual do dono, com aviso).
- Transporte é só `https://` para o canal oficial; mesmo assim, quem decide é a
  assinatura, não o TLS: download de espelho/CDN comprometido falha na verificação
  do hash e da assinatura e é descartado sem executar nada.

### Aplicação

- Download para pasta temporária dentro do diretório de estado (permissões fechadas),
  verificação de tamanho, hash e assinatura **antes** de qualquer execução — nenhum
  byte baixado roda, nem como "instalador silencioso", antes de conferir.
- Instalação em diretório novo ao lado do atual (`versions/0.12.0/`), nunca por cima
  do código em execução; o manifesto de integridade (`orcs integrity`) da versão nova
  é verificado com a chave de release antes da troca.
- Troca atômica do ponteiro de versão + reinício pelo supervisor. A versão anterior
  fica intacta no disco.

### Volta atrás (rollback)

- Se a versão nova não subir, não der heartbeat ou falhar no `selftest` básico dentro
  de uma janela curta, o supervisor volta o ponteiro para a versão anterior e registra
  tudo na auditoria — sem depender de rede.
- Rollback manual continua existindo (`orcs rollback` é do **modelo**; o de software
  seria comando próprio e explícito).
- Estado (banco, chaves, auditoria) nunca é migrado de forma irreversível numa
  atualização automática: migração com volta, ou a atualização espera o dono.

### Consentimento e transparência

- **Opt-in explícito** (`--auto-update` na instalação do serviço ou configuração
  equivalente), desligado por padrão. Verificar se há versão (`update-check`) e
  aplicar são consentimentos separados.
- Toda etapa (verificou, baixou, conferiu assinatura, trocou, voltou atrás) entra no
  log de auditoria encadeado, e o painel mostra a versão e a última verificação.
- Janela de manutenção configurável e limite de frequência: nada de reiniciar o
  agente de segurança no meio do expediente sem o dono ter escolhido isso.

### O que este desenho NÃO resolve

- Chave de release roubada: a reserva pinada permite revogar, mas quem já baixou a
  release maliciosa assinada precisa de intervenção manual — por isso a chave vive
  offline e o manifesto tem validade curta.
- Máquina já comprometida com root/SYSTEM: nenhum atualizador salva; o ORCS declara
  isso nas limitações do README e continua verdade.

## Ordem de implementação sugerida

1. Chave de release + manifesto assinado nas releases (ainda com instalação manual —
   o `update-check` passa a poder mostrar "assinatura confere").
2. `orcs update --check-only/--apply` manual, com verificação completa e rollback.
3. Só então, opt-in automático com as salvaguardas acima, validado em Windows real
   (instalador assinado) e Linux.
