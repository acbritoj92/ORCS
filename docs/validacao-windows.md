# Validação do instalador do ORION CYBER SECURITY (ORCS) no Windows

O isolamento de rede no Windows nasceu só com comandos gerados e testados em
modo simulado. Esta validação roda o instalador publicado num **Windows real**:
o runner `windows-latest` do GitHub Actions (máquina virtual efêmera da
Microsoft, com administrador), via workflow
[`.github/workflows/validate-windows.yml`](../.github/workflows/validate-windows.yml)
e script [`installer/validacao-windows.ps1`](../installer/validacao-windows.ps1).

## Como rodar

- **GitHub:** aba Actions → "Validar instalador no Windows" → Run workflow →
  informe a tag da release (ex.: `v0.9.0`). Também roda sozinho em push de tag
  `v*` (aguarda a release do build ficar pronta).
- **Local:** PowerShell como administrador:
  `powershell -ExecutionPolicy Bypass -File installer\validacao-windows.ps1 -InstallerPath .\ORCS-Setup.exe`
  (o `SHA256SUMS.txt` ao lado do instalador é conferido automaticamente).

## O que o script faz

Cada passo imprime `PASS`/`FAIL` e grava em `validacao-windows.log` (publicado
como artifact do workflow):

1. Confere o SHA256 do instalador.
2. Instala silencioso (`/VERYSILENT`) e confere Python embutido + launcher.
3. Confere a tarefa agendada `ORCS` e `--version`.
4. Roda `doctor` e `selftest --firewall`.
5. Bloqueia o IP de documentação `192.0.2.250`, confere a regra
   `ORCS_BLOCK_OUT_0`, desbloqueia e confere que sumiu.
6. Isola a rede por prazo curto: confere regras `ORCS_ISOLATION_BLOCK_*`,
   política `blockoutbound` e que a saída para `1.1.1.1:443` realmente fecha;
   restaura manualmente e confere a limpeza.
7. Isola com prazo de 30 s e espera a restauração automática (failsafe).
8. Desinstala silencioso e confere: tarefa removida, nenhuma regra `ORCS_*`
   sobrando e política do firewall de volta ao estado inicial.

O bloco `finally` sempre tenta `restore-network`, `unblock` e desinstalar, e
apaga regras nossas remanescentes: o script nunca termina deixando a rede
isolada.

> **Aviso:** os passos 6 e 7 cortam a rede por segundos. No runner do GitHub
> isso pausa o heartbeat do agente durante o isolamento; ele reconecta após a
> restauração. Numa máquina em uso, avise antes.

## O que o runner prova — e o que não prova

**Prova:** o instalador publicado instala e desinstala limpo num Windows real
atualizado; a tarefa agendada sobe; `doctor`/`selftest` executam com o Python
embutido; bloqueio de IP e isolamento aplicam regras de verdade no firewall do
Windows, cortam a saída e restauram (manual e pelo failsafe); a desinstalação
não deixa regra nem política alterada.

**Não prova:**

- **SmartScreen/UAC interativo:** instalação silenciosa como admin não mostra
  os avisos que um usuário comum vê ao baixar e clicar no instalador sem
  assinatura de código.
- **Usuário comum:** o runner roda como administrador; permissões de pastas
  vigiadas (Documentos/Área de trabalho de outro usuário), notificação na área
  de trabalho e comportamento em conta padrão não são exercitados.
- **Rede doméstica real:** sem roteador, Wi-Fi, VPN, antivírus de terceiro ou
  regras de firewall pré-existentes de programas comuns disputando com as
  nossas (o isolamento agora bloqueia explicitamente o complemento da
  allowlist, mas só uma máquina real "suja" prova a convivência).
- **Longo prazo:** reboot, atualização do Windows, suspensão/hibernação e dias
  de aprendizado do modelo ficam fora de uma VM efêmera de minutos.
- **macOS:** continua sem validação em máquina real (issue própria).

Por isso a issue de validação no Windows **não fecha** só com o runner verde:
ele é a primeira metade. A segunda é o roteiro manual abaixo.

## Roteiro manual de 15 minutos (Windows físico ou VM sua)

1. Baixe o instalador da release e o `SHA256SUMS.txt`; confira o hash
   (`Get-FileHash .\ORCS-Setup.exe`). Anote o que o SmartScreen mostra.
2. Instale clicando normalmente (não silencioso). Confira a tarefa `ORCS` no
   Agendador de Tarefas e os alertas do modo observação por alguns minutos de
   uso normal (navegador, Discord/Teams se tiver).
3. Abra o PowerShell como administrador na pasta de instalação e rode
   `python\python.exe -I code\launcher.py doctor` e `... selftest --firewall`.
4. Teste o bloqueio: `... block 192.0.2.250 --timeout 120`, confira a regra
   `ORCS_BLOCK_OUT_0` no Firewall do Windows, depois `... unblock`.
5. Teste o isolamento curto: `... isolate --timeout 60 --yes`; confirme que
   navegar falha, que o loopback continua e que em ~60 s a rede volta sozinha.
   Se algo der errado, `... restore-network` devolve na hora.
6. Reinicie a máquina e confirme que a tarefa `ORCS` voltou e nenhum
   isolamento ficou pendurado.
7. Desinstale por Configurações → Aplicativos e confira: sem tarefa `ORCS`,
   sem regras `ORCS_*` no firewall e política de saída como antes.
8. Registre o resultado (versão do Windows, prints dos avisos, tempos) na
   issue de validação.
