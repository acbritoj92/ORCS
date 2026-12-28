# Como contribuir

Obrigado pelo interesse. O ORION CYBER SECURITY (ORCS) é um projeto pessoal e experimental, mantido por uma pessoa
estudante, com poucas horas por semana. Contribuição boa aqui é a que vem com teste e com
honestidade sobre limites — o projeto inteiro é construído em cima disso.

## Antes de abrir uma issue

- Leia as [Limitações](README.md#limitações-leia-antes-de-confiar) e o
  [ROADMAP](ROADMAP.md): muita coisa que parece bug já está documentada como limite conhecido
  (Windows/macOS sem validação real, feed de reputação só opt-in e sinal fraco, root vence tudo etc.).
- Rode `python -m orcs doctor` e `python -m orcs selftest` e cole a saída na issue, se for
  um problema de funcionamento. Eles só leem; não mudam nada na máquina.
- **Nunca cole** token do painel, chave privada, âncora de auditoria nem linha de comando com
  senha/token numa issue pública. Troque nomes de usuário e caminhos pessoais por exemplos.

## Vulnerabilidade de segurança

Se você achou um jeito de contornar a detecção, adulterar modelo/código sem ser percebido ou
usar o próprio ORCS contra o dono, **não abra issue pública com os detalhes**. Fale primeiro
com o autor pelo LinkedIn que está no [README](README.md#autor), para a correção sair antes
da divulgação. (Ainda não há e-mail dedicado nem página de política de segurança — está no
roadmap.)

## Rodando os testes

```
pip install -r requirements.txt
python tests/run_all.py            # tudo (funciona sem pytest; ~2 min)
python tests/run_all.py ransom     # só o que casar com o filtro
```

Com pytest também funciona: `python -m pytest tests -q`.

Parte da suíte usa processos de verdade (um ransomware simulado numa pasta temporária, um
shell com conexão, o supervisor matando/congelando o agente) e um cenário real de isolamento
dentro de `unshare --net`, que é pulado se não houver root, `unshare` ou `nft`/`iptables`.
Nenhum teste criptografa arquivo real nem mexe no firewall da máquina fora de namespace
descartável.

## Mudanças de código

- **Teste junto.** Correção de bug sem teste de regressão provavelmente volta. Se o teste
  falhava antes da correção, melhor ainda — diga isso na descrição.
- **Nada de promessa nova sem prova.** Não anuncie detecção que o código não faz, não
  transforme "só testado em modo simulado" em "funciona no Windows", e mantenha as limitações
  documentadas quando a sua mudança tiver alguma.
- **Resposta automática é área sensível.** Qualquer mudança que suspenda processo, bloqueie
  IP ou isole rede precisa pensar no falso positivo primeiro: quem é o inocente que isso
  pega? Corroboração, prazo e reversibilidade não são opcionais.
- **Sem dependência nova sem motivo forte.** O agente roda com privilégio; cada pacote a mais
  é superfície de ataque. Python ≥ 3.10, biblioteca padrão sempre que der.
- Mudanças pequenas e focadas são revisadas mais rápido que reescritas. Para algo grande,
  abra uma issue de proposta antes de escrever o código.

## O que ajuda muito, mesmo sem código

- Relato de falso positivo real (qual programa, o que ele estava fazendo, qual regra
  disparou) — vira caso permanente no corpus de testes.
- Teste do instalador em Windows real ou VM limpa, com o passo a passo do que aconteceu
  (inclusive o aviso do SmartScreen). Hoje essa é a plataforma menos validada.
- Revisão do texto do README: se uma frase promete mais do que o código faz, isso é um bug.
