# Migração: dados sensíveis em tabela privada

Este script (`migracao_privado.sql`) tira da tabela pública `jim_sync` (que qualquer visitante lê
com a chave pública do app) estes dados e os guarda em `jim_privado`, que não tem NENHUMA
permissão pública:

- hash/sal da senha de administrador e a configuração da verificação em duas etapas (2FA)
- hash/sal/cópia cifrada dos códigos de acesso das Equipes
- alergias e restrições alimentares dos inscritos
- pedidos de privacidade (LGPD) e o registro de operações

O login de admin e de Equipe passa a ser conferido **no servidor** (funções `admin_login`,
`equipe_login`, ...). A senha atual continua valendo (o servidor reaproveita o hash que já existia).

## Como aplicar

1. Painel do Supabase → **SQL Editor** → **New query**.
2. Cole o conteúdo inteiro de `migracao_privado.sql` e clique em **Run**.
3. A última linha do resultado deve mostrar `0 | 0 | N` (nada sensível público; N linhas no privado).
4. Avise para publicar o app novo (ou faça o merge da branch no `main`).

É seguro rodar o script mais de uma vez.

## Operação

- **Limite de tentativas:** 30 erros de senha de admin em 10 min bloqueiam novas tentativas
  (150 para códigos de Equipe). Para liberar na hora: `delete from jim_tentativas;`
- **Sessões:** duram 12 h. Para derrubar todas: `delete from jim_sessoes;`
- **Esqueceu a senha de admin?** Gere um novo hash no console do navegador do app
  (`gerarHashSegredo('nova senha')` devolve `{hash, salt, algo, iter}`) e rode:
  `update jim_privado set dados = '{"hash":"...","salt":"...","algo":"pbkdf2","iter":600000}', atualizado_em = clock_timestamp() where id = 'config:adminAuth';`
- Escritas gerais (placar, equipes, inscritos) continuam abertas à chave pública, como antes —
  só os dados sensíveis acima foram protegidos.

---

# Vários campeonatos (migracao_campeonatos.sql)

Rode DEPOIS de `migracao_privado.sql`. Tudo o que existe hoje vira o campeonato `jim2026`
(o endereço atual do app continua abrindo ele). Cada campeonato tem senha de admin, 2FA e
códigos de Equipe próprios; o app escolhe o campeonato pelo endereço (`?c=copa-mirim`).

**Superadministrador:** começa com a MESMA senha atual de admin. Em **🏆 Campeonatos →
Superadministrador** você cria/clona/arquiva campeonatos, abre qualquer um como admin e
redefine a senha de admin de um campeonato. Troque a senha do superadmin logo no primeiro uso
(mín. 12 caracteres). O superadmin ainda não tem 2FA pelo app: use senha longa.

**Ordem:** rode o SQL → eu publico o app → só então crie campeonatos novos. Abas antigas do app
continuam funcionando no `jim2026` até recarregar.

**Limites:** placar/equipes/inscritos continuam graváveis com a chave pública (como antes); o
isolamento entre campeonatos vale para os dados privados e para o login. Arquivar um campeonato
bloqueia só a gravação de dados privados.

**Liberar bloqueio de tentativas:** `delete from jim_tentativas;`
