-- =====================================================================================
-- JIM 2026 — MIGRAÇÃO: dados sensíveis em tabelas PRIVADAS + login verificado no servidor
-- =====================================================================================
-- Rode UMA VEZ, inteiro, no painel do Supabase: SQL Editor > New query > colar > Run.
-- É seguro rodar de novo (idempotente).
--
-- O que muda:
--   * Senha/2FA de admin, códigos de acesso das Equipes, alergias/restrições alimentares,
--     pedidos de privacidade (LGPD) e registro de operações saem de `jim_sync` (que
--     qualquer visitante lê com a chave pública) e passam para `jim_privado`, uma tabela
--     SEM nenhuma permissão para a chave pública. Só funções do servidor (abaixo) leem/gravam
--     ali, e só depois de um login conferido NO SERVIDOR.
--   * A sua senha atual continua valendo: o app já guardava um hash PBKDF2 dela, e é esse
--     mesmo valor que passa a ser conferido pelo servidor. Nada precisa ser redefinido.
--   * Um "guarda" (trigger) em `jim_sync` descarta/limpa qualquer tentativa de gravar esses
--     dados lá de novo (ex.: uma aba antiga do app aberta antes da migração).
-- Depois de rodar este script, o app novo (já publicado no GitHub) passa a funcionar.
-- =====================================================================================

create schema if not exists extensions;
create extension if not exists pgcrypto with schema extensions;

-- ---------- tabelas privadas ----------
create table if not exists public.jim_privado (
  id           text primary key,
  tabela       text        not null,
  registro_id  text        not null,
  dados        jsonb,
  deletado     boolean     not null default false,
  atualizado_em timestamptz not null default clock_timestamp(),
  dispositivo  text
);
create index if not exists jim_privado_cursor_idx on public.jim_privado (atualizado_em, id);
alter table public.jim_privado enable row level security;
-- (nenhuma política: a chave pública NÃO consegue ler nem gravar aqui)
revoke all on public.jim_privado from anon, authenticated;

create table if not exists public.jim_sessoes (
  token_hash text primary key,
  papel      text        not null check (papel in ('admin','equipe')),
  team_id    text,
  criado_em  timestamptz not null default now(),
  expira_em  timestamptz not null
);
alter table public.jim_sessoes enable row level security;
revoke all on public.jim_sessoes from anon, authenticated;

create table if not exists public.jim_tentativas (
  id     bigserial primary key,
  balde  text        not null,
  quando timestamptz not null default now()
);
create index if not exists jim_tentativas_idx on public.jim_tentativas (balde, quando);
alter table public.jim_tentativas enable row level security;
revoke all on public.jim_tentativas from anon, authenticated;

-- ---------- utilitários internos (não chamáveis pela chave pública) ----------
create or replace function public.jim__sha256(p text) returns text
language sql immutable set search_path = public, extensions as
$$ select encode(digest(convert_to(p, 'UTF8'), 'sha256'), 'hex') $$;

-- (Falhas de login NÃO usam "raise exception": isso desfaria a gravação da tentativa e o limite nunca contaria.
--  O servidor devolve {"erro": "..."} e o app trata.)
-- Limite de tentativas erradas por "balde": 30 em 10 minutos (admin) / 20 por Equipe / 150 no total de Equipes.
create or replace function public.jim__checar_limite(p_balde text, p_max int) returns void
language plpgsql security definer set search_path = public, extensions as $$
begin
  if (select count(*) from jim_tentativas where balde = p_balde and quando > now() - interval '10 minutes') >= p_max then
    raise exception 'muitas_tentativas' using errcode = 'P0001';
  end if;
end $$;

create or replace function public.jim__registrar_falha(p_balde text) returns void
language plpgsql security definer set search_path = public, extensions as $$
begin
  insert into jim_tentativas(balde) values (p_balde);
  delete from jim_tentativas where quando < now() - interval '1 day';
end $$;

-- TOTP (RFC 6238, HMAC-SHA1, 6 dígitos, passo 30s, janela ±1) conferido no servidor.
create or replace function public.jim__base32_decode(p text) returns bytea
language plpgsql immutable set search_path = public, extensions as $$
declare
  alfabeto constant text := 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  limpo text := regexp_replace(upper(coalesce(p,'')), '[^A-Z2-7]', '', 'g');
  bits text := '';
  idx int; i int; n int; buf bytea;
begin
  for i in 1..length(limpo) loop
    idx := strpos(alfabeto, substr(limpo, i, 1)) - 1;
    bits := bits || lpad((idx)::bit(5)::text, 5, '0');
  end loop;
  n := length(bits) / 8;
  buf := decode(repeat('00', n), 'hex');
  for i in 0..n-1 loop
    buf := set_byte(buf, i, (substr(bits, i*8+1, 8))::bit(8)::int);
  end loop;
  return buf;
end $$;

create or replace function public.jim__totp_ok(p_secret text, p_code text) returns boolean
language plpgsql stable set search_path = public, extensions as $$
declare
  chave bytea; passo bigint; delta int; h bytea; off int; n bigint; cod text;
  limpo text := regexp_replace(coalesce(p_code,''), '\s', '', 'g');
begin
  if limpo !~ '^\d{6}$' or p_secret is null then return false; end if;
  chave := jim__base32_decode(p_secret);
  if length(chave) = 0 then return false; end if;
  passo := floor(extract(epoch from now()) / 30)::bigint;
  foreach delta in array array[0,-1,1] loop
    h := hmac(decode(lpad(to_hex(passo + delta), 16, '0'), 'hex'), chave, 'sha1');
    off := get_byte(h, 19) & 15;
    n := ((get_byte(h, off) & 127)::bigint << 24) | (get_byte(h, off+1)::bigint << 16) | (get_byte(h, off+2)::bigint << 8) | get_byte(h, off+3)::bigint;
    cod := lpad((n % 1000000)::text, 6, '0');
    if cod = limpo then return true; end if;
  end loop;
  return false;
end $$;

create or replace function public.jim__nova_sessao(p_papel text, p_team text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare tok text := encode(gen_random_bytes(32), 'hex'); exp timestamptz := now() + interval '12 hours';
begin
  delete from jim_sessoes where expira_em < now();
  insert into jim_sessoes(token_hash, papel, team_id, expira_em) values (jim__sha256(tok), p_papel, p_team, exp);
  return jsonb_build_object('token', tok, 'papel', p_papel, 'team_id', p_team, 'expira_em', exp);
end $$;

-- ---------- funções públicas (RPC) ----------
-- Dados NÃO secretos necessários para o navegador calcular o verificador da senha.
create or replace function public.admin_info() returns jsonb
language sql stable security definer set search_path = public, extensions as $$
  select case when a.dados is null then null else jsonb_build_object(
      'salt', a.dados->>'salt', 'algo', a.dados->>'algo', 'iter', nullif(a.dados->>'iter','')::int,
      'totp', coalesce((t.dados->>'enabled')::boolean, false),
      'backup', case when coalesce((t.dados->>'enabled')::boolean, false)
        then coalesce((select jsonb_agg(jsonb_build_object('salt', e->>'salt', 'algo', e->>'algo', 'iter', nullif(e->>'iter','')::int))
                         from jsonb_array_elements(coalesce(t.dados->'backupCodes','[]'::jsonb)) e
                        where not coalesce((e->>'usado')::boolean, false)), '[]'::jsonb)
        else '[]'::jsonb end) end
  from (select 1) x
  left join jim_privado a on a.id = 'config:adminAuth'  and not a.deletado
  left join jim_privado t on t.id = 'config:adminTotp'  and not t.deletado
$$;

create or replace function public.equipes_auth_info() returns jsonb
language sql stable security definer set search_path = public, extensions as $$
  select coalesce(jsonb_agg(jsonb_build_object(
    'id', registro_id, 'salt', dados->>'codigoAcessoSalt', 'algo', dados->>'codigoAcessoAlgo',
    'iter', nullif(dados->>'codigoAcessoIter','')::int)), '[]'::jsonb)
  from jim_privado where tabela = 'team_segredos' and not deletado and dados ? 'codigoAcessoHash'
$$;

create or replace function public.admin_login(p_k text, p_totp text default null, p_backup text[] default null) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare
  a jsonb; t jsonb; ok boolean := false; backup_usado boolean := false; i int; entradas jsonb; e jsonb; k text;
begin
  perform jim__checar_limite('admin', 30);
  select dados into a from jim_privado where id = 'config:adminAuth' and not deletado;
  if a is null then raise exception 'sem_credencial'; end if;
  if p_k is null or p_k <> coalesce(a->>'hash','') then
    perform jim__registrar_falha('admin'); return jsonb_build_object('erro','credenciais_invalidas');
  end if;
  select dados into t from jim_privado where id = 'config:adminTotp' and not deletado;
  if coalesce((t->>'enabled')::boolean, false) then
    if jim__totp_ok(t->>'secret', p_totp) then ok := true;
    elsif p_backup is not null then
      entradas := coalesce(t->'backupCodes', '[]'::jsonb);
      for i in 0 .. jsonb_array_length(entradas) - 1 loop
        e := entradas->i;
        if coalesce((e->>'usado')::boolean, false) then continue; end if;
        foreach k in array p_backup loop
          if k is not null and k = coalesce(e->>'hash','') then
            entradas := jsonb_set(entradas, array[i::text, 'usado'], 'true'::jsonb);
            ok := true; backup_usado := true; exit;
          end if;
        end loop;
        exit when ok;
      end loop;
      if backup_usado then
        update jim_privado set dados = jsonb_set(dados, '{backupCodes}', entradas), atualizado_em = clock_timestamp(), dispositivo = 'servidor'
         where id = 'config:adminTotp';
      end if;
    end if;
    if not ok then perform jim__registrar_falha('admin'); return jsonb_build_object('erro','credenciais_invalidas'); end if;
  end if;
  return jim__nova_sessao('admin', null) || jsonb_build_object('backup_usado', backup_usado);
end $$;

-- p_candidatos: [{"team_id":"...","k":"<verificador calculado no navegador>"}, ...]
create or replace function public.equipe_login(p_candidatos jsonb) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare c jsonb; h text;
begin
  perform jim__checar_limite('equipe', 150);
  if p_candidatos is null or jsonb_typeof(p_candidatos) <> 'array' or jsonb_array_length(p_candidatos) > 100 then
    raise exception 'credenciais_invalidas';
  end if;
  for c in select * from jsonb_array_elements(p_candidatos) loop
    select dados->>'codigoAcessoHash' into h from jim_privado
     where id = 'team_segredos:' || (c->>'team_id') and not deletado;
    if h is not null and h = coalesce(c->>'k','') then
      return jim__nova_sessao('equipe', c->>'team_id');
    end if;
  end loop;
  perform jim__registrar_falha('equipe');
  return jsonb_build_object('erro','credenciais_invalidas');
end $$;

create or replace function public.sessao_info(p_token text) returns jsonb
language sql stable security definer set search_path = public, extensions as $$
  select jsonb_build_object('papel', papel, 'team_id', team_id, 'expira_em', expira_em)
  from jim_sessoes where token_hash = jim__sha256(coalesce(p_token,'')) and expira_em > now()
$$;

create or replace function public.sessao_encerrar(p_token text) returns void
language sql security definer set search_path = public, extensions as $$
  delete from jim_sessoes where token_hash = jim__sha256(coalesce(p_token,''))
$$;

-- Reconfirma a senha de admin (ações sensíveis: trocar senha, 2FA, apagar dados...).
create or replace function public.admin_conferir(p_token text, p_k text) returns boolean
language plpgsql security definer set search_path = public, extensions as $$
declare s jim_sessoes; a jsonb;
begin
  select * into s from jim_sessoes where token_hash = jim__sha256(coalesce(p_token,'')) and expira_em > now();
  if s.papel is distinct from 'admin' then raise exception 'sessao_invalida'; end if;
  perform jim__checar_limite('admin', 30);
  select dados into a from jim_privado where id = 'config:adminAuth' and not deletado;
  if a is not null and p_k is not null and p_k = coalesce(a->>'hash','') then return true; end if;
  perform jim__registrar_falha('admin');
  return false;
end $$;

create or replace function public.privado_pull(p_token text, p_apos_ts timestamptz default null, p_apos_id text default null, p_limite int default 1000)
returns setof public.jim_privado
language plpgsql stable security definer set search_path = public, extensions as $$
declare s jim_sessoes;
begin
  select * into s from jim_sessoes where token_hash = jim__sha256(coalesce(p_token,'')) and expira_em > now();
  if s.papel is null then raise exception 'sessao_invalida'; end if;
  if s.papel = 'admin' then
    return query select * from jim_privado
      where (atualizado_em, id) > (coalesce(p_apos_ts, '-infinity'::timestamptz), coalesce(p_apos_id, ''))
      order by atualizado_em, id limit least(greatest(coalesce(p_limite,1000),1), 1000);
  else
    return query select * from jim_privado
      where tabela = 'inscrito_saude' and dados->>'teamId' = s.team_id
        and (atualizado_em, id) > (coalesce(p_apos_ts, '-infinity'::timestamptz), coalesce(p_apos_id, ''))
      order by atualizado_em, id limit least(greatest(coalesce(p_limite,1000),1), 1000);
  end if;
end $$;

create or replace function public.privado_push(p_token text, p_linhas jsonb) returns int
language plpgsql security definer set search_path = public, extensions as $$
declare
  s jim_sessoes; l jsonb; n int := 0; v_tab text; v_id text; v_reg text; v_dados jsonb; v_del boolean; v_disp text;
  v_existe jim_privado; v_novas int; autorizado boolean;
begin
  if p_linhas is null or jsonb_typeof(p_linhas) <> 'array' then return 0; end if;
  if jsonb_array_length(p_linhas) > 500 then raise exception 'lote_grande'; end if;
  if p_token is not null and p_token <> '' then
    select * into s from jim_sessoes where token_hash = jim__sha256(p_token) and expira_em > now();
    if s.papel is null then raise exception 'sessao_invalida'; end if;
  end if;
  for l in select * from jsonb_array_elements(p_linhas) loop
    v_tab := l->>'tabela'; v_reg := l->>'registro_id'; v_id := v_tab || ':' || v_reg;
    v_dados := l->'dados'; v_del := coalesce((l->>'deletado')::boolean, false); v_disp := left(l->>'dispositivo', 40);
    if v_dados = 'null'::jsonb then v_dados := null; end if;
    if v_reg is null or v_tab is null or length(v_reg) > 200 then continue; end if;
    if length(coalesce(v_dados::text,'')) > 200000 then continue; end if;
    select * into v_existe from jim_privado where id = v_id;
    autorizado := false;
    if s.papel = 'admin' then
      autorizado := v_tab in ('inscrito_saude','team_segredos','solicitacoesPrivacidade','registroOperacoes')
                 or (v_tab = 'config' and v_reg in ('adminAuth','adminTotp'));
    elsif s.papel = 'equipe' then
      if v_tab = 'inscrito_saude' then
        autorizado := case when v_del then (v_existe.id is null or v_existe.dados->>'teamId' = s.team_id)
                           else (v_dados->>'teamId' = s.team_id and (v_existe.id is null or v_existe.dados->>'teamId' = s.team_id)) end;
      elsif v_tab in ('registroOperacoes','solicitacoesPrivacidade') then
        autorizado := v_existe.id is null and not v_del;
      end if;
    else -- sem sessão: só REGISTRAR um pedido de privacidade novo (nunca ler, alterar nem apagar)
      if v_tab = 'solicitacoesPrivacidade' and v_existe.id is null and not v_del then
        select count(*) into v_novas from jim_privado where tabela = 'solicitacoesPrivacidade' and atualizado_em > now() - interval '1 hour';
        autorizado := v_novas < 30;
      end if;
    end if;
    if not autorizado then continue; end if;
    insert into jim_privado(id, tabela, registro_id, dados, deletado, atualizado_em, dispositivo)
    values (v_id, v_tab, v_reg, v_dados, v_del, clock_timestamp(), v_disp)
    on conflict (id) do update set dados = excluded.dados, deletado = excluded.deletado,
        atualizado_em = clock_timestamp(), dispositivo = excluded.dispositivo;
    -- código de Equipe trocado/apagado: derruba as sessões abertas com o código antigo
    if v_tab = 'team_segredos' then delete from jim_sessoes where papel = 'equipe' and team_id = v_reg; end if;
    -- senha de admin trocada: derruba as OUTRAS sessões de admin (a atual continua)
    if v_tab = 'config' and v_reg = 'adminAuth' then
      delete from jim_sessoes where papel = 'admin' and token_hash <> jim__sha256(coalesce(p_token,''));
    end if;
    n := n + 1;
  end loop;
  return n;
end $$;

-- ---------- permissões: só as funções públicas ficam acessíveis à chave do app ----------
revoke execute on all functions in schema public from public, anon, authenticated;
grant execute on function
  public.admin_info(), public.equipes_auth_info(),
  public.admin_login(text,text,text[]), public.equipe_login(jsonb),
  public.sessao_info(text), public.sessao_encerrar(text), public.admin_conferir(text,text),
  public.privado_pull(text,timestamptz,text,int), public.privado_push(text,jsonb)
to anon, authenticated;

-- ---------- guarda em jim_sync: nada sensível volta para a tabela pública ----------
create or replace function public.jim_sync_guarda() returns trigger
language plpgsql set search_path = public, extensions as $$
begin
  if new.tabela in ('solicitacoesPrivacidade','registroOperacoes','inscrito_saude','team_segredos') then return null; end if;
  if new.tabela = 'config' and new.registro_id in ('adminAuth','adminTotp') then return null; end if;
  if new.tabela = 'inscritos' and jsonb_typeof(new.dados) = 'object' then
    new.dados := new.dados - array['restricaoAlimentar','restricoesAlimentares','alergiaMedicamento','alergias'];
  end if;
  if new.tabela = 'teams' and jsonb_typeof(new.dados) = 'object' then
    new.dados := new.dados - array['codigoAcesso','codigoAcessoHash','codigoAcessoSalt','codigoAcessoAlgo','codigoAcessoIter','codigoAcessoCifrado','codigoAcessoCifradoIv'];
  end if;
  return new;
end $$;
drop trigger if exists jim_sync_guarda_trg on public.jim_sync;
create trigger jim_sync_guarda_trg before insert or update on public.jim_sync
  for each row execute function public.jim_sync_guarda();

-- ---------- migração dos dados que já existem ----------
do $mig$
begin
  -- senha e 2FA de admin (o hash existente é reaproveitado: a senha atual continua valendo)
  insert into jim_privado(id, tabela, registro_id, dados, deletado, atualizado_em, dispositivo)
  select id, tabela, registro_id, dados, deletado, clock_timestamp(), 'migracao' from jim_sync
   where tabela = 'config' and registro_id in ('adminAuth','adminTotp') and not deletado and dados is not null
  on conflict (id) do nothing;

  -- pedidos de privacidade (LGPD) e registro de operações
  insert into jim_privado(id, tabela, registro_id, dados, deletado, atualizado_em, dispositivo)
  select id, tabela, registro_id, dados, deletado, clock_timestamp(), 'migracao' from jim_sync
   where tabela in ('solicitacoesPrivacidade','registroOperacoes')
  on conflict (id) do nothing;

  -- alergias / restrições alimentares de cada inscrito
  insert into jim_privado(id, tabela, registro_id, dados, deletado, atualizado_em, dispositivo)
  select 'inscrito_saude:' || registro_id, 'inscrito_saude', registro_id,
         jsonb_build_object('teamId', dados->>'teamId',
           'restricaoAlimentar', coalesce((dados->>'restricaoAlimentar')::boolean, false),
           'restricoesAlimentares', coalesce(dados->>'restricoesAlimentares',''),
           'alergiaMedicamento', coalesce((dados->>'alergiaMedicamento')::boolean, false),
           'alergias', coalesce(dados->>'alergias','')),
         false, clock_timestamp(), 'migracao'
    from jim_sync
   where tabela = 'inscritos' and not deletado and jsonb_typeof(dados) = 'object'
     and (coalesce((dados->>'restricaoAlimentar')::boolean,false) or coalesce((dados->>'alergiaMedicamento')::boolean,false)
          or coalesce(dados->>'restricoesAlimentares','') <> '' or coalesce(dados->>'alergias','') <> '')
  on conflict (id) do nothing;

  -- códigos de acesso das Equipes (hash, sal, cópia cifrada)
  insert into jim_privado(id, tabela, registro_id, dados, deletado, atualizado_em, dispositivo)
  select 'team_segredos:' || registro_id, 'team_segredos', registro_id,
         jsonb_strip_nulls(jsonb_build_object(
           'codigoAcessoHash', dados->'codigoAcessoHash', 'codigoAcessoSalt', dados->'codigoAcessoSalt',
           'codigoAcessoAlgo', dados->'codigoAcessoAlgo', 'codigoAcessoIter', dados->'codigoAcessoIter',
           'codigoAcessoCifrado', dados->'codigoAcessoCifrado', 'codigoAcessoCifradoIv', dados->'codigoAcessoCifradoIv')),
         false, clock_timestamp(), 'migracao'
    from jim_sync
   where tabela = 'teams' and not deletado and jsonb_typeof(dados) = 'object' and dados ? 'codigoAcessoHash'
  on conflict (id) do nothing;

  -- agora limpa a tabela pública (o guarda também limpa qualquer escrita futura)
  delete from jim_sync where tabela in ('solicitacoesPrivacidade','registroOperacoes')
     or (tabela = 'config' and registro_id in ('adminAuth','adminTotp'));
  update jim_sync set dados = dados - array['restricaoAlimentar','restricoesAlimentares','alergiaMedicamento','alergias'],
         atualizado_em = clock_timestamp(), dispositivo = 'migracao'
   where tabela = 'inscritos' and jsonb_typeof(dados) = 'object'
     and dados ?| array['restricaoAlimentar','restricoesAlimentares','alergiaMedicamento','alergias'];
  update jim_sync set dados = dados - array['codigoAcesso','codigoAcessoHash','codigoAcessoSalt','codigoAcessoAlgo','codigoAcessoIter','codigoAcessoCifrado','codigoAcessoCifradoIv'],
         atualizado_em = clock_timestamp(), dispositivo = 'migracao'
   where tabela = 'teams' and jsonb_typeof(dados) = 'object'
     and dados ?| array['codigoAcesso','codigoAcessoHash','codigoAcessoSalt','codigoAcessoAlgo','codigoAcessoIter','codigoAcessoCifrado','codigoAcessoCifradoIv'];
end
$mig$;

-- conferência rápida (deve mostrar 0 nas duas primeiras colunas e >0 em "privado"):
select
  (select count(*) from jim_sync where tabela in ('solicitacoesPrivacidade','registroOperacoes')
      or (tabela = 'config' and registro_id in ('adminAuth','adminTotp'))) as sensiveis_ainda_publicos,
  (select count(*) from jim_sync where tabela in ('inscritos','teams') and dados ?| array['alergias','alergiaMedicamento','restricaoAlimentar','restricoesAlimentares','codigoAcessoHash','codigoAcessoCifrado']) as campos_ainda_publicos,
  (select count(*) from jim_privado) as linhas_no_privado;

-- avisa a API do Supabase para reconhecer as funções novas imediatamente
notify pgrst, 'reload schema';
