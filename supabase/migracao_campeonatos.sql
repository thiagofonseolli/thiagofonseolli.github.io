-- =====================================================================================
-- JIM — VÁRIOS CAMPEONATOS INDEPENDENTES + SUPERADMINISTRADOR
-- =====================================================================================
-- Rode UMA VEZ no SQL Editor do Supabase, DEPOIS de migracao_privado.sql (já aplicado).
-- Idempotente. Tudo o que existe hoje vira o campeonato "jim2026" (nada se perde, e o
-- endereço atual do app continua abrindo o JIM 2026).
--
--   * jim_sync e jim_privado ganham a coluna "campeonato" (chave passa a ser campeonato+id).
--   * Cada campeonato tem a PRÓPRIA senha de admin (+2FA) e os próprios códigos de Equipe.
--   * O superadministrador (senha própria, começa igual à atual de admin) cria, clona,
--     arquiva e abre qualquer campeonato; não precisa saber a senha de cada um.
--   * Aviso: placar/equipes/inscritos continuam graváveis com a chave pública (escolha
--     anterior). O isolamento entre campeonatos vale para os DADOS PRIVADOS e para o login.
--   * Abas antigas do app continuam funcionando no "jim2026" até serem recarregadas.
-- =====================================================================================

-- ---------- colunas e chaves ----------
alter table public.jim_sync    add column if not exists campeonato text not null default 'jim2026';
alter table public.jim_privado add column if not exists campeonato text not null default 'jim2026';
alter table public.jim_sessoes add column if not exists campeonato text not null default 'jim2026';

do $$
declare nome text;
begin
  if not exists (select 1 from pg_index i where i.indrelid = 'public.jim_sync'::regclass and i.indisprimary
                   and (select array_agg(a.attname::text order by a.attname) from pg_attribute a
                         where a.attrelid = i.indrelid and a.attnum = any(i.indkey)) = array['campeonato','id']) then
    select conname into nome from pg_constraint where conrelid = 'public.jim_sync'::regclass and contype = 'p';
    if nome is not null then execute format('alter table public.jim_sync drop constraint %I', nome); end if;
    alter table public.jim_sync add primary key (campeonato, id);
  end if;
  if not exists (select 1 from pg_index i where i.indrelid = 'public.jim_privado'::regclass and i.indisprimary
                   and (select array_agg(a.attname::text order by a.attname) from pg_attribute a
                         where a.attrelid = i.indrelid and a.attnum = any(i.indkey)) = array['campeonato','id']) then
    select conname into nome from pg_constraint where conrelid = 'public.jim_privado'::regclass and contype = 'p';
    if nome is not null then execute format('alter table public.jim_privado drop constraint %I', nome); end if;
    alter table public.jim_privado add primary key (campeonato, id);
  end if;
end $$;
create index if not exists jim_sync_camp_cursor_idx    on public.jim_sync    (campeonato, atualizado_em, id);
create index if not exists jim_privado_camp_cursor_idx on public.jim_privado (campeonato, atualizado_em, id);

-- sessões ganham o papel "super"
alter table public.jim_sessoes drop constraint if exists jim_sessoes_papel_check;
alter table public.jim_sessoes add constraint jim_sessoes_papel_check check (papel in ('admin','equipe','super'));

-- ---------- cadastro de campeonatos ----------
create table if not exists public.campeonatos (
  slug      text primary key check (slug ~ '^[a-z0-9][a-z0-9-]{1,40}$'),
  nome      text        not null,
  publico   boolean     not null default true,
  status    text        not null default 'ativo' check (status in ('ativo','arquivado')),
  criado_em timestamptz not null default now()
);
alter table public.campeonatos enable row level security;
revoke all on public.campeonatos from anon, authenticated;

insert into public.campeonatos(slug, nome)
select 'jim2026', coalesce((select dados #>> '{}' from jim_sync where campeonato = 'jim2026' and id = 'config:eventName' and not deletado), 'JIM 2026')
on conflict (slug) do nothing;

-- superadministrador: começa com a MESMA senha atual de admin (troque depois no app)
insert into public.jim_privado(campeonato, id, tabela, registro_id, dados, deletado, dispositivo)
select '_super', id, tabela, registro_id, dados, false, 'migracao'
  from public.jim_privado where campeonato = 'jim2026' and id = 'config:adminAuth' and not deletado
on conflict (campeonato, id) do nothing;

-- ---------- guarda de jim_sync: nunca aceita credenciais de ninguém ----------
-- (a função da migração anterior já descarta config:adminAuth/adminTotp; nada a mudar)

-- ---------- funções antigas (assinaturas sem campeonato) saem para não haver ambiguidade ----------
drop function if exists public.admin_info();
drop function if exists public.equipes_auth_info();
drop function if exists public.admin_login(text,text,text[]);
drop function if exists public.equipe_login(jsonb);
drop function if exists public.sessao_info(text);
drop function if exists public.privado_pull(text,timestamptz,text,int);
drop function if exists public.privado_push(text,jsonb);

-- ---------- utilitários internos ----------
create or replace function public.jim__sessao(p_token text) returns public.jim_sessoes
language sql stable security definer set search_path = public, extensions as $$
  select s from jim_sessoes s where token_hash = jim__sha256(coalesce(p_token,'')) and expira_em > now()
$$;

create or replace function public.jim__nova_sessao(p_papel text, p_team text, p_camp text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare tok text := encode(gen_random_bytes(32), 'hex'); exp timestamptz := now() + interval '12 hours';
begin
  delete from jim_sessoes where expira_em < now();
  insert into jim_sessoes(token_hash, papel, team_id, campeonato, expira_em) values (jim__sha256(tok), p_papel, p_team, p_camp, exp);
  return jsonb_build_object('token', tok, 'papel', p_papel, 'team_id', p_team, 'campeonato', p_camp, 'expira_em', exp);
end $$;
drop function if exists public.jim__nova_sessao(text,text);

-- Confere senha (+2FA/backup) de um campeonato (ou do superadmin: campeonato '_super').
-- Devolve {ok:true, backup_usado} ou {erro}. Falhas NÃO usam raise (para a tentativa ficar registrada).
create or replace function public.jim__login_cred(p_camp text, p_balde text, p_k text, p_totp text, p_backup text[]) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare a jsonb; t jsonb; ok boolean := false; backup_usado boolean := false; i int; entradas jsonb; e jsonb; k text;
begin
  perform jim__checar_limite(p_balde, 30);
  select dados into a from jim_privado where campeonato = p_camp and id = 'config:adminAuth' and not deletado;
  if a is null then raise exception 'sem_credencial'; end if;
  if p_k is null or p_k <> coalesce(a->>'hash','') then
    perform jim__registrar_falha(p_balde); return jsonb_build_object('erro','credenciais_invalidas');
  end if;
  select dados into t from jim_privado where campeonato = p_camp and id = 'config:adminTotp' and not deletado;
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
         where campeonato = p_camp and id = 'config:adminTotp';
      end if;
    end if;
    if not ok then perform jim__registrar_falha(p_balde); return jsonb_build_object('erro','credenciais_invalidas'); end if;
  end if;
  return jsonb_build_object('ok', true, 'backup_usado', backup_usado);
end $$;

create or replace function public.jim__super(p_token text) returns void
language plpgsql security definer set search_path = public, extensions as $$
declare s jim_sessoes;
begin
  s := jim__sessao(p_token);
  if s.papel is distinct from 'super' then raise exception 'sessao_invalida'; end if;
end $$;

-- ---------- funções públicas ----------
create or replace function public.campeonatos_listar() returns jsonb
language sql stable security definer set search_path = public, extensions as $$
  select coalesce(jsonb_agg(jsonb_build_object('slug', slug, 'nome', nome, 'status', status) order by criado_em), '[]'::jsonb)
    from campeonatos where publico
$$;

create or replace function public.campeonato_info(p_slug text) returns jsonb
language sql stable security definer set search_path = public, extensions as $$
  select jsonb_build_object('slug', slug, 'nome', nome, 'status', status) from campeonatos where slug = p_slug
$$;

create or replace function public.admin_info(p_campeonato text default 'jim2026') returns jsonb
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
  left join jim_privado a on a.campeonato = p_campeonato and a.id = 'config:adminAuth' and not a.deletado
  left join jim_privado t on t.campeonato = p_campeonato and t.id = 'config:adminTotp' and not t.deletado
$$;

create or replace function public.equipes_auth_info(p_campeonato text default 'jim2026') returns jsonb
language sql stable security definer set search_path = public, extensions as $$
  select coalesce(jsonb_agg(jsonb_build_object(
    'id', registro_id, 'salt', dados->>'codigoAcessoSalt', 'algo', dados->>'codigoAcessoAlgo',
    'iter', nullif(dados->>'codigoAcessoIter','')::int)), '[]'::jsonb)
  from jim_privado where campeonato = p_campeonato and tabela = 'team_segredos' and not deletado and dados ? 'codigoAcessoHash'
$$;

create or replace function public.admin_login(p_k text, p_totp text default null, p_backup text[] default null, p_campeonato text default 'jim2026') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare r jsonb;
begin
  if p_campeonato is null or p_campeonato = '_super' or not exists (select 1 from campeonatos where slug = p_campeonato) then
    raise exception 'campeonato_inexistente';
  end if;
  r := jim__login_cred(p_campeonato, 'admin:' || p_campeonato, p_k, p_totp, p_backup);
  if r ? 'erro' then return r; end if;
  return jim__nova_sessao('admin', null, p_campeonato) || jsonb_build_object('backup_usado', r->'backup_usado');
end $$;

create or replace function public.equipe_login(p_candidatos jsonb, p_campeonato text default 'jim2026') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare c jsonb; h text; b text := 'equipe:' || coalesce(p_campeonato,'');
begin
  if p_campeonato is null or p_campeonato = '_super' or not exists (select 1 from campeonatos where slug = p_campeonato) then
    raise exception 'campeonato_inexistente';
  end if;
  perform jim__checar_limite(b, 150);
  if p_candidatos is null or jsonb_typeof(p_candidatos) <> 'array' or jsonb_array_length(p_candidatos) > 100 then
    raise exception 'credenciais_invalidas';
  end if;
  for c in select * from jsonb_array_elements(p_candidatos) loop
    select dados->>'codigoAcessoHash' into h from jim_privado
     where campeonato = p_campeonato and id = 'team_segredos:' || (c->>'team_id') and not deletado;
    if h is not null and h = coalesce(c->>'k','') then
      return jim__nova_sessao('equipe', c->>'team_id', p_campeonato);
    end if;
  end loop;
  perform jim__registrar_falha(b);
  return jsonb_build_object('erro','credenciais_invalidas');
end $$;

create or replace function public.sessao_info(p_token text) returns jsonb
language sql stable security definer set search_path = public, extensions as $$
  select jsonb_build_object('papel', papel, 'team_id', team_id, 'campeonato', campeonato, 'expira_em', expira_em)
  from jim_sessoes where token_hash = jim__sha256(coalesce(p_token,'')) and expira_em > now()
$$;

create or replace function public.sessao_encerrar(p_token text) returns void
language sql security definer set search_path = public, extensions as $$
  delete from jim_sessoes where token_hash = jim__sha256(coalesce(p_token,''))
$$;

create or replace function public.admin_conferir(p_token text, p_k text) returns boolean
language plpgsql security definer set search_path = public, extensions as $$
declare s jim_sessoes; a jsonb;
begin
  s := jim__sessao(p_token);
  if s.papel is null or s.papel not in ('admin','super') then raise exception 'sessao_invalida'; end if;
  perform jim__checar_limite(case when s.papel = 'super' then 'super' else 'admin:' || s.campeonato end, 30);
  select dados into a from jim_privado where campeonato = s.campeonato and id = 'config:adminAuth' and not deletado;
  if a is not null and p_k is not null and p_k = coalesce(a->>'hash','') then return true; end if;
  perform jim__registrar_falha(case when s.papel = 'super' then 'super' else 'admin:' || s.campeonato end);
  return false;
end $$;

create or replace function public.privado_pull(p_token text, p_apos_ts timestamptz default null, p_apos_id text default null, p_limite int default 1000)
returns setof public.jim_privado
language plpgsql stable security definer set search_path = public, extensions as $$
declare s jim_sessoes;
begin
  s := jim__sessao(p_token);
  if s.papel is null or s.papel = 'super' then raise exception 'sessao_invalida'; end if;
  if s.papel = 'admin' then
    return query select * from jim_privado
      where campeonato = s.campeonato
        and (atualizado_em, id) > (coalesce(p_apos_ts, '-infinity'::timestamptz), coalesce(p_apos_id, ''))
      order by atualizado_em, id limit least(greatest(coalesce(p_limite,1000),1), 1000);
  else
    return query select * from jim_privado
      where campeonato = s.campeonato and tabela = 'inscrito_saude' and dados->>'teamId' = s.team_id
        and (atualizado_em, id) > (coalesce(p_apos_ts, '-infinity'::timestamptz), coalesce(p_apos_id, ''))
      order by atualizado_em, id limit least(greatest(coalesce(p_limite,1000),1), 1000);
  end if;
end $$;

create or replace function public.privado_push(p_token text, p_linhas jsonb, p_campeonato text default 'jim2026') returns int
language plpgsql security definer set search_path = public, extensions as $$
declare
  s jim_sessoes; l jsonb; n int := 0; v_tab text; v_id text; v_reg text; v_dados jsonb; v_del boolean; v_disp text;
  v_existe jim_privado; v_novas int; autorizado boolean; camp text := p_campeonato;
begin
  if p_linhas is null or jsonb_typeof(p_linhas) <> 'array' then return 0; end if;
  if jsonb_array_length(p_linhas) > 500 then raise exception 'lote_grande'; end if;
  if p_token is not null and p_token <> '' then
    s := jim__sessao(p_token);
    if s.papel is null or s.papel = 'super' then raise exception 'sessao_invalida'; end if;
    camp := s.campeonato;
  end if;
  if not exists (select 1 from campeonatos where slug = camp) then return 0; end if;
  if s.papel is not null and exists (select 1 from campeonatos where slug = camp and status = 'arquivado') then
    raise exception 'campeonato_arquivado';
  end if;
  for l in select * from jsonb_array_elements(p_linhas) loop
    v_tab := l->>'tabela'; v_reg := l->>'registro_id'; v_id := v_tab || ':' || v_reg;
    v_dados := l->'dados'; v_del := coalesce((l->>'deletado')::boolean, false); v_disp := left(l->>'dispositivo', 40);
    if v_dados = 'null'::jsonb then v_dados := null; end if;
    if v_reg is null or v_tab is null or length(v_reg) > 200 then continue; end if;
    if length(coalesce(v_dados::text,'')) > 200000 then continue; end if;
    select * into v_existe from jim_privado where campeonato = camp and id = v_id;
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
    else -- sem sessão: só REGISTRAR um pedido de privacidade novo
      if v_tab = 'solicitacoesPrivacidade' and v_existe.id is null and not v_del then
        select count(*) into v_novas from jim_privado where campeonato = camp and tabela = 'solicitacoesPrivacidade' and atualizado_em > now() - interval '1 hour';
        autorizado := v_novas < 30;
      end if;
    end if;
    if not autorizado then continue; end if;
    insert into jim_privado(campeonato, id, tabela, registro_id, dados, deletado, atualizado_em, dispositivo)
    values (camp, v_id, v_tab, v_reg, v_dados, v_del, clock_timestamp(), v_disp)
    on conflict (campeonato, id) do update set dados = excluded.dados, deletado = excluded.deletado,
        atualizado_em = clock_timestamp(), dispositivo = excluded.dispositivo;
    if v_tab = 'team_segredos' then delete from jim_sessoes where papel = 'equipe' and team_id = v_reg and campeonato = camp; end if;
    if v_tab = 'config' and v_reg = 'adminAuth' then
      delete from jim_sessoes where papel = 'admin' and campeonato = camp and token_hash <> jim__sha256(coalesce(p_token,''));
    end if;
    n := n + 1;
  end loop;
  return n;
end $$;

-- ---------- superadministrador ----------
create or replace function public.super_login(p_k text, p_totp text default null, p_backup text[] default null) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare r jsonb;
begin
  r := jim__login_cred('_super', 'super', p_k, p_totp, p_backup);
  if r ? 'erro' then return r; end if;
  return jim__nova_sessao('super', null, '_super') || jsonb_build_object('backup_usado', r->'backup_usado');
end $$;

-- abre um campeonato como administrador dele (sem precisar da senha dele)
create or replace function public.super_entrar(p_token text, p_slug text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
begin
  perform jim__super(p_token);
  if not exists (select 1 from campeonatos where slug = p_slug) then raise exception 'campeonato_inexistente'; end if;
  return jim__nova_sessao('admin', null, p_slug);
end $$;

create or replace function public.super_listar(p_token text) returns jsonb
language plpgsql stable security definer set search_path = public, extensions as $$
begin
  perform jim__super(p_token);
  return (select coalesce(jsonb_agg(jsonb_build_object('slug', slug, 'nome', nome, 'publico', publico, 'status', status, 'criado_em', criado_em) order by criado_em), '[]'::jsonb) from campeonatos);
end $$;

create or replace function public.super_criar(p_token text, p_slug text, p_nome text, p_publico boolean,
    p_salt text, p_algo text, p_iter int, p_hash text, p_clonar_de text default null) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
begin
  perform jim__super(p_token);
  if p_slug is null or p_slug !~ '^[a-z0-9][a-z0-9-]{1,40}$' then raise exception 'slug_invalido'; end if;
  if exists (select 1 from campeonatos where slug = p_slug) then raise exception 'slug_existente'; end if;
  if coalesce(trim(p_nome),'') = '' or p_salt is null or p_hash is null then raise exception 'dados_incompletos'; end if;
  insert into campeonatos(slug, nome, publico) values (p_slug, trim(p_nome), coalesce(p_publico, true));
  insert into jim_privado(campeonato, id, tabela, registro_id, dados, dispositivo)
  values (p_slug, 'config:adminAuth', 'config', 'adminAuth',
          jsonb_build_object('salt', p_salt, 'hash', p_hash, 'algo', p_algo, 'iter', p_iter), 'super');
  if p_clonar_de is not null and exists (select 1 from campeonatos where slug = p_clonar_de) then
    -- só a ESTRUTURA (modalidades, regras, edital, crachá...): nada de jogos, inscritos, equipes, fotos
    insert into jim_sync(campeonato, id, tabela, registro_id, dados, deletado, atualizado_em, dispositivo)
    select p_slug, id, tabela, registro_id, dados, false, clock_timestamp(), 'clone'
      from jim_sync
     where campeonato = p_clonar_de and not deletado
       and (tabela in ('modalidades','modalidadesIndividuais','modalidadesArtisticas','cardapio','criteriosPersonalizados','geradorLocais','geradorRegras')
            or (tabela = 'config' and registro_id in ('headerTexto','sumulaTipos','sumulaTiposHistorico','regras','tabOrder','crachaConfig','editalHtml','avisoPrivacidadeHtml')));
  end if;
  insert into jim_sync(campeonato, id, tabela, registro_id, dados, deletado, atualizado_em, dispositivo)
  values (p_slug, 'config:eventName', 'config', 'eventName', to_jsonb(trim(p_nome)), false, clock_timestamp(), 'super')
  on conflict (campeonato, id) do update set dados = excluded.dados, deletado = false, atualizado_em = clock_timestamp();
  return jsonb_build_object('slug', p_slug);
end $$;

create or replace function public.super_atualizar(p_token text, p_slug text, p_nome text default null, p_publico boolean default null, p_status text default null) returns void
language plpgsql security definer set search_path = public, extensions as $$
begin
  perform jim__super(p_token);
  if p_status is not null and p_status not in ('ativo','arquivado') then raise exception 'status_invalido'; end if;
  update campeonatos set nome = coalesce(nullif(trim(p_nome),''), nome), publico = coalesce(p_publico, publico), status = coalesce(p_status, status)
   where slug = p_slug;
  if p_nome is not null and trim(p_nome) <> '' then
    insert into jim_sync(campeonato, id, tabela, registro_id, dados, deletado, atualizado_em, dispositivo)
    values (p_slug, 'config:eventName', 'config', 'eventName', to_jsonb(trim(p_nome)), false, clock_timestamp(), 'super')
    on conflict (campeonato, id) do update set dados = excluded.dados, deletado = false, atualizado_em = clock_timestamp();
  end if;
end $$;

-- redefine a senha de admin de um campeonato (esquecimento); p_limpar_totp desliga o 2FA dele
create or replace function public.super_definir_admin(p_token text, p_slug text, p_salt text, p_algo text, p_iter int, p_hash text, p_limpar_totp boolean default false) returns void
language plpgsql security definer set search_path = public, extensions as $$
begin
  perform jim__super(p_token);
  if not exists (select 1 from campeonatos where slug = p_slug) then raise exception 'campeonato_inexistente'; end if;
  insert into jim_privado(campeonato, id, tabela, registro_id, dados, deletado, dispositivo)
  values (p_slug, 'config:adminAuth', 'config', 'adminAuth', jsonb_build_object('salt', p_salt, 'hash', p_hash, 'algo', p_algo, 'iter', p_iter), false, 'super')
  on conflict (campeonato, id) do update set dados = excluded.dados, deletado = false, atualizado_em = clock_timestamp(), dispositivo = 'super';
  if p_limpar_totp then delete from jim_privado where campeonato = p_slug and id = 'config:adminTotp'; end if;
  delete from jim_sessoes where papel = 'admin' and campeonato = p_slug;
  delete from jim_tentativas where balde = 'admin:' || p_slug;
end $$;

-- troca a senha do PRÓPRIO superadministrador (exige a senha atual)
create or replace function public.super_trocar_senha(p_token text, p_k_atual text, p_salt text, p_algo text, p_iter int, p_hash text) returns boolean
language plpgsql security definer set search_path = public, extensions as $$
declare a jsonb;
begin
  perform jim__super(p_token);
  perform jim__checar_limite('super', 30);
  select dados into a from jim_privado where campeonato = '_super' and id = 'config:adminAuth' and not deletado;
  if a is null or p_k_atual is distinct from a->>'hash' then perform jim__registrar_falha('super'); return false; end if;
  update jim_privado set dados = jsonb_build_object('salt', p_salt, 'hash', p_hash, 'algo', p_algo, 'iter', p_iter),
         atualizado_em = clock_timestamp(), dispositivo = 'super' where campeonato = '_super' and id = 'config:adminAuth';
  delete from jim_sessoes where papel = 'super' and token_hash <> jim__sha256(coalesce(p_token,''));
  return true;
end $$;

-- ---------- permissões ----------
revoke execute on all functions in schema public from public, anon, authenticated;
grant execute on function
  public.campeonatos_listar(), public.campeonato_info(text),
  public.admin_info(text), public.equipes_auth_info(text),
  public.admin_login(text,text,text[],text), public.equipe_login(jsonb,text),
  public.sessao_info(text), public.sessao_encerrar(text), public.admin_conferir(text,text),
  public.privado_pull(text,timestamptz,text,int), public.privado_push(text,jsonb,text),
  public.super_login(text,text,text[]), public.super_entrar(text,text), public.super_listar(text),
  public.super_criar(text,text,text,boolean,text,text,int,text,text),
  public.super_atualizar(text,text,text,boolean,text),
  public.super_definir_admin(text,text,text,text,int,text,boolean),
  public.super_trocar_senha(text,text,text,text,int,text)
to anon, authenticated;

notify pgrst, 'reload schema';

select (select count(*) from campeonatos) as campeonatos,
       (select count(*) from jim_sync where campeonato = 'jim2026') as linhas_jim2026,
       (select count(*) from jim_privado where campeonato = '_super') as credenciais_super;
