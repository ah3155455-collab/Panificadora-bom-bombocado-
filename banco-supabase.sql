create table public.avaliacoes (
  id uuid primary key default gen_random_uuid(),
  nota int not null check (nota between 1 and 5),
  comentario text not null check (char_length(comentario) between 1 and 500),
  dispositivo text not null unique,
  criado_em timestamptz not null default now(),
  ip_hash text,
  visivel boolean not null default true  -- false = comentário ocultado pela moderação
);
-- Sem políticas: ninguém lê nem grava direto, só pelas funções abaixo.
alter table public.avaliacoes enable row level security;
revoke all on public.avaliacoes from anon, authenticated;

create function public.enviar_avaliacao(p_nota int, p_comentario text, p_dispositivo text)
returns void language plpgsql security definer set search_path = public as $$
declare h json := current_setting('request.headers', true)::json;
  ip text := md5(coalesce(h->>'cf-connecting-ip', h->>'x-forwarded-for', ''));
begin
  if p_nota is null or p_nota not between 1 and 5
     or p_comentario is null or char_length(trim(p_comentario)) not between 1 and 500
     or p_dispositivo is null or p_dispositivo !~ '^[a-f0-9]{32}$' then
    raise exception 'Confira a nota e o comentário.';
  end if;
  if p_comentario ~* '(https?://|www\.)' then raise exception 'Links não são permitidos.'; end if;
  perform pg_advisory_xact_lock(423);
  if (select count(*) from avaliacoes where ip_hash = ip and criado_em > now() - interval '1 hour') >= 5
     or (select count(*) from avaliacoes where criado_em > now() - interval '1 hour') >= 60 then
    raise exception 'Muitos envios agora. Tente mais tarde.';
  end if;
  insert into avaliacoes (nota, comentario, dispositivo, ip_hash)
  values (p_nota, trim(p_comentario), p_dispositivo, ip);
end $$;

create function public.listar_avaliacoes()
returns table (nota int, comentario text, criado_em timestamptz)
language sql security definer set search_path = public as
$$ select nota, comentario, criado_em from avaliacoes where visivel order by criado_em desc limit 50 $$;

create function public.minha_avaliacao(p_dispositivo text)
returns table (nota int, comentario text, criado_em timestamptz)
language sql security definer set search_path = public as
$$ select nota, comentario, criado_em from avaliacoes where dispositivo = p_dispositivo $$;

create function public.resumo_avaliacoes()
returns json language sql security definer set search_path = public as $$
  select json_build_object('total', coalesce(sum(q), 0), 'media', coalesce(sum(nota*q)/nullif(sum(q),0), 0),
    'distribuicao', coalesce(json_object_agg(nota, q), '{}'::json))
  from (select nota, count(*) q from avaliacoes group by nota) t $$;

grant execute on function public.enviar_avaliacao, public.listar_avaliacoes,
  public.minha_avaliacao, public.resumo_avaliacoes to anon;
