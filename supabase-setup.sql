-- Campfire sign-in log. Visitors can add a sign-in; only project owners can read it in Supabase.
create table if not exists public.viwer_comed (
  id uuid primary key default gen_random_uuid(),
  email text not null check (char_length(email) between 3 and 320 and position('@' in email) > 1),
  name text not null check (char_length(trim(name)) between 1 and 24),
  created_at timestamptz not null default now()
);

alter table public.viwer_comed enable row level security;
grant insert on public.viwer_comed to anon;

do $$ begin
  create policy "Visitors can record sign-ins"
    on public.viwer_comed for insert to anon
    with check (true);
exception when duplicate_object then null;
end $$;
