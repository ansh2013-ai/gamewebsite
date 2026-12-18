-- Campfire sign-in log. Owners can read these records in Supabase.
create table if not exists public.viwer_comed (
  id uuid primary key default gen_random_uuid(),
  email text not null check (char_length(email) between 3 and 320 and position('@' in email) > 1),
  name text not null check (char_length(trim(name)) between 1 and 24),
  auth_user_id uuid unique references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);
alter table public.viwer_comed add column if not exists auth_user_id uuid references auth.users(id) on delete cascade;
update public.viwer_comed set email = lower(trim(email));
create unique index if not exists viwer_comed_email_unique on public.viwer_comed (email);
create unique index if not exists viwer_comed_email_lower_unique on public.viwer_comed (lower(trim(email)));
create unique index if not exists viwer_comed_auth_user_unique on public.viwer_comed (auth_user_id) where auth_user_id is not null;
alter table public.viwer_comed enable row level security;
grant insert on public.viwer_comed to anon;
do $$ begin
  create policy "Visitors can record sign-ins" on public.viwer_comed for insert to anon with check (true);
exception when duplicate_object then null;
end $$;

-- Private admin and email-block records. Only Edge Functions use the service role to read/write these tables.
create table if not exists public._blocked_emails (
  email text primary key,
  blocked_at timestamptz not null default now()
);
create table if not exists public._admin_sessions (
  token_hash text primary key,
  expires_at timestamptz not null
);
create table if not exists public._admin_login_attempts (
  ip text primary key,
  window_started timestamptz not null,
  attempts integer not null default 0 check (attempts between 0 and 8)
);
alter table public._blocked_emails enable row level security;
alter table public._admin_sessions enable row level security;
alter table public._admin_login_attempts enable row level security;
revoke all on public._blocked_emails, public._admin_sessions, public._admin_login_attempts from anon, authenticated;
grant all on public._blocked_emails, public._admin_sessions, public._admin_login_attempts to service_role;
revoke insert on public.viwer_comed from anon, authenticated;
grant all on public.viwer_comed to service_role;

-- Public story images, capped at 8 MB and limited to common image formats.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('story-images', 'story-images', true, 8388608, array['image/jpeg','image/png','image/webp','image/gif'])
on conflict (id) do update set public = excluded.public, file_size_limit = excluded.file_size_limit, allowed_mime_types = excluded.allowed_mime_types;

create table if not exists public.stories (
  id uuid primary key default gen_random_uuid(),
  author_name text not null check (char_length(trim(author_name)) between 1 and 24),
  caption text not null check (char_length(trim(caption)) between 1 and 180),
  image_path text not null unique,
  delete_token text not null check (char_length(delete_token) >= 40),
  created_at timestamptz not null default now()
);
alter table public.stories enable row level security;
revoke all on public.stories from anon, authenticated;
grant select (id, author_name, caption, image_path, created_at) on public.stories to anon, authenticated;
grant insert (author_name, caption, image_path, delete_token) on public.stories to anon, authenticated;
do $$ begin
  create policy "Anyone can read stories" on public.stories for select to anon, authenticated using (true);
exception when duplicate_object then null;
end $$;
do $$ begin
  create policy "Anyone can publish stories" on public.stories for insert to anon, authenticated
    with check (char_length(trim(author_name)) between 1 and 24 and char_length(trim(caption)) between 1 and 180 and char_length(delete_token) >= 40);
exception when duplicate_object then null;
end $$;
do $$ begin
  create policy "Anyone can upload story images" on storage.objects for insert to anon, authenticated with check (bucket_id = 'story-images');
exception when duplicate_object then null;
end $$;

-- Member chat messages. Messages are read through the app and inserted only by the member-access Edge Function.
create table if not exists public.messages (
  id uuid primary key default gen_random_uuid(),
  author_name text not null check (char_length(trim(author_name)) between 1 and 24),
  body text not null check (char_length(trim(body)) between 1 and 500),
  user_id uuid references auth.users(id) on delete set null,
  created_at timestamptz not null default now()
);
alter table public.messages add column if not exists user_id uuid references auth.users(id) on delete set null;
alter table public.messages enable row level security;
revoke all on public.messages from anon, authenticated;
grant select (id, author_name, body, created_at) on public.messages to anon, authenticated;
grant all on public.messages to service_role;
do $$ begin
  create policy "Anyone can read squad messages" on public.messages for select to anon, authenticated using (true);
exception when duplicate_object then null;
end $$;
do $$ begin
  alter publication supabase_realtime add table public.messages;
exception when duplicate_object then null;
end $$;

-- The delete-story Supabase Edge Function verifies the private token, deletes the image through the Storage API, then removes the story row.
