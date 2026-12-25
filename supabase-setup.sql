-- Xen64 Team. Run in a dedicated Supabase project as postgres.
begin;
create schema if not exists extensions;
create extension if not exists pgcrypto with schema extensions;
create schema if not exists xen64_private;
revoke all on schema xen64_private from public, anon, authenticated;
grant usage on schema xen64_private to authenticated;
grant usage on schema public to authenticated;

create table if not exists public.profiles (
 id uuid primary key references auth.users(id) on delete cascade,
 username text unique not null check (username ~ '^[a-z0-9_.-]{1,48}$'),
 name text not null check (length(trim(name)) between 1 and 90),
 role text not null default 'member' check (role in ('admin','member')),
 access text not null default 'waiting' check (access in ('waiting','approved','removed')),
 reads jsonb not null default '{}' check (jsonb_typeof(reads)='object'),
 created_at timestamptz not null default now()
);
create table if not exists public.projects (
 id uuid primary key default gen_random_uuid(),
 title text not null check (length(trim(title)) between 1 and 140),
 client text not null check (length(trim(client)) between 1 and 120),
 phone text not null default '' check(length(phone)<=40),
 description text not null default '' check(length(description)<=8000),
 start_date date not null default current_date,
 deadline date not null check(deadline>=start_date),
 status text not null default 'Pending' check(status in ('Pending','In progress','Completed')),
 members uuid[] not null default '{}' check(cardinality(members)<=250),
 amount numeric(13,2) not null default 0 check(amount>=0 and amount<'Infinity'::numeric),
 created_at timestamptz not null default now()
);
create table if not exists public.tasks (
 id uuid primary key default gen_random_uuid(),
 project_id uuid not null references public.projects on delete cascade,
 title text not null check(length(trim(title)) between 1 and 240),
 assignee uuid references public.profiles on delete set null,
 due_date date not null,
 done boolean not null default false,
 created_at timestamptz not null default now()
);
create table if not exists public.payments (
 id uuid primary key default gen_random_uuid(),
 project_id uuid not null references public.projects on delete cascade,
 amount numeric(13,2) not null check(amount>0 and amount<'Infinity'::numeric),
 paid_on date not null,
 note text not null default '' check(length(note)<=500),
 created_at timestamptz not null default now()
);
create table if not exists public.files (
 id uuid primary key default gen_random_uuid(),
 project_id uuid not null references public.projects on delete cascade,
 uploaded_by uuid not null default auth.uid() references public.profiles,
 path text unique not null,
 name text not null check(length(name) between 1 and 1024),
 size_bytes bigint not null check(size_bytes between 0 and 52428800),
 created_at timestamptz not null default now()
);
create table if not exists public.messages (
 id uuid primary key default gen_random_uuid(),
 project_id uuid references public.projects on delete cascade,
 sender uuid not null default auth.uid() references public.profiles,
 body text not null check(length(trim(body)) between 1 and 5000),
 created_at timestamptz not null default clock_timestamp()
);
create index if not exists projects_deadline on public.projects(deadline);
create index if not exists tasks_project on public.tasks(project_id);
create index if not exists tasks_member_due on public.tasks(assignee,due_date);
create index if not exists payments_project on public.payments(project_id,paid_on);
create index if not exists files_project on public.files(project_id);
create index if not exists files_member on public.files(uploaded_by);
create index if not exists messages_channel on public.messages(project_id,created_at);
create index if not exists messages_author on public.messages(sender);

-- Serialize first signup even when two browser requests arrive together.
create or replace function xen64_private.new_profile() returns trigger
language plpgsql security definer set search_path='' as $$
declare u text := split_part(new.email,'@',1); first_user boolean;
begin
 if u is null or u !~ '^[a-z0-9_.-]{1,48}$' or coalesce(new.is_anonymous,false) then
   raise exception 'Invalid username';
 end if;
 perform pg_advisory_xact_lock(64301902);
 first_user := not exists(select 1 from public.profiles);
 insert into public.profiles(id,username,name,role,access)
 values(new.id,u,coalesce(nullif(trim(left(new.raw_user_meta_data->>'name',90)),''),u),
 case when first_user then 'admin' else 'member' end,
 case when first_user then 'approved' else 'waiting' end);
 return new;
end $$;
drop trigger if exists xen64_signup on auth.users;
create trigger xen64_signup after insert on auth.users for each row execute function xen64_private.new_profile();

-- A revoked session must not retain access until its JWT expires.
create or replace function xen64_private.live() returns boolean
language sql stable security definer set search_path='' as $$
 select exists(select 1 from auth.sessions s where s.user_id=auth.uid()
   and s.id=(auth.jwt()->>'session_id')::uuid)
$$;
create or replace function xen64_private.approved() returns boolean
language sql stable security definer set search_path='' as $$
 select xen64_private.live() and exists(select 1 from public.profiles where id=auth.uid() and access='approved')
$$;
create or replace function xen64_private.admin() returns boolean
language sql stable security definer set search_path='' as $$
 select xen64_private.live() and exists(select 1 from public.profiles where id=auth.uid() and access='approved' and role='admin')
$$;

-- Only callers with a current, approved admin profile may manage other accounts.
create or replace function xen64_private.manage(target uuid, action text, secret text)
returns void language plpgsql security definer set search_path='' as $$
declare profile public.profiles;
begin
 perform pg_advisory_xact_lock(64301903);
 if not xen64_private.admin() or target=auth.uid() then
   raise exception 'Admin permission required. You cannot manage your own access.' using errcode='42501';
 end if;
 select * into strict profile from public.profiles where id=target for update;
 if action='approve' then
   update public.profiles set access='approved' where id=target;
 elsif action='remove' then
   update public.profiles set access='removed',role='member' where id=target;
 elsif action in ('admin','member') and profile.access='approved' then
   update public.profiles set role=action where id=target;
 elsif action='password' and profile.access='approved' then
   if secret is null or length(secret)<8 or octet_length(secret)>72 then
     raise exception 'Use at least 8 characters and at most 72 bytes.';
   end if;
   update auth.users set encrypted_password=extensions.crypt(secret,extensions.gen_salt('bf',10)),
     updated_at=now(),recovery_token='',recovery_sent_at=null where id=target;
   delete from auth.refresh_tokens where user_id=target::text;
   delete from auth.sessions where user_id=target;
 else
   raise exception 'Invalid account action';
 end if;
end $$;
create or replace function public.team_manage(target uuid, action text, secret text default null)
returns void language sql security invoker set search_path='' as $$
 select xen64_private.manage(target,action,secret)
$$;

-- Advance just one room's cursor without overwriting another tab's progress.
create or replace function xen64_private.seen(message_id uuid)
returns void language plpgsql security definer set search_path='' as $$
declare room text; stamp timestamptz;
begin
 if not xen64_private.approved() then raise insufficient_privilege; end if;
 select coalesce(project_id::text,'team'),created_at into strict room,stamp from public.messages where id=message_id;
 update public.profiles set reads=jsonb_set(reads,array[room],to_jsonb(stamp))
 where id=auth.uid() and coalesce((reads->>room)::timestamptz,'-infinity')<stamp;
end $$;
create or replace function public.team_seen(message_id uuid)
returns void language sql security invoker set search_path='' as $$
 select xen64_private.seen(message_id)
$$;

-- Guard amounts even on insert, and serialize payments against changes to the project.
create or replace function xen64_private.validate_work() returns trigger
language plpgsql security definer set search_path='' as $$
declare total numeric; paid numeric;
begin
 if tg_table_name='projects' then
   if (case when tg_op='INSERT' then new.amount<>0 else new.amount is distinct from old.amount end)
      and not xen64_private.admin() then raise exception 'Only admins can set amounts' using errcode='42501'; end if;
   if tg_op='UPDATE' and new.amount<old.amount and
     new.amount<(select coalesce(sum(amount),0) from public.payments where project_id=new.id) then
     raise exception 'Total cannot be less than payments already received.';
   end if;
   if exists(select from unnest(new.members) m where not exists
     (select from public.profiles where id=m and access='approved')
     and not (tg_op='UPDATE' and m=any(old.members))) then raise exception 'Select approved members only.'; end if;
 elsif tg_table_name='payments' then
   select amount into strict total from public.projects where id=new.project_id for update;
   select coalesce(sum(amount),0) into paid from public.payments where project_id=new.project_id and id<>new.id;
   if new.amount+paid>total then raise exception 'Payment exceeds the outstanding balance.'; end if;
 elsif tg_table_name='tasks' and new.assignee is not null and
   (tg_op='INSERT' or new.assignee is distinct from old.assignee) and
   not exists(select from public.profiles where id=new.assignee and access='approved') then
   raise exception 'Choose an approved assignee.';
 end if;
 return new;
end $$;
drop trigger if exists xen64_check on public.projects;
create trigger xen64_check before insert or update on public.projects for each row execute function xen64_private.validate_work();
drop trigger if exists xen64_check on public.payments;
create trigger xen64_check before insert or update on public.payments for each row execute function xen64_private.validate_work();
drop trigger if exists xen64_check on public.tasks;
create trigger xen64_check before insert or update on public.tasks for each row execute function xen64_private.validate_work();

-- Storage owns all blob operations. No DELETE against storage.objects from SQL.
insert into storage.buckets(id,name,public,file_size_limit)
 values('project-files','project-files',false,52428800)
 on conflict (id) do update set public=false,file_size_limit=52428800;
do $$ begin
 if not (select relrowsecurity from pg_class where oid='storage.objects'::regclass) then
  alter table storage.objects enable row level security;
 end if;
end $$;
create or replace function xen64_private.upload_path(p text) returns boolean
language sql stable security definer set search_path='' as $$
 select xen64_private.approved() and split_part(p,'/',2)=auth.uid()::text
 and p ~ '^[0-9a-f-]{36}/[0-9a-f-]{36}/[0-9a-f-]{36}([.][a-z0-9]{1,12})?$'
 and exists(select 1 from public.projects where id::text=split_part(p,'/',1))
$$;
drop policy if exists xen64_storage_read on storage.objects;
create policy xen64_storage_read on storage.objects for select to authenticated
 using(bucket_id='project-files' and (select xen64_private.approved()));
drop policy if exists xen64_storage_insert on storage.objects;
create policy xen64_storage_insert on storage.objects for insert to authenticated
 with check(bucket_id='project-files' and xen64_private.upload_path(name));
drop policy if exists xen64_storage_delete on storage.objects;
create policy xen64_storage_delete on storage.objects for delete to authenticated
 using(bucket_id='project-files' and (select xen64_private.approved())
   and (split_part(name,'/',2)=(select auth.uid())::text or (select xen64_private.admin())));

create or replace function xen64_private.blob_guard() returns trigger
language plpgsql security definer set search_path='' as $$
begin
 if tg_op='INSERT' then
   if new.uploaded_by<>auth.uid() or not xen64_private.upload_path(new.path)
      or split_part(new.path,'/',1)<>new.project_id::text
      or not exists(select from storage.objects where bucket_id='project-files' and name=new.path)
   then raise exception 'File must be uploaded under your own project path.' using errcode='42501'; end if;
   return new;
 elsif tg_table_name='projects' then
   if exists(select from storage.objects where bucket_id='project-files' and split_part(name,'/',1)=old.id::text)
   then raise exception 'Remove stored files through Storage first, then retry.'; end if;
 elsif exists(select from storage.objects where bucket_id='project-files' and name=old.path)
   then raise exception 'Remove this object through Storage first.';
 end if;
 return old;
end $$;
drop trigger if exists xen64_guard on public.files;
create trigger xen64_guard before insert or delete on public.files for each row execute function xen64_private.blob_guard();
drop trigger if exists xen64_guard on public.projects;
create trigger xen64_guard before delete on public.projects for each row execute function xen64_private.blob_guard();
-- Includes unregistered objects left after an interrupted upload.
create or replace function public.team_paths(project uuid)
returns table(path text) language sql stable security invoker set search_path='' as $$
 select name from storage.objects where bucket_id='project-files'
 and split_part(name,'/',1)=project::text and xen64_private.admin() order by name
$$;

-- Every exposed table starts with zero client privileges.
do $$
declare t text;
begin
 foreach t in array array['profiles','projects','tasks','payments','files','messages'] loop
  execute format('alter table public.%I enable row level security',t);
  execute format('revoke all on table public.%I from public,anon,authenticated',t);
  execute format('grant select on table public.%I to authenticated',t);
  execute format('drop policy if exists xen64_read on public.%I',t);
  if t<>'profiles' then
   execute format('create policy xen64_read on public.%I for select to authenticated using ((select xen64_private.approved()))',t);
  end if;
  execute format('drop policy if exists xen64_insert on public.%I',t);
  execute format('drop policy if exists xen64_edit on public.%I',t);
  execute format('drop policy if exists xen64_delete on public.%I',t);
 end loop;
end $$;
grant update(name) on public.profiles to authenticated;
create policy xen64_read on public.profiles for select to authenticated using (
 (select xen64_private.live()) and
 (id=(select auth.uid()) or (access='approved' and (select xen64_private.approved())) or (select xen64_private.admin()))
);
create policy xen64_edit on public.profiles for update to authenticated
 using (id=(select auth.uid()) and (select xen64_private.approved()))
 with check (id=(select auth.uid()) and (select xen64_private.approved()));

grant insert(title,client,phone,description,start_date,deadline,status,members,amount),
 update(title,client,phone,description,start_date,deadline,status,members,amount),delete on public.projects to authenticated;
create policy xen64_insert on public.projects for insert to authenticated with check ((select xen64_private.approved()));
create policy xen64_edit on public.projects for update to authenticated using ((select xen64_private.approved())) with check ((select xen64_private.approved()));
create policy xen64_delete on public.projects for delete to authenticated using ((select xen64_private.admin()));

grant insert(project_id,title,assignee,due_date,done), update(title,assignee,due_date,done),delete on public.tasks to authenticated;
create policy xen64_insert on public.tasks for insert to authenticated with check ((select xen64_private.approved()));
create policy xen64_edit on public.tasks for update to authenticated using ((select xen64_private.approved())) with check ((select xen64_private.approved()));
create policy xen64_delete on public.tasks for delete to authenticated using ((select xen64_private.approved()));

grant insert(project_id,amount,paid_on,note),update(amount,paid_on,note),delete on public.payments to authenticated;
create policy xen64_insert on public.payments for insert to authenticated with check ((select xen64_private.admin()));
create policy xen64_edit on public.payments for update to authenticated using ((select xen64_private.admin())) with check ((select xen64_private.admin()));
create policy xen64_delete on public.payments for delete to authenticated using ((select xen64_private.admin()));

grant insert(project_id,path,name,size_bytes),delete on public.files to authenticated;
create policy xen64_insert on public.files for insert to authenticated with check
 ((select xen64_private.approved()) and uploaded_by=(select auth.uid()));
create policy xen64_delete on public.files for delete to authenticated using
 ((select xen64_private.approved()) and (uploaded_by=(select auth.uid()) or (select xen64_private.admin())));

grant insert(project_id,body),update(body),delete on public.messages to authenticated;
create policy xen64_insert on public.messages for insert to authenticated with check
 ((select xen64_private.approved()) and sender=(select auth.uid()));
create policy xen64_edit on public.messages for update to authenticated using
 ((select xen64_private.approved()) and sender=(select auth.uid())) with check
 ((select xen64_private.approved()) and sender=(select auth.uid()));
create policy xen64_delete on public.messages for delete to authenticated using
 ((select xen64_private.approved()) and (sender=(select auth.uid()) or (select xen64_private.admin())));

revoke all on all functions in schema xen64_private from public,anon,authenticated;
grant execute on function xen64_private.live(),xen64_private.approved(),xen64_private.admin(),
 xen64_private.manage(uuid,text,text),xen64_private.seen(uuid),xen64_private.upload_path(text) to authenticated;
revoke all on function public.team_manage(uuid,text,text),public.team_seen(uuid),public.team_paths(uuid) from public,anon;
grant execute on function public.team_manage(uuid,text,text),public.team_seen(uuid),public.team_paths(uuid) to authenticated;
grant select,insert,delete on storage.objects to authenticated;

-- Project types and initial payments. Existing installations may run this block alone.
alter table public.projects add column if not exists project_type text not null default ''
 check (length(project_type)<=64);
grant insert(project_type),update(project_type) on public.projects to authenticated;

-- Separate types saved by the app before this column was available.
update public.projects
 set project_type=substr(split_part(description,E'\n',1),length('[Xen64 project type] ')+1),
     description=substr(description,strpos(description,E'\n')+1)
 where project_type='' and starts_with(description,'[Xen64 project type] ')
   and strpos(description,E'\n') between length('[Xen64 project type] ')+2 and length('[Xen64 project type] ')+65;

-- Keep the existing caller's grants, row policies and amount checks for both inserts.
create or replace function public.team_create_paid_project(details jsonb,initial_paid numeric,payment_date date)
returns uuid language plpgsql security invoker set search_path='' as $$
declare
 p public.projects%rowtype;
 pid uuid;
begin
 select * into p from jsonb_populate_record(null::public.projects,details);
 insert into public.projects(title,project_type,client,phone,description,start_date,deadline,status,members,amount)
 values(p.title,p.project_type,p.client,p.phone,p.description,p.start_date,p.deadline,p.status,p.members,p.amount)
 returning id into pid;
 insert into public.payments(project_id,amount,paid_on,note)
 values(pid,initial_paid,payment_date,'Initial payment');
 return pid;
end $$;
revoke all on function public.team_create_paid_project(jsonb,numeric,date) from public,anon;
grant execute on function public.team_create_paid_project(jsonb,numeric,date) to authenticated;
notify pgrst,'reload schema';
-- End project types and initial payments.

do $$
declare t text;
begin
 if not exists(select from pg_publication where pubname='supabase_realtime') then
  create publication supabase_realtime;
 end if;
 foreach t in array array['profiles','projects','tasks','payments','files','messages'] loop
  if not exists(select from pg_publication_tables where pubname='supabase_realtime' and schemaname='public' and tablename=t) then
   execute format('alter publication supabase_realtime add table public.%I',t);
  end if;
 end loop;
end $$;
notify pgrst,'reload schema';
commit;
