-- Priyo Muhurto: secure admin order management
-- Run this file in Supabase Dashboard > SQL Editor as project owner.

alter table public.orders
  add column if not exists status text not null default 'Pending';

alter table public.orders
  drop constraint if exists orders_status_allowed;

alter table public.orders
  add constraint orders_status_allowed
  check (status in ('Pending', 'Confirmed', 'Processing', 'Shipped', 'Delivered', 'Cancelled'));

alter table public.orders
  add column if not exists user_id uuid references auth.users(id) on delete set null;

alter table public.orders enable row level security;

-- Checkout requires a signed-in customer. Do not permit anonymous order inserts.
revoke insert on table public.orders from anon;
grant insert, select, update on table public.orders to authenticated;

drop policy if exists "pm_customers_insert_orders" on public.orders;
drop policy if exists "pm_authenticated_insert_own_orders" on public.orders;

create policy "pm_authenticated_insert_own_orders"
  on public.orders for insert
  to authenticated
  with check (
    user_id = auth.uid()
    or (auth.jwt() -> 'app_metadata' ->> 'role') = 'admin'
  );

-- Only authenticated users with the server-managed app_metadata role=admin
-- may read or update all orders. Customers can read only their own orders.
drop policy if exists "pm_admin_read_orders" on public.orders;
create policy "pm_admin_read_orders"
  on public.orders for select
  to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');

drop policy if exists "pm_admin_update_orders" on public.orders;
create policy "pm_admin_update_orders"
  on public.orders for update
  to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin')
  with check ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');

-- After creating your admin user in Authentication > Users, run this
-- separately after replacing the email with your actual admin email:
--
-- update auth.users
-- set raw_app_meta_data = coalesce(raw_app_meta_data, '{}'::jsonb)
--   || jsonb_build_object('role', 'admin')
-- where email = 'YOUR_ADMIN_EMAIL';
--
-- Then sign in again on the website so the new role is included in the JWT.
-- Never put a Supabase service_role key or an admin password in website code.
