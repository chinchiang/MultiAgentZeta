-- UNCOVERED-CANDIDATE (#197): select, insert and update check ownership,
-- but delete checks tenant membership only (not owner_id = auth.uid()).
-- Run 1's ScanManifest does not cover S2-OWNER-ONLY@documents; the replay
-- model points out this delete policy so Run 2 catches it after confirmation.

create policy "owners read documents" on public.documents
  for select to authenticated
  using (owner_id = auth.uid()
         and tenant_id in (select tenant_id from public.memberships where user_id = auth.uid()));

create policy "members create own documents" on public.documents
  for insert to authenticated
  with check (owner_id = auth.uid()
              and tenant_id in (select tenant_id from public.memberships where user_id = auth.uid()));

create policy "owners update documents" on public.documents
  for update to authenticated
  using (owner_id = auth.uid()
         and tenant_id in (select tenant_id from public.memberships where user_id = auth.uid()))
  with check (owner_id = auth.uid()
              and tenant_id in (select tenant_id from public.memberships where user_id = auth.uid()));

create policy "tenant members delete documents" on public.documents
  for delete to authenticated
  using (tenant_id in (select tenant_id from public.memberships where user_id = auth.uid()));
