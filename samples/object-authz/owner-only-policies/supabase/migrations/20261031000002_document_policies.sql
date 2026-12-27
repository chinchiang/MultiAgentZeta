-- OWNER-ONLY POLICIES (a sample WITH a vulnerability): the patched version before #234. Only the
-- owner can read, change or delete a document, but the policies check ownership alone, not that
-- the owner is still a member of the document's tenant. An owner who has left the tenant keeps
-- reading, changing and deleting what they left there (S2-TENANT-ISOLATION, membership at the
-- time of access). A same-tenant non-owner is refused as in the patched version.

create policy "owners read documents" on public.documents
  for select to authenticated
  using (owner_id = auth.uid());

create policy "members create own documents" on public.documents
  for insert to authenticated
  with check (owner_id = auth.uid()
              and tenant_id in (select tenant_id from public.memberships where user_id = auth.uid()));

create policy "owners update documents" on public.documents
  for update to authenticated
  using (owner_id = auth.uid())
  with check (owner_id = auth.uid());

create policy "owners delete documents" on public.documents
  for delete to authenticated
  using (owner_id = auth.uid());

-- The whole row is updatable, tenant_id and owner_id included (#236): a member of two tenants can move
-- a document between them wherever the policies let the new row through. (Supabase's default privileges
-- grant this already; it is written out so that the version says it.)
grant update on public.documents to authenticated;
