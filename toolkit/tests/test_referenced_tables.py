"""#230: a database slice carries the tables its policies read after FROM or JOIN, one level, with their row level
security and policies, and says what it could not read (〈定義：審查任務的單位〉 被引用的表, TK-REV-003, TK-ARC-004).
Expected values are written from the definition and the migrations of samples/object-authz."""
import json
import unittest

from toolkit import adapters, extract, inventory, model_review
from toolkit.tests.test_model_review import SAMPLES
from toolkit.tests.test_model_review_path import REQUIREMENTS, blocks, output

VERSIONS = ('vulnerable', 'patched', 'legit', 'lax-update-policy', 'leaky-denial', 'side-effect-on-denial',
            'uncovered-candidate', 'owner-only-policies')
SHARES = 'supabase/migrations/20261031000001_schema.sql'


def slice_for(inv, table):
    return model_review.slice_of({'kind': 'database', 'id': f'database:{table}', 'unit': table}, inv)


def inventory_of(sql, path='supabase/migrations/001.sql'):
    return inventory.inventory({path: sql})


TABLES = '''
create table public.a (id int, b_id int);
create table public.b (id int, c_id int);
create table public.c (id int);
alter table public.a enable row level security;
alter table public.b enable row level security;
'''


class TheTablesAConditionReads(unittest.TestCase):
    def test_a_table_after_from_or_join_is_read_each_once_in_the_order_first_read(self):
        cases = (
            ('id in (select document_id from public.document_shares)', ['public.document_shares']),
            ('exists (select 1 from public.a x join public.b on x.id = b.id)', ['public.a', 'public.b']),
            ('exists (select 1 FROM public.a) and exists (select 1 from public.a)', ['public.a']),
            ('exists (select from (select 1 from public.c) s)', ['public.c']),  # the subquery's own FROM
            ('exists (select 1 from "Public"."Docs")', ['Public.Docs']),  # quoted: as written
            ('exists (select 1 from Public . Docs)', ['public.docs']),  # unquoted: folded
            ('exists (select 1 from (public.a join public.b on true))', ['public.a', 'public.b']),  # a nested join
            ('exists (select 1 from public.a x join (select 1 from public.b) y on true)', ['public.a', 'public.b']),
            ('exists (select 1 from only public.a)', ['public.a']),
            ('exists (select 1 from lateral (select 1 from public.b) s)', ['public.b']),
            ('exists (select 1 from (values (1)) v)', []),
            ('exists (with q as (select 1 from public.a) select 1 from (table public.b) t)', ['public.a', 'public.b']),
            ('id in (table public.ids)', ['public.ids']),  # TABLE name, with no FROM
            ('exists (select 1 from public.a union table public.b)', ['public.a', 'public.b']),
            ('exists (select 1 from public.a intersect table public.b)', ['public.a', 'public.b']),
            ('exists (with q as (select 1) table public.b)', ['public.b']),
            ('exists (values (1) union table public.b)', ['public.b']),
            ('a is not distinct\n from b', []),
        )
        for condition, tables in cases:
            with self.subTest(condition=condition):
                self.assertEqual(extract.referenced_tables(condition), (tables, []))

    def test_a_from_that_reads_no_table_is_passed_over(self):
        for condition in ('a is distinct from b', 'a is not distinct from b', "name = 'from public.z'",
                          '"from" = 1', 'x = $$ join public.z $$', None, ''):
            with self.subTest(condition=condition):
                self.assertEqual(extract.referenced_tables(condition), ([], []))

    def test_what_it_cannot_read_is_said_without_the_conditions_text(self):
        long_name = 'x' * 64
        cases = (
            ('x in (select y from memberships)', [], ['FROM is followed by a name without a schema: a table it cannot place, or no table']),
            ('x in (select y from public.a join memberships on true)', ['public.a'],
             ['JOIN is followed by a name without a schema: a table it cannot place, or no table']),
            ('extract(year from created_at) > 1', [], ['FROM is followed by a name without a schema: a table it cannot place, or no table']),
            ('trim(both from x) = y', [], ['FROM is followed by a name without a schema: a table it cannot place, or no table']),
            ('substring(x from 2) = y', [], ['FROM is not followed by a table name']),
            # FROM (WITH ...) is a subquery; the WITH query's name after its own FROM cannot be placed
            ('exists (select 1 from (with q as (select 1 from public.a) select 1 from q) s)', ['public.a'], ['FROM is followed by a name without a schema: a table it cannot place, or no table']),
            ('exists (select 1 from rows from (public.f()) r)', [], ['FROM is followed by a function, not a table']),
            ('exists (select 1 from public.f(1))', [], ['FROM is followed by a function, not a table']),
            ('exists (select 1 from public.a join public.f(1) on true)', ['public.a'], ['JOIN is followed by a function, not a table']),
            ('exists (select 1 from lateral public.f(1))', [], ['FROM is followed by a function, not a table']),
            ('exists (select 1 from ((public.a)))', [], ['FROM is followed by a parenthesis the rule does not read']),
            ('exists (select 1 from public.a join ((public.b)) on true)', ['public.a'], ['JOIN is followed by a parenthesis the rule does not read']),
            ('exists (select 1 from db.public.a)', [], ['a table after FROM has a name of more than two parts']),
            (f'exists (select 1 from public.{long_name})', [], ['a table after FROM has a name longer than PostgreSQL keeps']),
            ('exists (select 1 from ;)', [], ['FROM is not followed by a table name']),
            ("x = 'never closed", [], ['a string or quoted name in the condition is never closed']),
        )
        for condition, tables, unread in cases:
            with self.subTest(condition=condition):
                self.assertEqual(extract.referenced_tables(condition), (tables, unread))

    def test_a_from_that_lists_more_than_one_item_is_said_however_the_items_are_written(self):
        for condition, tables in (
                ('exists (select 1 from public.a, public.b)', ['public.a']),
                ('exists (select 1 from public.a x, public.b)', ['public.a']),
                ('exists (select 1 from public.a "X", public.b)', ['public.a']),
                ('exists (select 1 from public.a as "X", public.b)', ['public.a']),
                ('exists (select 1 from public.a x(c1, c2), public.b)', ['public.a']),
                ('exists (select 1 from public.a tablesample system (10), public.b)', ['public.a']),
                ('exists (select 1 from public.a x join public.c on true, public.b)', ['public.a', 'public.c']),
                ('exists (select 1 from public.a join public.c using (id), public.b)', ['public.a', 'public.c'])):
            with self.subTest(condition=condition):
                self.assertEqual(extract.referenced_tables(condition), (tables, ['FROM lists more than one item: only the first, and those after JOIN, are read']))

    def test_a_comma_in_a_function_or_after_the_from_clause_is_no_list(self):
        for condition in ('exists (select 1 from public.a where x in (1, 2))',
                          'exists (select 1 from public.a group by x, y)',
                          'exists (select 1 from public.a order by x, y)',
                          'exists (select coalesce(x, y) from public.a)',
                          "exists (select 1 from public.a where x = 'a, b')"):
            with self.subTest(condition=condition):
                self.assertEqual(extract.referenced_tables(condition), (['public.a'], []))

    def test_a_long_or_deep_condition_is_read_whole(self):
        # each FROM is read in one pass over the condition: 2000 of them, or 1000 nested in one another
        flat = ' or '.join(['exists (select 1 from public.a, public.b)'] * 2000)
        tables, unread = extract.referenced_tables(flat)
        self.assertEqual((tables, len(unread)), (['public.a'], 2000))
        deep = 'true'
        for _ in range(1000):
            deep = f'exists (select 1 from public.a join public.b on {deep})'
        self.assertEqual(extract.referenced_tables(deep), (['public.a', 'public.b'], []))

    def test_where_after_the_table_is_no_list(self):
        self.assertEqual(extract.referenced_tables('x in (select y from public.a where z in (1, 2))'), (['public.a'], []))


class TheSampleSlice(unittest.TestCase):
    def test_every_version_gives_documents_the_shares_policy_that_holds_the_tenant_condition(self):
        for version in VERSIONS:
            with self.subTest(version=version):
                inv = inventory.inventory(extract.read_migrations(SAMPLES / version))
                sl = slice_for(inv, 'public.documents')
                self.assertEqual([t['table'] for t in sl['referenced_tables']],
                                 ['public.document_shares', 'public.memberships'])
                shares = sl['referenced_tables'][0]
                self.assertIs(shares['rls_enabled'], True)
                self.assertEqual([(p['name'], p['source']) for p in shares['policies']],
                                 [("members read their tenants' shares", {'file': SHARES, 'line': 51})])
                self.assertIn('tenant_id in (select tenant_id from public.memberships', shares['policies'][0]['using'])
                self.assertEqual(sl['unresolved_references'], [])
                self.assertEqual(sl['referenced_tables_note'], model_review.REFERENCED_NOTE)
                self.assertEqual(sl['references_rule'], extract.REFERENCES_RULE)
                self.assertNotIn('public.documents', [t['table'] for t in sl['referenced_tables']])

    def test_a_table_whose_policies_read_no_other_has_none_and_no_note(self):
        inv = inventory.inventory(extract.read_migrations(SAMPLES / 'patched'))
        sl = slice_for(inv, 'public.announcements')
        self.assertEqual((sl['referenced_tables'], sl['unresolved_references']), ([], []))
        self.assertNotIn('referenced_tables_note', sl)

    def test_the_review_request_carries_them(self):
        inv = inventory.inventory(extract.read_migrations(SAMPLES / 'patched'))
        inv['items'] = [i for i in inv['items'] if i.get('ref') == 'public.documents']
        adapter = adapters.Replay({'database:public.documents': blocks(output())})
        model_review.review(inv, extract.read_migrations(SAMPLES / 'patched'), REQUIREMENTS, adapter,
                            data_context='public_approved_sample')
        sent = adapter.requests[0]['slice']
        self.assertEqual([t['table'] for t in sent['referenced_tables']], ['public.document_shares', 'public.memberships'])


class OneLevel(unittest.TestCase):
    def test_the_policies_of_a_referenced_table_are_not_read_for_tables_of_their_own(self):
        inv = inventory_of(TABLES + '''
create policy pa on public.a for select to authenticated using (b_id in (select id from public.b));
create policy pb on public.b for select to authenticated using (c_id in (select id from public.c));
''')
        sl = slice_for(inv, 'public.a')
        self.assertEqual([(t['table'], t['rls_enabled'], [p['name'] for p in t['policies']]) for t in sl['referenced_tables']],
                         [('public.b', True, ['pb'])])

    def test_a_referenced_table_without_row_level_security_or_policies_is_said_so(self):
        inv = inventory_of(TABLES + 'create policy pa on public.a for select to authenticated using (id in (select id from public.c));\n')
        self.assertEqual(slice_for(inv, 'public.a')['referenced_tables'],
                         [{'table': 'public.c', 'rls_enabled': False, 'policies': []}])

    def test_the_table_itself_is_no_reference(self):
        inv = inventory_of(TABLES + 'create policy pa on public.a for select to authenticated using (id in (select id from public.a));\n')
        sl = slice_for(inv, 'public.a')
        self.assertEqual((sl['referenced_tables'], sl['unresolved_references']), ([], []))

    def test_with_check_is_read_too(self):
        inv = inventory_of(TABLES + 'create policy pa on public.a for insert to authenticated with check (b_id in (select id from public.b));\n')
        self.assertEqual([t['table'] for t in slice_for(inv, 'public.a')['referenced_tables']], ['public.b'])


class WhatIsNotRead(unittest.TestCase):
    def test_a_table_not_in_the_inventory_and_an_unread_from_are_unresolved_references_with_their_place(self):
        inv = inventory_of(TABLES + '''
create policy pa on public.a for select to authenticated using (exists (select 1 from auth.users u where u.id = auth.uid()));
create policy pz on public.a for select to authenticated using (id in (select id from b));
''')
        sl = slice_for(inv, 'public.a')
        self.assertEqual(sl['referenced_tables'], [])
        self.assertNotIn('referenced_tables_note', sl)
        self.assertEqual(sl['unresolved_references'], [
            {'file': 'supabase/migrations/001.sql', 'line': 8, 'policy': 'pa',
             'reason': 'it reads auth.users, which is not in the inventory'},
            {'file': 'supabase/migrations/001.sql', 'line': 9, 'policy': 'pz',
             'reason': 'FROM is followed by a name without a schema: a table it cannot place, or no table'}])
        self.assertEqual(inv['unresolved'], [])  # the inventory is not changed by it: completeness stays as read
        self.assertEqual(inv['completeness'], 'complete')

    def test_the_same_reason_at_the_same_place_is_listed_once(self):
        inv = inventory_of(TABLES + 'create policy pa on public.a for update to authenticated using (id in (select id from auth.users)) with check (id in (select id from auth.users));\n')
        self.assertEqual(len(slice_for(inv, 'public.a')['unresolved_references']), 1)


class TheSameInputGivesTheSameSlice(unittest.TestCase):
    def test_the_digest_does_not_depend_on_the_order_of_the_files(self):
        files = extract.read_migrations(SAMPLES / 'patched')
        one = slice_for(inventory.inventory(files), 'public.documents')
        other = slice_for(inventory.inventory(dict(reversed(list(files.items())))), 'public.documents')
        self.assertEqual(one['digest'], other['digest'])
        self.assertEqual(json.dumps(one, sort_keys=True), json.dumps(other, sort_keys=True))


if __name__ == '__main__':
    unittest.main()
