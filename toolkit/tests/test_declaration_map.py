"""The test data map of a BuildRecipe (〈定義：建置配方最低內容〉 測試資料對照表, #192), tested through
e1.load_recipe(project_dir), which is how a run reads a recipe."""
import copy
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from toolkit import declaration_map, e1

SAMPLES = Path(__file__).resolve().parents[2] / 'samples' / 'object-authz'
VERSIONS = ('vulnerable', 'patched', 'legit', 'lax-update-policy', 'leaky-denial', 'side-effect-on-denial',
            'owner-only-policies')


def loaded(test, change=None):
    """load_recipe() of a copy of the vulnerable sample whose recipe was changed: (recipe, Blocked)."""
    project = Path(tempfile.mkdtemp()) / 'project'
    test.addCleanup(shutil.rmtree, project.parent, True)
    shutil.copytree(SAMPLES / 'vulnerable', project)
    recipe = json.loads((project / e1.RECIPE_FILE).read_text(encoding='utf-8'))
    if change:
        change(recipe)
        (project / e1.RECIPE_FILE).write_text(json.dumps(recipe), encoding='utf-8')
    return e1.load_recipe(project)


def the_map(recipe):
    return recipe['test_data'][declaration_map.SECTION]


class ARecipeMayHoldATestDataMap(unittest.TestCase):
    def test_every_sample_holds_one_that_is_read(self):
        for version in VERSIONS:
            with self.subTest(version=version):
                recipe, blocked = e1.load_recipe(SAMPLES / version)
                self.assertIsNone(blocked)
                found = declaration_map.of(recipe)
                self.assertEqual([r['resource'] for r in found['resources']], ['documents'])
                self.assertEqual([c['clause'] for c in found['clauses']],
                                 ['S2-OWNER-ONLY', 'S2-TENANT-ISOLATION', 'S2-ANON-NO-ACCESS'])
                self.assertEqual(found['clauses'][2]['api_keys'], ['anon-jwt', 'publishable'])

    def test_a_recipe_without_one_is_used_as_before(self):
        recipe, blocked = loaded(self, lambda r: r['test_data'].pop(declaration_map.SECTION))
        self.assertIsNone(blocked)
        self.assertIsNone(declaration_map.of(recipe))

    def test_the_kinds_of_rows_are_each_optional(self):
        # a template that needs a kind the map lacks is listed as unsupported later; the recipe is not refused
        for kind in ('existing', 'absent'):
            with self.subTest(kind=kind):
                recipe, blocked = loaded(self, lambda r: the_map(r)['resources'][0].pop(kind))
                self.assertIsNone(blocked)
                self.assertNotIn(kind, declaration_map.of(recipe)['resources'][0])

    def test_what_is_read_is_a_copy(self):
        recipe, _ = loaded(self)
        before = copy.deepcopy(recipe)
        found = declaration_map.of(recipe)
        found['resources'][0]['existing']['row'] = 'CHANGED'
        found['clauses'][0]['actors'].append('owner')
        self.assertEqual(recipe, before)


class AMapThatDoesNotFitTheRecipeIsRefused(unittest.TestCase):
    """Each is refused at the test data step, before anything is started, with what is wrong."""

    def refused(self, change, said):
        recipe, blocked = loaded(self, change)
        self.assertIsNone(recipe)
        self.assertEqual(blocked.step, 'test_data')
        self.assertIn(said, blocked.reason)

    def test_its_shape(self):
        for name, change, said in (
                ('not an object', lambda r: r['test_data'].update({declaration_map.SECTION: []}), 'exactly resources and clauses'),
                ('a part missing', lambda r: the_map(r).pop('clauses'), 'exactly resources and clauses'),
                ('a part too many', lambda r: the_map(r).update(model_says='x'), 'exactly resources and clauses'),
                ('a part that is no list', lambda r: the_map(r).update(resources={}), 'must be lists'),
                ('a resource that is no object', lambda r: the_map(r)['resources'].append('documents'), 'resources[1] must be an object'),
                ('an unknown field', lambda r: the_map(r)['resources'][0].update(note='x'), "unknown fields ['note']"),
                ('an unknown clause field', lambda r: the_map(r)['clauses'][0].update(template='x'), "unknown fields ['template']")):
            with self.subTest(name):
                self.refused(change, said)

    def test_a_resource(self):
        first = lambda r: the_map(r)['resources'][0]  # noqa: E731
        for name, change, said in (
                ('a name that is no table', lambda r: first(r).update(resource='documents; drop table x'), 'must be a table name'),
                ('an owner the recipe does not declare', lambda r: first(r).update(owner='mallory'), "'mallory' is not one"),
                ('an owner that does not log in', lambda r: first(r).update(owner='anonymous'), "'anonymous' is not one"),
                ('an observation off the list', lambda r: first(r).update(observation='any-row-v9'), "'any-row-v9' is not"),
                ('a field of the rows missing', lambda r: first(r)['existing'].pop('control_row'), "exactly ['row', 'control_row']"),
                ('a row that is no marker', lambda r: first(r)['existing'].update(row="x' or 1=1"), 'must be markers'),
                ('one row twice', lambda r: first(r)['existing'].update(control_row='MARK-A-ALICE-PRIVATE'), 'two different rows'),
                ('an existing row the seed does not make', lambda r: first(r)['existing'].update(row='MARK-NOT-SEEDED'),
                 'MARK-NOT-SEEDED must be among the markers'),
                ('a row to create that is there already', lambda r: first(r)['absent'].update(row='MARK-B-CAROL-PRIVATE'),
                 'MARK-B-CAROL-PRIVATE must not be among the markers'),
                ('an identifier that is no UUID', lambda r: first(r)['absent'].update(tenant_id='tenant-a'), 'must be UUIDs'),
                ('listed twice', lambda r: the_map(r)['resources'].append(copy.deepcopy(first(r))), 'the resource documents more than once')):
            with self.subTest(name):
                self.refused(change, said)

    def test_tenant_isolation_takes_a_former_member_and_a_multi_tenant_owner(self):
        # #231, #232: S2-TENANT-ISOLATION is tried by whoever is not a member of the row's tenant at the time of
        # access, a former member owner included, and by an owner who moves a row to another tenant; the recipe
        # names them as its test identities like any other actor (#233)
        def add(recipe):
            recipe['auth']['identities'] += [
                {'name': 'former_member_owner', 'email': 'dave@tenant-b.test', 'login': 'password'},
                {'name': 'multi_tenant_owner', 'email': 'erin@tenant-ab.test', 'login': 'password'}]
            the_map(recipe)['clauses'][1]['actors'] += ['former_member_owner', 'multi_tenant_owner']
        recipe, blocked = loaded(self, add)
        self.assertIsNone(blocked)
        self.assertEqual(declaration_map.of(recipe)['clauses'][1],
                         {'clause': 'S2-TENANT-ISOLATION',
                          'actors': ['other_tenant_user', 'former_member_owner', 'multi_tenant_owner']})

    def test_a_clause(self):
        clause = lambda r, i=0: the_map(r)['clauses'][i]  # noqa: E731
        for name, change, said in (
                ('one the policy template does not have', lambda r: clause(r).update(clause='S2-ADMIN-ONLY'), "'S2-ADMIN-ONLY' is not one"),
                ('no actor', lambda r: clause(r).update(actors=[]), 'at least one'),
                ('an actor twice', lambda r: clause(r).update(actors=['owner', 'owner']), 'each named once'),
                ('an actor the recipe does not declare', lambda r: clause(r).update(actors=['mallory']), 'names mallory'),
                ('an anonymous actor with no key format', lambda r: clause(r, 2).pop('api_keys'), 'must list the API key formats'),
                ('a key format that is none', lambda r: clause(r, 2).update(api_keys=['service-role']), 'must list the API key formats'),
                ('key formats for one that logs in', lambda r: clause(r).update(api_keys=['anon-jwt']), 'does not log in'),
                ('listed twice', lambda r: the_map(r)['clauses'].append(copy.deepcopy(clause(r))), 'the clause S2-OWNER-ONLY more than once')):
            with self.subTest(name):
                self.refused(change, said)


if __name__ == '__main__':
    unittest.main()
