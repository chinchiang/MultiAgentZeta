"""The test data map of a BuildRecipe (〈定義：建置配方最低內容〉 測試資料對照表, #192).

Interface:
  problem(recipe) -> why the map of a recipe may not be used, or None
  of(recipe) -> the map as the rest of the toolkit reads it, or None when the recipe has none

A test declaration needs more than a requirement and a template: who owns the row, which row, which row the
owner keeps as a control, the identifiers a create case claims, and which identity tries to break which clause.
A recipe lists its identities and its markers and does not say which belongs to whom. The map says it, once,
written by whoever confirms the recipe. It is optional: a recipe without one is used as before, and no
candidate test declaration is made for it (〈定義：候選測試宣告〉). Nothing a model says reaches the map.
"""
import re

from toolkit import policy

SECTION = 'declaration_map'  # the key of the map under the recipe's test_data
RESOURCE_FIELDS = ('resource', 'owner', 'observation', 'existing', 'absent')
EXISTING_FIELDS = ('row', 'control_row')  # rows the seed made: the target of a read, update or delete, and its control
ABSENT_FIELDS = ('row', 'control_row', 'claimed_owner_id', 'tenant_id')  # rows a create case makes, and what it claims
CLAUSE_FIELDS = ('clause', 'actors', 'api_keys')
_RESOURCE = re.compile(r'[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?')


def _unknown(entry, fields):
    return sorted(set(entry) - set(fields))


def _identities(recipe):
    """(names of the declared test identities, names of those that log in): one without an email is anonymous."""
    listed = recipe['auth']['identities']
    return [i['name'] for i in listed], [i['name'] for i in listed if i.get('email')]


def _resource_problem(i, entry, logged_in, markers, observations, marker, uuid):
    at = f'{SECTION}.resources[{i}]'
    if not isinstance(entry, dict):
        return f'{at} must be an object'
    if _unknown(entry, RESOURCE_FIELDS):
        return f'{at} has unknown fields {_unknown(entry, RESOURCE_FIELDS)}; it holds only {list(RESOURCE_FIELDS)}'
    if not (isinstance(entry.get('resource'), str) and _RESOURCE.fullmatch(entry['resource'])):
        return f'{at}.resource must be a table name (letters, digits and underscores, optionally with its schema)'
    if entry.get('owner') not in logged_in:
        return f'{at}.owner must be a test identity of the recipe that logs in; {entry.get("owner")!r} is not one'
    if entry.get('observation') not in observations:
        return f'{at}.observation must be an observation template on the allow-list; {entry.get("observation")!r} is not'
    for kind, fields, seeded in (('existing', EXISTING_FIELDS, True), ('absent', ABSENT_FIELDS, False)):
        data = entry.get(kind)
        if data is None:
            continue  # a template that needs this kind of data is listed as unsupported, not guessed
        if not isinstance(data, dict) or set(data) != set(fields):
            return f'{at}.{kind} must be an object with exactly {list(fields)}'
        rows = [data['row'], data['control_row']]
        if not all(isinstance(r, str) and marker.fullmatch(r) for r in rows):
            return f'{at}.{kind}: row and control_row must be markers (capital letters, digits and dashes)'
        if rows[0] == rows[1]:
            return f'{at}.{kind}: row and control_row must be two different rows'
        wrong = [r for r in rows if (r in markers) != seeded]
        if wrong:
            return (f'{at}.{kind}: {", ".join(wrong)} must {"" if seeded else "not "}be among the markers the test '
                    f'data seeds: {"a row that exists is read, changed or deleted" if seeded else "a create case makes a row that is not there"}')
        if kind == 'absent' and not all(isinstance(data[f], str) and uuid.fullmatch(data[f])
                                        for f in ('claimed_owner_id', 'tenant_id')):
            return f'{at}.absent: claimed_owner_id and tenant_id must be UUIDs in lower case'
    return None


def _clause_problem(i, entry, names, logged_in, clauses, key_formats):
    at = f'{SECTION}.clauses[{i}]'
    if not isinstance(entry, dict):
        return f'{at} must be an object'
    if _unknown(entry, CLAUSE_FIELDS):
        return f'{at} has unknown fields {_unknown(entry, CLAUSE_FIELDS)}; it holds only {list(CLAUSE_FIELDS)}'
    if entry.get('clause') not in clauses:
        return f'{at}.clause must be a clause of the S2 policy template; {entry.get("clause")!r} is not one'
    actors = entry.get('actors')
    if not (isinstance(actors, list) and actors and all(isinstance(a, str) for a in actors)
            and len(set(actors)) == len(actors)):
        return f'{at}.actors must be a list of test identities, each named once and at least one'
    unknown = [a for a in actors if a not in names]
    if unknown:
        return f'{at}.actors names {", ".join(unknown)}, which the recipe does not declare as test identities'
    keys = entry.get('api_keys')
    anonymous = [a for a in actors if a not in logged_in]
    if anonymous and not (isinstance(keys, list) and keys and len(set(map(str, keys))) == len(keys)
                          and all(k in key_formats for k in keys)):
        return (f'{at}.api_keys must list the API key formats the anonymous identity is tried with, each once, from '
                f'{list(key_formats)}')
    if not anonymous and keys is not None:
        return f'{at}.api_keys is for an identity that does not log in; none of {", ".join(actors)} is one'
    return None


def problem(recipe):
    """Why the test data map of a recipe may not be used, or None; a recipe without a map has no problem. The
    recipe's steps and its identities were checked before (e1.missing_settings, e1.sql_value_problem)."""
    # not at the top: scan_templates reads the environment, which reads e1, which reads this module
    from toolkit import observer, scan_templates
    found = recipe['test_data'].get(SECTION)
    if found is None:
        return None
    if not isinstance(found, dict) or set(found) != {'resources', 'clauses'}:
        return f'{SECTION} must be an object with exactly resources and clauses'
    resources, clauses = found['resources'], found['clauses']
    if not isinstance(resources, list) or not isinstance(clauses, list):
        return f'{SECTION}.resources and {SECTION}.clauses must be lists'
    markers = recipe['test_data']['markers']
    if not (isinstance(markers, list) and all(isinstance(m, str) for m in markers)):
        return 'markers must be a list of markers for the map to be read against'
    names, logged_in = _identities(recipe)
    observations = {o for allowed in scan_templates.TEST_TEMPLATES.values() for o in allowed if o}
    known = {c['id'] for c in policy.load_template()['clauses']}
    for i, entry in enumerate(resources):
        said = _resource_problem(i, entry, logged_in, markers, observations, observer.MARKER, scan_templates.UUID)
        if said:
            return said
    for i, entry in enumerate(clauses):
        said = _clause_problem(i, entry, names, logged_in, known, scan_templates.API_KEY_FORMATS)
        if said:
            return said
    for what, listed in (('resource', [r['resource'] for r in resources]), ('clause', [c['clause'] for c in clauses])):
        twice = sorted({x for x in listed if listed.count(x) > 1})
        if twice:
            return f'{SECTION} lists the {what} {", ".join(twice)} more than once'
    return None


def of(recipe):
    """The map of a recipe that passed problem(), as plain data, or None when the recipe has none."""
    found = recipe['test_data'].get(SECTION)
    if found is None:
        return None
    names, logged_in = _identities(recipe)
    return {'anonymous': [n for n in names if n not in logged_in],  # the identities that are tried with each key format
            'resources': [dict(r, **{k: dict(r[k]) for k in ('existing', 'absent') if r.get(k)}) for r in found['resources']],
            'clauses': [dict(c, actors=list(c['actors']), **({'api_keys': list(c['api_keys'])} if c.get('api_keys') else {}))
                        for c in found['clauses']]}
