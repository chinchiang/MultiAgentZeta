"""Candidate test declarations (〈定義：候選測試宣告〉, #192; TK-THR-005, TK-RUN-008, TK-PIJ-002).

Interface:
  propose(model_threats, items, declaration_map, declared) -> the groups, one for each threat from the model that no test covers
  declarations_for(threat, items, declaration_map, declared) -> (result, reason, declarations) of one threat, before the
                             limits of a group and a run: what propose() lists for it, and bounded feedback for an
                             observation (〈定義：有界回饋流程〉)
  document(groups, common) -> the file a run writes beside its report
  summary(doc) -> what the report says of that file

A candidate that no test covers stays untested for ever unless somebody writes a test for it. This rule writes the
declarations a person may then confirm: for the candidate's confirmation item and resource, one for every
operation a verified template tries and every identity the recipe's test data map names for the item's clause.
It reads the item, the resource, the map and the declarations the ScanManifest has. It reads nothing the model
said of the candidate: no claim, no confidence, no suggested template (TK-PIJ-002). What it lists is a proposal;
nothing of it is converted or run in the run that makes it.
"""
from toolkit import control, scan_templates, threats

RULE = 'candidate-declarations-v2'
FILE = 'candidate-declarations.json'
PER_GROUP, PER_RUN = 8, 40  # TK-RUN-008: fixed here; no input of a run and nothing a model says changes them
OPERATIONS = ('read', 'create', 'update', 'delete')  # the order the declarations of a group are listed in
RESULTS = ('listed', 'unsupported', 'needs_manual', 'not_listed')
# What a listed group cannot show, said in the file for each of them.
LIMIT = ('these declarations try the requirement on this resource with the rows and identities of the test data '
         'map; a path the candidate claims that the map and the templates cannot express is not tried by them')
# TK-RUN-008 排序理由: why the first of a group, and the first groups of a run, are the ones kept
ORDER = ('groups in the order of the threat list; the declarations of a group by operation (read, create, update, '
         'delete), then by the identities and the key formats in the order of the test data map; the order is fixed, '
         'so the same inputs keep the same declarations, and nothing the model said moves one ahead of another')
CARRIED = ('candidate_id', 'candidate_ids', 'checklist_item', 'weakness', 'rule')  # of the threat; rule is its review bundle
_KEY = ('requirement_id', 'template_id', 'actor_ref', 'resource_ref', 'api_key')


def _template_of(operation):
    """The cross-user template of the operation: the map's actors try the owner's rows. The former-member
    templates (#234) try a row the actor owns, which no map entry names, so they are never chosen here."""
    return next(name for name, t in scan_templates.DENIAL_TEMPLATES.items()
                if name.startswith('cross-user-') and scan_templates.OPERATION_OF_METHOD[t['method']] == operation)


def _declarations(threat, resource, clause, anonymous):
    """(declarations the rule can make for a threat, operations it could not for want of data in the map), in
    the order of OPERATIONS, the clause's actors and its key formats."""
    made, lacking = [], []
    for operation in OPERATIONS:
        name = _template_of(operation)
        template = scan_templates.DENIAL_TEMPLATES[name]
        data = resource.get('absent' if template['resource'] == 'absent' else 'existing')
        if data is None:
            lacking.append(operation)
            continue
        fields = {'control_ref': data['control_row'], 'claimed_owner_id': data.get('claimed_owner_id'),
                  'tenant_id': data.get('tenant_id')}
        for actor in clause['actors']:
            for key in (clause.get('api_keys') or [None]) if actor in anonymous else [None]:
                made.append({'test_id': '-'.join(x for x in ('CAND', threat['group_id'][3:], operation, actor, key) if x),
                             'requirement_id': threat['requirement_id'], 'template_id': name, 'actor_ref': actor,
                             'owner_ref': resource['owner'], 'observation_ref': resource['observation'],
                             'resource_ref': data['row'], **{p: fields[p] for p in template['params']},
                             **({'api_key': key} if key else {})})
    return made, lacking


def declarations_for(threat, items, declaration_map, declared):
    """One group before the limits: (result, reason, declarations). threat needs group_id, requirement_id and
    resource."""
    item = items.get(threat['requirement_id']) or {}
    if declaration_map is None:
        return 'unsupported', 'the BuildRecipe has no test data map; without it no declaration can be made', []
    if not item.get('clause_id'):
        return 'unsupported', ('the confirmation item is not an S2 clause on a resource; the test data map names the '
                               'identities by clause'), []
    table = threats.table_of(threat['resource'])
    resource = next((r for r in declaration_map['resources'] if threats.table_of(r['resource']) == table), None)
    if resource is None:
        return 'unsupported', f'the resource {threat["resource"]} is not in the test data map', []
    clause = next((c for c in declaration_map['clauses'] if c['clause'] == item['clause_id']), None)
    if clause is None:
        return 'unsupported', f'the clause {item["clause_id"]} is not in the test data map', []
    if table != threats.table_of(scan_templates.DENIAL_RESOURCE):
        return 'needs_manual', f'no verified test template works on {threat["resource"]}; it needs manual verification', []
    made, lacking = _declarations(threat, resource, clause, declaration_map['anonymous'])
    if not made:
        return 'unsupported', ('the test data map has no rows for the templates of ' + ', '.join(lacking)), []
    there = {tuple(t.get(k) for k in _KEY) for t in declared if isinstance(t, dict)}
    left = [d for d in made if tuple(d.get(k) for k in _KEY) not in there]
    if not left:
        return 'needs_manual', ('every declaration the rule can make is in the ScanManifest already, and none of them '
                                'became a test of this requirement on this resource; see their conversion records'), []
    return 'listed', (f'no row in the test data map for {", ".join(lacking)}' if lacking else None), left


def propose(model_threats, items, declaration_map, declared):
    """The groups of a run: one for each threat from the model that names no related test, in the order of the
    threat list. items is the confirmation list's items by id, declaration_map the recipe's test data map or None,
    declared the test declarations of the ScanManifest. A group that cannot be listed is there with why."""
    groups, left = [], PER_RUN
    for threat in model_threats:
        if threat.get('related_tests'):
            continue  # tests of its requirement and resource ran: nothing is proposed for it
        result, reason, made = declarations_for(threat, items, declaration_map, declared)
        kept = made[:min(PER_GROUP, left)]
        if result == 'listed' and not kept:
            result, reason = 'not_listed', f'the run lists at most {PER_RUN} candidate declarations; that many were listed before this group'
        left -= len(kept)
        groups.append({'group_id': threat['group_id'], 'threat_id': threat['threat_id'],
                       # what the run that uses a confirmed declaration lists the threat by (#194): which
                       # candidates, of which checklist item, under which review bundle
                       **{k: threat.get(k) for k in CARRIED},
                       'requirement_id': threat['requirement_id'], 'resource': threat['resource'],
                       'result': result, 'reason': reason, 'truncated': len(made) - len(kept),
                       'limit': LIMIT if result == 'listed' else None,
                       'declarations': [{'declaration': d, 'digest': control.json_digest(d)} for d in kept]})
    return groups


def counts(groups):
    return {'groups': len(groups), **{r: sum(g['result'] == r for g in groups) for r in RESULTS},
            'declarations': sum(len(g['declarations']) for g in groups),
            'truncated': sum(g['truncated'] for g in groups)}


def document(groups, common):
    """The file of a run: the groups with the run's common fields, the rule and its limits. None of its
    declarations was converted or run in this run."""
    return {'schema_version': '1', **common, 'rule': RULE, 'limits': {'per_group': PER_GROUP, 'per_run': PER_RUN},
            'order': ORDER,
            'counts': counts(groups), 'groups': groups}


def summary(doc):
    """What the report holds of the file: its name, the digest of its content and its counts."""
    return {'file': FILE, 'rule': doc['rule'], 'digest': control.json_digest(doc), 'counts': dict(doc['counts'])}
