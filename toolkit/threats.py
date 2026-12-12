"""Threat list and controlled conversion (〈定義：威脅清單與受控轉換〉; TK-THR-003, TK-THR-004, TK-THR-005,
TK-DAT-010, TK-RUN-007).

Interface:
  generate(items, inventory) -> [threat]
  conversion(declaration, precheck_kind, reason, threat_id, test_ir) -> conversion record
  settle(threats, conversions, templates) -> [threat with state]
  summary(threats) -> counts

The threat list is made from the confirmation items and the inventory alone: no model has to raise an alert for
a requirement to get its threats (TK-THR-003). A test of the ScanManifest is a declaration; whether it becomes
a test is decided by fixed checks, and each decision is recorded (TK-DAT-010). A threat is never shown as safe
for not having been tested: it is scheduled, untested or unsupported (TK-THR-005, TK-RUN-007).
"""
import hashlib
import json

from toolkit import control, inventory as inventory_module, policy

RULE = 'threat-authz-v1'  # the version of both the generation and the conversion rules
# The operations a threat is about, with the SQL command each exercises.
OPERATIONS = {'read': 'select', 'create': 'insert', 'update': 'update', 'delete': 'delete'}
# 〈定義：STRIDE 檢查方向〉 (TK-THR-008): reading is disclosure, writing is tampering; both are a missing
# authorization check on an object.
STRIDE = {'read': ['information_disclosure', 'elevation_of_privilege'],
          'create': ['tampering', 'elevation_of_privilege'], 'update': ['tampering', 'elevation_of_privilege'],
          'delete': ['tampering', 'elevation_of_privilege']}
WEAKNESS = 'object-level-authorization'
SOURCE = 'requirement'  # where a threat of this version comes from; a model's candidate would say so
# TK-DAT-010: the preconditions of a conversion, and its outcomes.
PRECONDITIONS = ('requirement_confirmed', 'target_in_scope', 'identities_and_data', 'template_applies',
                 'observable', 'limits_and_cleanup')
RESULTS = ('converted', 'unsupported', 'precondition_insufficient', 'format_error')
STATES = ('scheduled', 'untested', 'unsupported')


def _digest(obj):
    return control.json_digest(obj)


def threat_id(requirement_id, resource, operation):
    return f'THR:{requirement_id}:{resource}:{operation}'


def _resources(item):
    return [item['resource']] if item.get('resource') else list(item.get('resources') or [])


def generate(items, inventory):
    """The threats of a run: for every confirmation item in scope whose rule denies an access, one threat per
    resource and operation. items is the confirmation list's items in its order; inventory is the project's
    inventory, which gives each threat the tables and policies it concerns. A resource the inventory does not
    hold still gets its threats, with no entries: what is not inventoried is not thereby safe."""
    found = []
    for item in items:
        if item.get('out_of_scope') or item.get('rule') != policy.DENY:
            continue
        for resource in _resources(item):
            for operation, command in OPERATIONS.items():
                found.append({'threat_id': threat_id(item['item_id'], resource, operation), 'source': SOURCE,
                              'rule': RULE, 'requirement_id': item['item_id'], 'requirement_version': item['version'],
                              'requirement_status': item['status'], 'resource': resource, 'operation': operation,
                              'weakness': WEAKNESS, 'stride': list(STRIDE[operation]),
                              'entries': inventory_module.covers(inventory, [resource], command)})
    return found


def conversion(declaration, result, reason, threat, test_ir, preconditions, case_kind=None):
    """The record of one conversion (TK-DAT-010): the declaration as given, what it came to and why, the threat
    it is about, and the digests of what went in and of the test that came out. preconditions maps each name of
    PRECONDITIONS to True, False or None (not reached)."""
    assert result in RESULTS, result
    return {'declaration': declaration.get('test_id') if isinstance(declaration, dict) else None, 'rule': RULE,
            'threat_id': threat, 'case_kind': case_kind, 'result': result, 'reason': reason,
            'template_id': declaration.get('template_id') if isinstance(declaration, dict) and result == 'converted' else None,
            'preconditions': {name: preconditions.get(name) for name in PRECONDITIONS},
            'input_digest': _digest(declaration), 'output_digest': _digest(test_ir) if result == 'converted' else None}


def settle(threats, conversions, templates):
    """Each threat with its state (TK-THR-005, TK-RUN-007). templates maps (resource, operation) to the test
    templates that can try it.

      scheduled    a declaration of a denial case was converted for it
      unsupported  no verified template tries this operation on this resource
      untested     a template exists, and no declaration was converted: none was made, or none passed its checks
    """
    out = []
    for threat in threats:
        mine = [c for c in conversions if c['threat_id'] == threat['threat_id']]
        converted = [c['declaration'] for c in mine if c['result'] == 'converted' and c.get('case_kind') != 'allowed']
        usable = templates.get((threat['resource'], threat['operation']), [])
        if converted:
            state, reason = 'scheduled', None
        elif not usable:
            state, reason = 'unsupported', (f'no verified test template tries {threat["operation"]} on '
                                            f'{threat["resource"]}; it needs manual verification')
        elif threat['requirement_status'] == 'not_applicable':
            state, reason = 'untested', 'the requirement was set aside as not applicable to this resource'
        elif mine:
            state, reason = 'untested', 'no declaration for it was converted: ' + '; '.join(
                f'{c["declaration"]}: {c["result"]}' for c in mine if c['result'] != 'converted') if any(
                c['result'] != 'converted' for c in mine) else 'only allowed cases were declared for it'
        else:
            state, reason = 'untested', 'no test was declared for it'
        out.append({**threat, 'state': state, 'reason': reason, 'templates': sorted(usable), 'declarations': converted})
    return out


def table_of(resource):
    """The table a resource names: a name without a schema is of the schema the data API exposes, as the
    inventory reads it (inventory.covers)."""
    return resource if '.' in resource else f'{inventory_module.DEFAULT_SCHEMA}.{resource}'


# 〈定義：威脅清單與受控轉換〉 模型威脅與測試的連結 (#190): what a threat from the model says of the tests around it.
RELATED_TESTED = ('raised by the model review: a candidate, not a result. {n} test(s) of the same requirement on the '
                  'same resource ran (their results are with each test); that does not show that the path the '
                  'candidate claims was tried, and the candidate is not ruled out by them')
RELATED_NONE = ('raised by the model review: a candidate, not a result. No test declaration covers this requirement '
                'on this resource')


def related(threat, threats):
    """(related_threats, related_tests) of a threat from the model, among the settled threats of the run: the
    threats from the requirements of the same confirmation item on the same table, in the order of the list, and
    the declarations that were converted for them. Only the item and the table decide: the candidate has no
    operation, and nothing the model says of it (claim, confidence, suggested template) is read here
    (TK-PIJ-002). A threat whose resource or item cannot be read is related to none."""
    resource, item = threat.get('resource'), threat.get('requirement_id')
    if not isinstance(resource, str) or not isinstance(item, str):
        return [], []
    mine = [t for t in threats if isinstance(t, dict) and t.get('source') == SOURCE and t.get('requirement_id') == item
            and isinstance(t.get('resource'), str) and table_of(t['resource']) == table_of(resource)]
    tests = {d for t in mine for d in (t.get('declarations') or []) if isinstance(d, str)}
    return [t.get('threat_id') for t in mine], sorted(tests)


def summary(threats):
    return {'total': len(threats), **{state: sum(t['state'] == state for t in threats) for state in STATES}}
