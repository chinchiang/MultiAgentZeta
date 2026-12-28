"""Deterministic extraction of facts from a project's SQL migrations (〈定義：擷取結果〉, TK-ARC-004).

`extract_facts(files)` reads only text: it never runs SQL and never calls a model, and one input gives one
result, sorted by file and line. `files` maps a project-relative path to the file's text.
"""
import re
from pathlib import Path

RULE = 'sql-rls-v4'  # the extraction rule and its version (〈定義：擷取結果〉); v2: PostgreSQL's character classes;
# v3: a create table or create schema it cannot read, and a statement naming standard_conforming_strings, are
# unresolved instead of passed over (#169); v4: so are a table name with more after it than the rule reads
# (U&"…", a database before the schema) and a name longer than PostgreSQL keeps (#173)
SUPPORTED_VERSION = 'postgresql-17'  # the PostgreSQL major version the rule is written for; the support matrix's database image
MIGRATIONS = re.compile(r'(?:^|/)supabase/migrations/[^/]+\.sql$')

# 〈定義：擷取結果〉 字元類別: PostgreSQL's lexer, not a Unicode table. Whitespace is space, tab, newline, carriage
# return, form feed and vertical tab; an identifier is made of ASCII letters, digits, '_' and '$' and of every
# character beyond ASCII, and starts with a letter, '_' or such a character; keywords are matched with ASCII
# letters in either case, and an unquoted name is folded to lower case in its ASCII letters only. Every pattern
# is compiled with re.ASCII, so that \s and IGNORECASE mean that and nothing of Unicode (where ſ, K and İ would
# count as s, k and i); a word boundary is the end or start of an identifier as PostgreSQL reads one. Python and
# PostgreSQL lexical classes (ASCII whitespace and ASCII-only case folding) keep extraction independent of
# Python's Unicode tables.
SPACE = ' \t\n\r\f\v'
_BEYOND_ASCII = '\u0080-\U0010ffff'
_WORD = rf'[A-Za-z0-9_$${_BEYOND_ASCII}]'
_END, _START = rf'(?!{_WORD})', rf'(?<!{_WORD})'


def _re(pattern, flags=0):
    return re.compile(pattern, flags | re.ASCII)


def _is_word(c):
    """Whether c can be part of an identifier, as PostgreSQL reads one."""
    return not c.isascii() or c.isalnum() or c in '_$'


def _ascii_lower(name):
    """An unquoted name as PostgreSQL folds it: its ASCII letters to lower case, nothing else changed."""
    return ''.join(chr(ord(c) + 32) if 'A' <= c <= 'Z' else c for c in name)


_IDENT = rf'(?:"(?:[^"]|"")+"|[A-Za-z_{_BEYOND_ASCII}][A-Za-z0-9_$${_BEYOND_ASCII}]*)'
_QUALIFIED = _re(rf'({_IDENT})\s*\.\s*({_IDENT})')
_CREATE_TABLE = _re(rf'create\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?({_IDENT}(?:\s*\.\s*{_IDENT})?)',
                    re.I)


_DOLLAR = _re(rf'\$(?:[A-Za-z_{_BEYOND_ASCII}][A-Za-z0-9_{_BEYOND_ASCII}]*)?\$')


def _is_e_quote(text, i):
    """Whether single quote at i starts a PostgreSQL E'...' escaped string (the E not ending a longer word)."""
    return (text[i] == "'" and i > 0 and text[i - 1] in 'eE'
            and not (i > 1 and _is_word(text[i - 2])))


def _quoted_end(text, i):
    """End index (exclusive) of a '...' / E'...' / "..." / $tag$...$tag$ literal starting at i,
    -1 when i starts one that is never closed, or None when i does not start one."""
    c = text[i]
    if c in ('"', "'"):  # a quoted identifier or a string: a doubled quote inside is a literal quote
        escapes = _is_e_quote(text, i)
        end = i + 1
        while end < len(text):
            if escapes and text[end] == '\\':
                end += 2
            elif text[end] == c and text[end + 1:end + 2] == c:
                end += 2
            elif text[end] == c:
                return end + 1
            else:
                end += 1
        return -1
    if c == '$' and not (i and _is_word(text[i - 1])) and (m := _DOLLAR.match(text, i)):
        tag = m.group(0)
        end = text.find(tag, i + len(tag))
        return -1 if end < 0 else end + len(tag)
    return None


def _statements(text):
    """The statements of one SQL file as (line of the first token, text without comments), in file order, and
    the line where a string, comment or $-quote is never closed (None when all are). Quoted text, quoted
    identifiers and $-quoted bodies are kept whole, so a ';' or a keyword inside them is not seen."""
    out, buf, line, start, i = [], [], 1, None, 0
    while i < len(text):
        c = text[i]
        if text.startswith('--', i):
            while i < len(text) and text[i] != '\n':
                i += 1
            continue
        if text.startswith('/*', i):  # block comments nest in PostgreSQL
            depth, end = 1, i + 2
            while end < len(text) and depth:
                if text.startswith('/*', end):
                    depth, end = depth + 1, end + 2
                elif text.startswith('*/', end):
                    depth, end = depth - 1, end + 2
                else:
                    end += 1
            if depth:
                return out, line
            if start is not None:
                buf.append(' ')
            line += text.count('\n', i, end)
            i = end
            continue
        q_end = _quoted_end(text, i)
        if q_end == -1:
            return out, line
        if q_end is not None:
            seg = text[i:q_end]
        elif c == ';':
            if start is not None:
                out.append((start, ''.join(buf).strip(SPACE)))
            buf, start = [], None
            i += 1
            continue
        else:
            seg = c
        if start is None and seg.strip(SPACE):
            start = line
        if start is not None:
            buf.append(seg)
        line += seg.count('\n')
        i += len(seg)
    if start is not None and ''.join(buf).strip(SPACE):
        out.append((start, ''.join(buf).strip(SPACE)))
    return out, None


_CREATE_POLICY = _re(rf'create\s+policy\s+({_IDENT})\s+on\s+({_IDENT}(?:\s*\.\s*{_IDENT})?)', re.I)


def _masked(text):
    """(text with quoted parts and everything inside parentheses blanked, whether its parentheses balance).

    Blanking lets keywords be found at the top level; each depth-0 parenthesis stays and every character keeps
    its position ('~' is neither whitespace nor a word character, so word boundaries around keywords stay intact).
    Parentheses balance when none is closed before it is opened and none is left open."""
    out, depth, lowest, i = [], 0, 0, 0
    while i < len(text):
        q_end = _quoted_end(text, i)
        if q_end == -1:
            return ''.join(out) + '~' * (len(text) - i), False
        if q_end is not None:
            if _is_e_quote(text, i) and depth == 0:
                out[-1] = '~'
            out.append(('~' if depth == 0 else ' ') * (q_end - i))
            i = q_end
            continue
        c = text[i]
        if c == '(':
            out.append('(' if depth == 0 else ' ')
            depth += 1
        elif c == ')':
            depth -= 1
            lowest = min(lowest, depth)
            out.append(')' if depth == 0 else ' ')
        else:
            out.append(c if depth == 0 else ' ')
        i += 1
    return ''.join(out), depth == 0 and lowest == 0



def _split_top_commas(text, masked):
    """Slices of `text` separated by top-level commas (commas still present in `masked`)."""
    parts, start = [], 0
    for m in _COMMA.finditer(masked):
        parts.append(text[start:m.start()])
        start = m.end()
    parts.append(text[start:])
    return parts


_COMMA = _re(',')
_ROLE = _re(rf'{_IDENT}$')
# The clauses after the table of a create policy statement, over its masked text:
#   \s*(?:as\s+(permissive|restrictive)_END\s*)?(?:for\s+(all|select|insert|update|delete)_END\s*)?
#   (?:to\s+(.+?)\s*)?(?:using\s*(\(\s*\))\s*)?(?:with\s+check\s*(\(\s*\))\s*)?$
# as one pattern it tried every end of the roles and read the whitespace after each again: "to a", a long run of
# spaces and a character that fits nothing took a time that grows with the square of the run (#173). The start is
# still read by a pattern; the roles end where the clauses that close the statement begin, and those are read
# from its end, each character once. What is found is what the pattern found (test_extract compares them).
_POLICY_HEAD = _re(rf'\s*(?:as\s+(permissive|restrictive){_END}\s*)?'
                   rf'(?:for\s+(all|select|insert|update|delete){_END}\s*)?', re.I)
_TO = _re(r'to\s+', re.I)


def _before_space(masked, end, low):
    while end > low and masked[end - 1] in SPACE:
        end -= 1
    return end


def _condition_before(masked, end, low, words):
    """(start of the clause, span of its parentheses) when `words`, a parenthesized condition and nothing else
    end at `end`: `using ( )`, or `with check ( )` with any whitespace between the two words. None otherwise."""
    if end - 1 < low or masked[end - 1] != ')':
        return None
    opened = _before_space(masked, end - 1, low) - 1
    if opened < low or masked[opened] != '(':
        return None
    at = _before_space(masked, opened, low)
    for n, word in enumerate(reversed(words)):
        if n:  # whitespace between the words, at least one character
            before = _before_space(masked, at, low)
            if before == at:
                return None
            at = before
        if at - len(word) < low or _ascii_lower(masked[at - len(word):at]) != word:
            return None
        at -= len(word)
    return at, (opened, end)


def _policy_tail(masked):
    """(permissive or restrictive or None, command or None, span of the roles or None, span of the parentheses
    of using or None, of with check or None) of the masked text after a policy's table; None when it is not the
    clauses of a policy."""
    head = _POLICY_HEAD.match(masked)
    to = _TO.match(masked, head.end())
    low = to.end() if to else head.end()
    if to and low == len(masked) and low - to.start() > 3:
        return head.group(1), head.group(2), (low - 1, low), None, None  # as the pattern: "to" and only whitespace
    end = _before_space(masked, len(masked), low)
    # the ends the statement can have, the longest first: using and with check, one of them, neither
    endings = [(end, None, None)]
    check = _condition_before(masked, end, low, ('with', 'check'))
    if check:
        before_check = _before_space(masked, check[0], low)
        endings.insert(0, (before_check, None, check[1]))
        using = _condition_before(masked, before_check, low, ('using',))
        if using:
            endings.insert(0, (_before_space(masked, using[0], low), using[1], check[1]))
    else:
        using = _condition_before(masked, end, low, ('using',))
        if using:
            endings.insert(0, (_before_space(masked, using[0], low), using[1], None))
    for start, using_span, check_span in endings:
        if to and start > low:  # the roles are never empty: the shortest text before the longest ending
            return head.group(1), head.group(2), (low, start), using_span, check_span
        if not to and start == low:
            return head.group(1), head.group(2), None, using_span, check_span
    return None


def _policy(m, statement):
    """The policy fact of a create policy statement; None when it cannot be read (unbalanced parentheses,
    unknown clause, malformed role list, or a USING or WITH CHECK without a parenthesized condition)."""
    rest = statement[m.end():]
    masked, balanced = _masked(rest)
    if not balanced:
        return None
    clauses = _policy_tail(masked)
    if not clauses:
        return None
    kind, command, roles_span, using_span, check_span = clauses
    if roles_span is not None:
        raw_roles = [r.strip(SPACE) for r in _split_top_commas(rest[slice(*roles_span)], masked[slice(*roles_span)])]
        if not raw_roles or not all(_ROLE.fullmatch(r) for r in raw_roles):
            return None
        roles = [_unquote(r) for r in raw_roles]
    else:
        roles = ['public']
    using = rest[using_span[0] + 1:using_span[1] - 1].strip(SPACE) if using_span else None
    with_check = rest[check_span[0] + 1:check_span[1] - 1].strip(SPACE) if check_span else None
    return {'kind': 'policy', 'name': _unquote(m.group(1)), 'table': _qualified(m.group(2)),
            'permissive': (kind or 'permissive').lower() == 'permissive',
            'command': (command or 'all').lower(), 'roles': roles,
            'using': using, 'with_check': with_check}


NAME_BYTES = 63  # PostgreSQL keeps this many bytes of a name (NAMEDATALEN - 1) and drops the rest


class _NameTooLong(Exception):
    """A name PostgreSQL would cut short: two such names can be one table, and the rule does not say which."""


def _unquote(ident):
    """A name as PostgreSQL keeps it: a quoted one as written, an unquoted one folded to lower case in its ASCII
    letters. Raises _NameTooLong for one longer than PostgreSQL keeps."""
    name = ident[1:-1].replace('""', '"') if ident.startswith('"') else _ascii_lower(ident)
    if len(name.encode('utf-8', 'surrogatepass')) > NAME_BYTES:
        raise _NameTooLong
    return name


def _qualified(name):
    m = _QUALIFIED.fullmatch(name.strip(SPACE))
    return f'{_unquote(m.group(1))}.{_unquote(m.group(2))}' if m else None


# 〈定義：審查任務的單位〉 被引用的表 (#230): the tables a policy condition reads after FROM or JOIN, for the slice of
# a database task. They are read from the condition of a policy fact when the slice is assembled, and are no
# CodeFact of their own, so the extraction rule (RULE) is unchanged; REFERENCES_RULE names this reading, and is in
# every database slice.
REFERENCES_RULE = 'from-join-v1'
# TABLE is a reserved word: in a condition it is only ever the TABLE command (after a parenthesis, UNION, WITH ...)
_FROM_OR_JOIN = _re(rf'{_START}(?:(from|join)|(table)){_END}', re.I)
_ROWS_FROM = _re(rf'\s*rows\s+from{_END}', re.I)  # ROWS FROM (functions): its FROM reports the functions
_SUBQUERY = _re(rf'\s*(select|values|with|table){_END}', re.I)
_ONLY = _re(rf'\s*only{_END}', re.I)
_LATERAL = _re(rf'\s*lateral{_END}', re.I)
_TABLE_REF = _re(rf'\s*({_IDENT}(?:\s*\.\s*{_IDENT})?)')
_MORE_PARTS = _re(r'\s*\.')
# where the items of a FROM end, at its own depth
_FROM_ENDS = _re(rf'{_START}(?:where|group|having|order|limit|offset|fetch|for|window|union|intersect|except|returning){_END}',
                 re.I)


def _keywords_only(text):
    """text with its strings, $-quoted bodies and quoted identifiers blanked ('~', every position kept), so that a
    keyword or comma inside one is not seen; None when one is never closed."""
    out, i = [], 0
    while i < len(text):
        end = _quoted_end(text, i)
        if end == -1:
            return None
        if end is None:
            out.append(text[i])
            i += 1
        else:
            out.append('~' * (end - i))
            i = end
    return ''.join(out)


def _after_distinct(masked, at):
    """Whether the word before `at`, past any space, is DISTINCT: IS [NOT] DISTINCT FROM compares values and reads
    no table. It looks back over the space only, so each FROM costs what is before it up to the word."""
    i = at
    while i > 0 and masked[i - 1] in SPACE:
        i -= 1
    word = masked[max(0, i - 8):i]
    return word.lower() == 'distinct' and (i - 8 == 0 or not _is_word(masked[i - 9]))


def _froms_that_list(masked, starts):
    """Of the FROMs whose items start at `starts` (ascending), those that list more than one item: a comma at the
    FROM's own depth before the clause after it (WHERE, GROUP BY, ...), the parenthesis that closes its subquery,
    or the end. A comma after a JOIN's ON counts too: it is still that FROM's list. One pass over the text."""
    listed, open_at, depth, k = set(), {}, 0, 0
    for i, c in enumerate(masked):
        while k < len(starts) and starts[k] == i:
            open_at[depth] = starts[k]
            k += 1
        if c == '(':
            depth += 1
        elif c == ')':
            open_at.pop(depth, None)
            depth = max(depth - 1, 0)
        elif depth in open_at and c == ',':
            listed.add(open_at.pop(depth))
        elif depth in open_at and _FROM_ENDS.match(masked, i):
            open_at.pop(depth)
    return listed


def referenced_tables(condition):
    """(tables, unread) of a policy condition (#230): the schema-qualified tables it reads after FROM or JOIN, each
    once, in the order first read; and, for each FROM or JOIN it could not read, why.

    A FROM or JOIN followed by a parenthesis and SELECT, VALUES, WITH or TABLE is a subquery, whose own FROM is
    read where it stands; the TABLE command is read wherever it stands (after a parenthesis, UNION, WITH ...);
    ROWS FROM lists functions, which its inner FROM reports; followed by a parenthesis and a name, a nested join, whose first table is read there and
    the rest after their JOIN. ONLY before the name is passed over; LATERAL before a subquery too. What is unread
    is said, never passed over (TK-ARC-004): a FROM or JOIN with no name after it (SUBSTRING(x FROM 2) is one),
    a function after it (LATERAL with no subquery is one), a name without a schema (EXTRACT(YEAR FROM a column),
    TRIM(BOTH FROM x) and a WITH query's name are ones too: the rule cannot tell), a name of more than two parts
    or longer than PostgreSQL keeps, a parenthesis it does not read, a FROM that lists more than one item (the
    first is read, and those after JOIN), and a string that is never closed. The reasons hold no text of the
    condition."""
    if not condition:
        return [], []
    masked = _keywords_only(condition)
    if masked is None:
        return [], ['a string or quoted name in the condition is never closed']
    tables, unread = [], []

    def read_at(word, at):
        if _ROWS_FROM.match(masked, at):
            return
        lateral = _LATERAL.match(masked, at)
        if lateral:
            at = lateral.end()
        if masked[at:].lstrip(SPACE).startswith('('):
            inside = at + (len(masked[at:]) - len(masked[at:].lstrip(SPACE))) + 1
            if _SUBQUERY.match(masked, inside):
                return
            if lateral or masked[inside:].lstrip(SPACE).startswith('('):
                unread.append(f'{word} is followed by a parenthesis the rule does not read')
                return
            at = inside  # a nested join: its first table
        elif lateral:
            unread.append(f'{word} is followed by a function, not a table')
            return
        return read_name(word, at)

    def read_name(word, at):
        only = _ONLY.match(masked, at)
        if only:
            at = only.end()
        ref = _TABLE_REF.match(condition, at)
        if not ref:
            unread.append(f'{word} is not followed by a table name')
            return
        if condition[ref.end():].lstrip(SPACE).startswith('('):
            unread.append(f'{word} is followed by a function, not a table')
            return
        if _MORE_PARTS.match(condition, ref.end()):
            unread.append(f'a table after {word} has a name of more than two parts')
            return
        try:
            name = _qualified(ref.group(1))
        except _NameTooLong:
            unread.append(f'a table after {word} has a name longer than PostgreSQL keeps')
            return
        if name is None:
            unread.append(f'{word} is followed by a name without a schema: a table it cannot place, or no table')
            return
        if name not in tables:
            tables.append(name)

    froms = []
    for m in _FROM_OR_JOIN.finditer(masked):
        if m.group(2):
            read_name('TABLE', m.end())
            continue
        word = m.group(1).upper()
        if word == 'FROM' and _after_distinct(masked, m.start()):
            continue
        read_at(word, m.end())
        if word == 'FROM':
            froms.append(m.end())
    unread += ['FROM lists more than one item: only the first, and those after JOIN, are read'] * len(
        _froms_that_list(masked, froms))
    return tables, unread


_NO_SCHEMA = 'table name has no schema'
_UNTRACKED = 'statement changes a table or policy that is not tracked'
_ALTER_TABLE = _re(
    rf'alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?({_IDENT}(?:\s*\.\s*{_IDENT})?)(?:\s*\*)?\s+(.*)$',
    re.I | re.S,
)
_ENABLE_OR_DISABLE_RLS = _re(r'(enable|disable)\s+row\s+level\s+security$', re.I)
_CHANGES_UNTRACKED = _re(rf'(?:(?:no\s+)?force\s+row\s+level\s+security|rename{_END}|set\s+schema{_END})', re.I)
_MENTIONS_RLS = _re(rf'{_START}row\s+level\s+security{_END}', re.I)
_FUNCTION = _re(rf'create\s+(?:or\s+replace\s+)?(?:function|procedure){_END}', re.I)
_MAY_CHANGE = _re(r'create\s+table|create\s+policy|row\s+level\s+security', re.I)
_DROPS_OR_ALTERS = _re(rf'(?:drop\s+(?:table|policy|schema){_END}|alter\s+(?:policy|schema){_END})', re.I)
_DO = _re(rf'do{_END}', re.I)
_POLICY_START = _re(rf'create\s+policy{_END}', re.I)
_ALTER_START = _re(rf'alter\s+table{_END}', re.I)
# #169: statements that start like ones the rule reads, or that change how the rest is read, and that it cannot
# read: each is listed as unresolved, never passed over as if it changed nothing (TK-ARC-004)
_TABLE_START = _re(rf'create\s+(?:unlogged\s+)?table{_END}', re.I)
_SCHEMA_START = _re(rf'create\s+schema{_END}', re.I)
# a schema and nothing else: its name, if not exists and its owner; anything after them is a statement inside it
_PLAIN_SCHEMA = _re(rf'create\s+schema\s+(?:if\s+not\s+exists\s+)?'
                    rf'(?:{_IDENT}(?:\s+authorization\s+{_IDENT})?|authorization\s+{_IDENT})\s*', re.I)
_STRING_SETTING = _re(rf'{_START}standard_conforming_strings{_END}', re.I)
_TABLE_NOT_READ = 'table statement not understood'
_NAME_TOO_LONG = 'name longer than 63 bytes is truncated by PostgreSQL and is not read'
_SCHEMA_ELEMENTS = 'create schema with statements inside it is not read'
_STRINGS_CHANGED = ('standard_conforming_strings is set: with it off a backslash escapes a quote, and where the '
                    'strings of this file and the next ones end is not known')


def _alter_table(m):
    """(facts, reason) of an ALTER TABLE statement, split by top-level commas (〈定義：擷取結果〉, TK-ARC-004)."""
    body = m.group(2).strip(SPACE)
    masked, balanced = _masked(body)
    if not balanced:
        return [], _UNTRACKED
    actions = [a.strip(SPACE) for a in _split_top_commas(masked, masked)]
    if any(not a for a in actions):
        return [], _UNTRACKED
    rls_states = []
    for action in actions:
        rls = _ENABLE_OR_DISABLE_RLS.fullmatch(action)
        if rls:
            rls_states.append(rls.group(1).lower() == 'enable')
        elif _CHANGES_UNTRACKED.match(action) or _MENTIONS_RLS.search(action):
            return [], _UNTRACKED
    if not rls_states:
        return [], None
    table = _qualified(m.group(1))
    if not table:
        return [], _NO_SCHEMA
    return [{'kind': 'rls', 'table': table, 'enabled': enabled} for enabled in rls_states], None


def _read(statement):
    """(facts, reason) for one statement; ([], None) for a statement that does not touch tables, row level
    security or policies."""
    try:
        return _read_statement(statement)
    except _NameTooLong:
        return [], _NAME_TOO_LONG


def _read_statement(statement):
    if _STRING_SETTING.search(statement):  # first: it changes the reading of what follows, whatever else it does
        return [], _STRINGS_CHANGED
    if _DO.match(statement):
        return [], 'do block runs SQL that is not read'
    if _FUNCTION.match(statement):  # the body is not read; it matters only if it may change tables or policies
        return [], ('function or procedure body may change tables or policies and is not read'
                    if _MAY_CHANGE.search(statement) else None)
    if _DROPS_OR_ALTERS.match(statement):
        return [], _UNTRACKED
    m = _CREATE_TABLE.match(statement)
    if m:
        after = statement[m.end():]
        # the name ends at whitespace, at the column list or with the statement: U&"…" and a third part of the
        # name (database.schema.table) go on past what was read as the name
        if after and (after[0] not in SPACE + '(' or after.lstrip(SPACE).startswith('.')):
            return [], _TABLE_NOT_READ
        table = _qualified(m.group(1))
        return ([{'kind': 'table', 'name': table}], None) if table else ([], _NO_SCHEMA)
    if _TABLE_START.match(statement):  # e.g. create table"public"."t"(...): no space before the name
        return [], _TABLE_NOT_READ
    if _SCHEMA_START.match(statement) and not _PLAIN_SCHEMA.fullmatch(statement):
        return [], _SCHEMA_ELEMENTS
    if _POLICY_START.match(statement):
        m = _CREATE_POLICY.match(statement)
        if not m:
            return [], 'policy statement not understood'
        if not _qualified(m.group(2)):
            return [], _NO_SCHEMA
        policy = _policy(m, statement)
        return ([policy], None) if policy else ([], 'policy statement not understood')
    if _ALTER_START.match(statement):
        m = _ALTER_TABLE.match(statement)
        return _alter_table(m) if m else ([], _UNTRACKED)
    return [], None


def _is_nonempty_str(v):
    return isinstance(v, str) and bool(v)


def _is_qualified_table(v):
    return isinstance(v, str) and '.' in v[1:-1]


def _is_opt_str(v):
    return v is None or isinstance(v, str)


POLICY_COMMANDS = ('select', 'insert', 'update', 'delete', 'all')  # 〈定義：擷取結果〉
_BOOL_CHECK = (lambda v: isinstance(v, bool), 'a boolean')
_TABLE_CHECK = (_is_qualified_table, 'a schema.table string')

# What an extracted fact must carry, by kind, and nothing else (〈定義：擷取結果〉, TK-DAT-007). A model's
# confidence or rationale, or a reference to an execution or an observation, are not extracted and have no place here.
_FACT_CHECKS = {
    'table': {'name': _TABLE_CHECK},
    'rls': {'table': _TABLE_CHECK, 'enabled': _BOOL_CHECK},
    'policy': {
        'name': (_is_nonempty_str, 'a non-empty string'),
        'table': _TABLE_CHECK,
        'permissive': _BOOL_CHECK,
        'command': (lambda v: v in POLICY_COMMANDS, f'one of {POLICY_COMMANDS}'),
        'roles': (lambda v: isinstance(v, list) and bool(v) and all(_is_nonempty_str(r) for r in v),
                  'a non-empty list of role names'),
        'using': (_is_opt_str, 'a string or null'),
        'with_check': (_is_opt_str, 'a string or null'),
    },
}
FACT_FIELDS = {k: set(v) for k, v in _FACT_CHECKS.items()}
REGISTERED_RULES = (RULE,)
COMMON_FIELDS = {'kind', 'source', 'method', 'supported_version'}


def codefact_problems(record):
    """Why record is not a CodeFact (〈定義：擷取結果〉, TK-DAT-007); empty when it is.

    A CodeFact comes from a registered extraction rule, is of a kind the rule extracts, has all and only the
    fields of that kind with valid values, and has a source location with a positive line number. What a model
    proposed or an observation showed fails these checks, so it cannot be stored as a CodeFact.
    """
    if not isinstance(record, dict):
        return ['CodeFact must be an object']
    kind = record.get('kind')
    if not isinstance(kind, str) or kind not in FACT_FIELDS:
        return [f"kind {kind!r} is not extracted by {RULE}"]
    problems = []
    if record.get('method') not in REGISTERED_RULES:
        problems.append(f"method {record.get('method')!r} is not a registered extraction rule")
    source = record.get('source')
    if not (isinstance(source, dict) and _is_nonempty_str(source.get('file'))
            and isinstance(source.get('line'), int) and not isinstance(source.get('line'), bool)
            and source['line'] >= 1):
        problems.append('source needs a file and an integer line')
    elif set(source) != {'file', 'line'}:
        problems += [f"source field {k!r} is not part of a CodeFact source"
                     for k in sorted(set(source) - {'file', 'line'})]
    if record.get('supported_version') != SUPPORTED_VERSION:
        problems.append(f"supported_version {record.get('supported_version')!r} is not {SUPPORTED_VERSION!r}")
    allowed = FACT_FIELDS[kind] | COMMON_FIELDS
    problems += [f"field {k!r} is not part of an extracted {kind} fact" for k in sorted(set(record) - allowed)]
    for field, (ok, expected) in _FACT_CHECKS[kind].items():
        if field not in record:
            problems.append(f"missing field {field!r} of an extracted {kind} fact")
        elif not ok(record[field]):
            problems.append(f"field {field!r} of an extracted {kind} fact must be {expected}")
    return problems


def require_codefacts(facts):
    """Raise ValueError when `facts` is not a list of valid CodeFacts (〈定義：擷取結果〉, TK-DAT-007)."""
    if not isinstance(facts, list):
        raise ValueError('facts must be a list of CodeFacts')
    not_facts = [p for f in facts for p in codefact_problems(f)]
    if not_facts:  # TK-DAT-007: only extraction makes a CodeFact; anything else is refused
        raise ValueError('the inventory holds something that is not a CodeFact: ' + '; '.join(not_facts))


def read_migrations(project):
    """The SQL migrations of a project as extract_facts takes them: project-relative path -> text, in path order;
    None for a file that cannot be read or decoded (extract_facts lists it as unresolved). A project without
    supabase/migrations gives nothing."""
    root, found = Path(project), {}
    for path in sorted(root.glob('supabase/migrations/*.sql')):
        try:
            found[path.relative_to(root).as_posix()] = path.read_text(encoding='utf-8')
        except (UnicodeDecodeError, OSError):
            found[path.relative_to(root).as_posix()] = None
    return found


def extract_facts(files):
    """The facts and the unresolved content of every SQL migration in files.

    Returns {'rule', 'facts', 'unresolved'}: each fact has its kind, source file and line and the rule that
    produced it; each unresolved entry has file, line and reason (line 0: the whole file). Unresolved content
    is listed, never taken as absent (TK-ARC-004), and makes the inventory incomplete (〈定義：覆蓋面向〉).
    """
    facts, unresolved = [], []
    for path in sorted(p for p in files if MIGRATIONS.search(p)):
        if not isinstance(files[path], str):
            unresolved.append({'file': path, 'line': 0, 'reason': 'file could not be read'})
            continue
        statements, never_closed = _statements(files[path])
        for line, statement in statements:
            found, reason = _read(statement)
            for fact in found:
                facts.append({**fact, 'source': {'file': path, 'line': line}, 'method': RULE,
                              'supported_version': SUPPORTED_VERSION})
            if reason:
                unresolved.append({'file': path, 'line': line, 'reason': reason})
        if never_closed:
            unresolved.append({'file': path, 'line': never_closed, 'reason': 'string, comment or $-quote is never closed'})
    return {'rule': RULE, 'facts': facts, 'unresolved': unresolved}
