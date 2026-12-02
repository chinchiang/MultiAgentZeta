"""Input budget assembly and atomic cost budget ledger (TK-REV-006 to TK-REV-009,
TK-BUD-001, TK-BUD-002, TK-BUD-004).

Interface:
  input_budget(context_limit, output_reserve_ratio=0.15, safety_margin_ratio=0.10) -> int
  assemble_slices(sections, budget, counter=len) -> dict
  CostLedger(max_cost_usd, strict=True)
  reject_model_limit_extension(requested) -> dict
"""
import math
import threading
from decimal import Decimal

PRIORITY_ORDER = (
    'instructions_and_schema',  # (1)
    'checklist',                # (2)
    'requirements',             # (3)
    'entry_code',               # (4)
    'auth_helpers',             # (5)
    'data_access_code',         # (6)
    'schema_and_policies',      # (7)
    'other_call_chain',         # (8)
)
MANDATORY_PREFIX = PRIORITY_ORDER[:3]
SHARED_HEADER = PRIORITY_ORDER[:5]
POLICY_VERSION = 'budget-policy-v1'


def input_budget(context_limit, output_reserve_ratio=0.15, safety_margin_ratio=0.10):
    """TK-REV-006: input budget = context_limit - output_reserve - safety_margin."""
    if context_limit <= 0:
        raise ValueError('context_limit must be positive')
    if not (0 <= output_reserve_ratio < 1 and 0 <= safety_margin_ratio < 1):
        raise ValueError('ratios must be in [0, 1)')
    reserve = int(context_limit * output_reserve_ratio)
    margin = int(context_limit * safety_margin_ratio)
    budget = context_limit - reserve - margin
    if budget <= 0:
        raise ValueError('output_reserve and safety_margin exceed context_limit')
    return budget


def _cost(items, counter):
    return sum(counter(item['content']) for item in items)


def assemble_slices(sections, budget, counter=len):
    """Assemble review slice(s) within `budget` following PRIORITY_ORDER (TK-REV-007, TK-REV-008, TK-REV-009).

    `sections` maps priority key -> list of {'symbol': str, 'content': str} (or a single str).
    - Never summarizes code with a model (TK-REV-009).
    - If items 1-3 (MANDATORY_PREFIX) exceed `budget`, returns status='blocked'.
    - If everything fits in `budget`, returns status='fits' with 1 slice.
    - If total exceeds `budget`, deterministically splits into sub-slices, each repeating SHARED_HEADER
      (or MANDATORY_PREFIX if SHARED_HEADER itself exceeds budget, omitting excess header symbols),
      and distributing remaining items.
    - Any symbol that individually cannot fit alongside the header is omitted and listed in `omitted_symbols`,
      with status='partial' (TK-REV-008).
    """
    normalized = {}
    for key in PRIORITY_ORDER:
        raw = sections.get(key) or []
        if isinstance(raw, str):
            normalized[key] = [{'symbol': key, 'content': raw}] if raw else []
        else:
            normalized[key] = [
                {'symbol': item['symbol'], 'content': item['content']} if isinstance(item, dict)
                else {'symbol': f'{key}[{i}]', 'content': str(item)}
                for i, item in enumerate(raw)
            ]

    mandatory = [item for k in MANDATORY_PREFIX for item in normalized[k]]
    if _cost(mandatory, counter) > budget:
        return {
            'status': 'blocked',
            'reason': 'budget too small for mandatory prefix (instructions_and_schema, checklist, requirements)',
            'budget': budget,
            'slices': [],
            'omitted_symbols': [],
        }

    all_items = [(k, item) for k in PRIORITY_ORDER for item in normalized[k]]
    if sum(counter(item['content']) for _, item in all_items) <= budget:
        return {
            'status': 'fits',
            'reason': None,
            'budget': budget,
            'slices': [{k: normalized[k] for k in PRIORITY_ORDER}],
            'omitted_symbols': [],
        }

    # Try repeating SHARED_HEADER (1..5); if 4..5 don't fit with room for at least mandatory, repeat 1..3 + fit 4..5
    header_items = []
    omitted = []
    for k in SHARED_HEADER:
        for item in normalized[k]:
            if sum(counter(h['content']) for _, h in header_items) + counter(item['content']) <= budget:
                header_items.append((k, item))
            elif k in MANDATORY_PREFIX:
                return {'status': 'blocked', 'reason': 'mandatory prefix exceeds budget', 'budget': budget, 'slices': [], 'omitted_symbols': []}
            else:
                omitted.append(item['symbol'])

    header_cost = sum(counter(item['content']) for _, item in header_items)
    tail_items = [(k, item) for k in PRIORITY_ORDER[len(SHARED_HEADER):] for item in normalized[k]]

    slices = []
    current = []
    current_cost = header_cost

    def _flush():
        nonlocal current, current_cost
        s = {k: [] for k in PRIORITY_ORDER}
        for k, item in header_items + current:
            s[k].append(item)
        slices.append(s)
        current = []
        current_cost = header_cost

    for k, item in tail_items:
        c = counter(item['content'])
        if header_cost + c > budget:
            omitted.append(item['symbol'])
            continue
        if current_cost + c > budget and current:
            _flush()
        current.append((k, item))
        current_cost += c

    if current or not slices:
        _flush()

    return {
        'status': 'partial' if omitted else 'split',
        'reason': 'partial review: some symbols could not fit in any sub-slice' if omitted else None,
        'budget': budget,
        'slices': slices,
        'omitted_symbols': omitted,
    }


class CostLedger:
    """Atomic pre-dispatch cost budget ledger (TK-BUD-001, TK-BUD-002)."""

    def __init__(self, max_cost_usd, *, strict=True):
        if (isinstance(max_cost_usd, bool) or not isinstance(max_cost_usd, (int, float))
                or not math.isfinite(max_cost_usd) or max_cost_usd < 0):
            raise ValueError('max_cost_usd must be a non-negative number')
        self.max_cost_usd = float(max_cost_usd)
        self.strict = bool(strict)
        self._lock = threading.Lock()
        self._spent = Decimal(0)
        self._reserved = {}   # job_id -> amount
        self._uncertain = {}  # job_id -> amount (TK-BUD-001 #4: never released early)

    def snapshot(self):
        with self._lock:
            reserved = sum(self._reserved.values())
            uncertain = sum(self._uncertain.values())
            available = max(0, Decimal(str(self.max_cost_usd)) - self._spent - reserved - uncertain)
            return {
                'max_cost_usd': self.max_cost_usd,
                'strict': self.strict,
                'spent_usd': float(self._spent),
                'reserved_usd': float(reserved),
                'uncertain_usd': float(uncertain),
                'available_usd': float(available),
            }

    def reserve(self, job_id, estimated_max_cost, *, provider_supports_cap=True):
        """Atomically reserve `estimated_max_cost` for `job_id` before dispatch."""
        if self.strict and not provider_supports_cap:
            return False, 'strict cost cap cannot be claimed when provider cannot cap per-call cost (TK-BUD-002)'
        if not math.isfinite(estimated_max_cost) or estimated_max_cost < 0:
            return False, 'estimated cost must be finite and non-negative'
        estimated_max_cost = Decimal(str(estimated_max_cost))
        with self._lock:
            if job_id in self._reserved or job_id in self._uncertain:
                return False, f'job {job_id!r} already has an active reservation'
            used = self._spent + sum(self._reserved.values()) + sum(self._uncertain.values())
            if used + estimated_max_cost > Decimal(str(self.max_cost_usd)):
                return False, f'budget exceeded: used+reserved={used:.6f}, needed={estimated_max_cost:.6f}, max={self.max_cost_usd:.6f}'
            self._reserved[job_id] = estimated_max_cost
            return True, None

    def settle(self, job_id, actual_cost=0.0, *, uncertain=False):
        """Settle a reservation after execution. If `uncertain=True`, keeps the reserved amount locked."""
        with self._lock:
            reserved = self._reserved.pop(job_id, None)
            if reserved is None:
                raise KeyError(f'no active reservation for job {job_id!r}')
            if uncertain:
                self._uncertain[job_id] = reserved
            else:
                self._spent += Decimal(str(actual_cost))


def reject_model_limit_extension(requested):
    """TK-BUD-004: models may never extend time, request, concurrency, or cost limits."""
    return {
        'accepted': False,
        'reason': 'models may not extend ScanManifest execution limits (TK-BUD-004)',
        'ignored_request': requested,
    }
