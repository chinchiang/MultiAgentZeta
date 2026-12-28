"""Markdown rendering for scan reports, review/relaxation issues, and acceptance records
(TK-EVD-002, TK-EVD-003).
"""
import json
import re

from toolkit import control, policy, threats
from toolkit.report import (
    REVIEW_LABELS,
    validate,
    RUN_LABELS,
    RESULT_LABELS,
    FEEDBACK_ENABLED_LABELS,
    FEEDBACK_STATE_READ_LABELS,
    FEEDBACK_STATE_WRITTEN_LABELS,
    FEEDBACK_STOP_LABELS,
    FINDING_LABELS,
    COMPLETED_NOTE,
    DECISION_STATES,
    WAITING_STATES,
    FINDING_REVIEW_STATES,
    FINDING_REVIEW_LABELS,
    OPTION_LABELS,
    REVIEW_TYPE_LABELS,
    OUTBOUND_LABELS,
    ISOLATION_METHOD_LABELS,
    APPROVAL_LABELS,
    RELAXATION_KIND_LABELS,
    RELAXATION_OPTION_LABELS,
    OBSERVATION_KIND_LABELS,
    OBSERVATION_SCOPE_LABELS,
    OBSERVATION_DISPOSITION_LABELS,
    OBSERVATION_CHANNEL_LABELS,
    REVIEW_OUTCOME_LABELS,
    SECRET_KIND_LABELS,
    INJECTION_SIGNAL_LABELS,
    INJECTION_SOURCE_LABELS,
    REVIEW_COVERAGE_LABELS,
    ITEM_STATE_LABELS,
    GATE_LABELS,
    MISSING_LABELS,
    PATH_LABELS,
    THREAT_SOURCE_LABELS,
    THREAT_ORIGIN_LABELS,
    THREAT_PROPOSAL_LABELS,
    THREAT_CLAIM_LABELS,
    THREAT_STATE_LABELS,
    THREAT_OPERATION_LABELS,
    CONVERSION_LABELS,
    PRECONDITION_LABELS,
    RESOURCE_LIMIT_LABELS,
    CLEANUP_LABELS,
    ABORT_SOURCE_LABELS,
    ABORT_STEP_LABELS,
    ABORT_TIME_LABELS,
    SESSION_LABELS,
    BUILD_PART_LABELS,
    BUILD_PART_ORDER,
    RESUME_SOURCE_LABELS,
    PREVIOUS_ENVIRONMENT_LABELS,
    COMPLETENESS_LABELS,
    CLAIM_LABELS,
    RATE_LABELS,
    RATE_STATE_LABELS,
    SELF_VALIDATION_NOTE,
    FINDING_LISTS,
    NOT_JUDGED,
    PACKAGE_STATUS_LABELS,
    PACKAGE_ITEM_LABELS,
    INCOMPLETE_NOTE,
    ACCEPTANCE_MODE_LABELS,
    INDEPENDENT_REVIEW_LABELS,
    BASELINE_LABELS,
    CONFIDENCE_LABELS,
    ACCEPTANCE_OVERALL_LABELS,
    ACCEPTANCE_RESULT_LABELS,
    GROUP_CASE_LABELS,
    ACCEPTANCE_GROUP_LABELS,
    ACCEPTANCE_EXPECTED_LABELS,
    ACCEPTANCE_KIND_LABELS,
    ACCEPTANCE_MISSING_LABELS,
    ACCEPTANCE_OPEN_LABELS,
    ACCEPTANCE_SCOPE_LABELS,
    ACCEPTANCE_RUN_LABELS,
)

# Spec names for the codes used in the JSON report.


# Every text of a report that a person or a file outside the toolkit wrote (a ScanManifest, a BuildRecipe, a
# control-zone record, the platform) goes through one of these before it reaches the Markdown (TK-EVD-002).

# One pass, so no escape is escaped again: the backslash is escaped too, or `\![x](url)` would come out as `\\![x](url)`,
# a literal backslash followed by an image. Brackets and `!` are escaped wherever they are, which leaves no image, link
# or link reference definition (`[r]: url`) to the text, and `<`, `>`, `&` leave no raw HTML, autolink or entity.
_INLINE_ESCAPES = str.maketrans({'\\': '\\\\', '[': '\\[', ']': '\\]', '!': '\\!',
                                 '&': '&amp;', '<': '&lt;', '>': '&gt;'})


def _inline(text):
    """Single-line escaped text safe in Markdown prose: no line break, no raw HTML, no image and no link (TK-EVD-002)."""
    return ' '.join(str(text).split()).translate(_INLINE_ESCAPES)


def _code(text):
    """Single-line Markdown code span that untrusted backticks or HTML cannot break out of (TK-EVD-002)."""
    s = ' '.join(str(text).split())
    ticks = max((len(m.group(0)) for m in re.finditer(r'`+', s)), default=0)
    fence = '`' * (ticks + 1)
    pad = ' ' if not s or s[0] in '` ' or s[-1] in '` ' else ''
    return f'{fence}{pad}{s}{pad}{fence}'


def _cell(text):
    """Free text inside one Markdown table cell: no line break, no cell border, and no HTML, which a renderer
    would act on (a comment opener hides the rest of the report)."""
    return _inline(text).replace('|', '\\|')


def _tcode(text):
    """A code span inside one Markdown table cell: a cell border ends the cell even inside a code span."""
    return _code(text).replace('|', '\\|')


def _codes(values, cell=False):
    return '、'.join((_tcode if cell else _code)(v) for v in values)


def _confirmation_summary(listed):
    """TK-REQ-003 各類待確認數量 by source, for the list version they come from (TK-REQ-004), and the
    items approved by one person (〈定義：確認清單〉 單人核准)."""
    t = listed['s2_template']
    lines = ['', '## 確認狀態摘要', '',
             f'- **確認清單**：{_code(listed["path"])} v{_inline(listed["list_version"])}（{_code(listed["digest"])}）'
             + ('；本次產生或更新，待負責人處理：處理其中待確認的項目，再以此路徑與摘要更新 ScanManifest 的引用'
                if listed['updated'] else ''),
             f'- **S2 範本**：{_code(t["policy_template_id"])} v{_inline(t["version"])}（{_code(t["digest"])}）',
             *_list_signature_lines(listed), '',
             '| 來源 | ' + ' | '.join(REVIEW_LABELS.values()) + ' |',
             '| :--- |' + ' ---: |' * len(REVIEW_LABELS)]
    for source, counts in listed['summary'].items():
        lines.append(f'| {_cell(source)} | ' + ' | '.join(_cell(counts[s]) for s in REVIEW_LABELS) + ' |')
    lines += ['', f'- 範圍外 {_inline(listed["out_of_scope"])} 項（不是處理狀態，不計入上表）']
    if listed['single_approval']:
        lines.append('- 單人核准（放寬預設的不適用與合法例外，尚無第二人核准，TK-REQ-014）：'
                     + _codes(listed['single_approval']))
    return lines


def _list_signature_lines(listed):
    """The lines on the owner's signature of the list the run read (〈定義：確認清單〉 簽章, #215), and that a list
    the run wrote anew needs signing again."""
    signed = listed['signature']
    if 'key_fingerprint' not in signed:
        return [f'- **簽章**：不成立（{_inline(signed["problem"])}），本次所有處理都當待確認']
    lines = [f'- **簽章**：應用負責人 {_inline(signed["principal"])} 的金鑰 {_code(signed["key_fingerprint"])}']
    if signed['digest'] != listed['digest']:
        lines.append(f'- 簽章涵蓋的是本次讀取的版本（{_code(signed["digest"])}）；本次寫回的版本須由負責人審閱後重新簽署，'
                     '否則下一次執行不採用其中的處理')
    return lines


def _operations(ops):
    """Resource × HTTP method operations of 〈定義：測試授權紀錄〉 as one line."""
    return '；'.join(f'{_code(o["resource"])} ' + '、'.join(_inline(m) for m in o['methods']) for o in ops)


def _authorization_section(doc):
    """〈定義：測試授權紀錄〉: what the run was authorized for, by whom (declared, not verified), and the extra
    approvals its tests ran under (TK-ENV-001); and the source changes made for it (TK-ENV-006)."""
    a = doc['authorization']
    lines = ['', '## 測試授權', '',
             f'- **授權紀錄**：{_code(a["path"])}（{_code(a["digest"])}）',
             '- **目標**：' + _codes(a['targets']) + f'（{_inline(a["environment"])}）',
             f'- **期間**：{_inline(a["valid_from"])} 至 {_inline(a["valid_until"])}',
             f'- **資料範圍**：{_inline(a["data_scope"])}',
             '- **允許操作**：' + _operations(a['operations']),
             f'- **簽發**：{_inline(a["issued_by"])} {_inline(a["issued_at"])}；應用負責人 {_inline(a["roles"]["app_owner"])}，'
             f'執行者 {_inline(a["roles"]["operator"])}'
             '（身分未經驗證：是宣告的名稱，TK-HRV-004 的經驗證身分目前只用於覆核紀錄）',
             f'- **簽章**：應用負責人 {_inline(a["signature"]["principal"])} 的金鑰 {_code(a["signature"]["key_fingerprint"])}'
             '（repo 的 trusted-signers 所列；驗證的是紀錄由這把金鑰簽署，紀錄中的名稱仍是宣告的）',
             f'- **目前版本**：{_code(a["current_versions"]["path"])}（{_code(a["current_versions"]["digest"])}），'
             f'{_inline(a["current_versions"]["issued_at"])} 簽發、至 {_inline(a["current_versions"]["valid_until"])}；'
             '負責人以同一把金鑰簽署，列出這份授權紀錄為目前版本（不在其中的版本即被取代；舊指標在到期前仍可被引用）']
    used = {}
    for e in doc['execution_records']:
        if e.get('approval_id'):
            used.setdefault(e['approval_id'], []).append(e.get('test_id', e['id']))
    for ap in a['extra_approvals']:
        tests = _codes(used.get(ap['approval_id'], [])) or '（本次未使用）'
        lines.append(f'- **額外核准** {_code(ap["approval_id"])}：{_inline(ap["by"])} {_inline(ap["at"])}，'
                     f'至 {_inline(ap["valid_until"])}；' + _operations(ap['operations'])
                     + f'；理由：{_inline(ap["reason"])}；用於 {tests}')
    lines.append('- 測試用原始碼變更：無（受測原始碼即 `source_digest` 釘選的版本）')
    return lines


# 〈定義：覆核紀錄〉: the options of 候選問題覆核 and the 覆核狀態 each one leaves; a finding with no decision
# is pending, or overdue past its deadline. toolkit.review and validate() share these.
# 〈定義：覆核紀錄〉 報告: 覆核狀態 and the options of 候選問題覆核.


def render_review_issue(finding, doc, option_of_label, kind='candidate_finding'):
    """Title and body of the issue a finding's review is made on (〈定義：覆核紀錄〉 工單). option_of_label maps
    each predefined platform label to its option; kind is the review type. The fingerprint is shown to people,
    never searched."""
    title = f'{REVIEW_TYPE_LABELS[kind]}：{_inline(finding["requirement_id"])}'
    options = '、'.join(f'`{label}`（{OPTION_LABELS[option]}）' for label, option in option_of_label.items())
    body = (f'- 指紋：{_code(finding["fingerprint"])}（{_inline(finding["fingerprint_version"])}）\n'
            f'- 需求：{_code(finding["requirement_id"])} 第 {finding["requirement_version"]} 版\n'
            f'- 提交：{_code(doc["commit"])}，執行：{_code(doc["run_id"])}\n\n'
            f'決定方式：先留言寫下理由，再加上其中一個標籤：{options}。留言本身不算決定。')
    if kind == 'not_reproduced':  # TK-HRV-002: what each option asks for, and what an exclusion takes
        tests = '、'.join(_code(x) for x in finding['execution_record_ids'])
        body = (f'- 候選組：{_codes(finding.get("candidate_groups") or [])}；這次嘗試的執行紀錄：{tests}（全部通過）\n' + body + '\n\n'
                '「本次未重現」不是終點，也不表示候選已排除：這些測試只以測試資料對照表表達得了的資料列與身分嘗試這個需求。'
                '理由請寫明：調整條件後重測要調整什麼；轉證據待補要怎麼補證；維持未重現時下次重測的觸發條件。\n\n'
                '改為已排除須有具體反證，不得只因未重現：先以 `review_record.py counter-evidence` 登記控制區中的反證檔'
                '（某次執行的輸出不算反證），再加上提出排除的標籤；由提出者以外、具資安人員或指定第二人角色的帳號'
                '加上核准排除的標籤後才生效。')
    return title, body






def _approval_label(relaxations, kind, subject):
    """The second approval of a relaxation in words; a relaxation the report does not list has none."""
    for r in relaxations or []:
        if (r['kind'], r['subject']) == (kind, subject):
            return APPROVAL_LABELS[r['approval']['state']]
    return APPROVAL_LABELS['single_approval']


def _account(account):
    return f'{_inline(account["login"])}（{_inline(account["id"])}）'




def _observations_section(doc):
    """〈定義：觀測紀錄〉 (TK-RUN-010): the unverified list. What the run saw beyond its plan, where it saw it,
    and that nothing was run for it."""
    found = doc.get('observations') or []
    lines = ['', '## 未驗證清單（新觀測）', '']
    if not found:
        return lines + ['（本次執行沒有觀測到計畫與盤點之外的路由、資料流或前置條件）'] + _feedback_lines(doc.get('feedback'))
    lines += [f'- 觀測到 {len(found)} 項計畫與盤點之外的內容。觀測只記錄，不產生新的測試或執行；'
              '以下各項都沒有驗證，不代表已涵蓋或安全（TK-RUN-010）。', '',
              '| 種類 | 對象 | 範圍判定 | 處置 | 來源（執行紀錄／證據／通道） | 原因 |', '| :--- | :--- | :--- | :--- | :--- | :--- |']
    for o in found:
        sources = '；'.join(f'{_tcode(s["execution_id"])}／{_tcode(s["evidence_id"])}／{OBSERVATION_CHANNEL_LABELS[s["channel"]]}' for s in o['sources'])
        lines.append(f'| {OBSERVATION_KIND_LABELS[o["kind"]]} | {_tcode(o["subject"])} | {OBSERVATION_SCOPE_LABELS[o["scope"]]} | '
                     f'{OBSERVATION_DISPOSITION_LABELS[o["disposition"]]} | {sources} | {_cell(o["reason"])} |')
    return lines + _feedback_lines(doc.get('feedback'))


def _proposals_line(proposed, from_model, from_observations, round_kept_out):
    """〈定義：候選測試宣告〉 檔案: what the candidate declarations file holds, and from where its groups came: the
    threats from the model that no test covers, and the in-scope observations of a feedback round. Of the groups not
    listed, round_kept_out are the feedback round's, kept out by its cap; the rest, the model's, by the whole run's."""
    n = proposed['counts']
    run_kept_out = n['not_listed'] - round_kept_out
    kept_out = '、'.join(([f'因整次執行上限未列出 {run_kept_out} 組'] if run_kept_out or not round_kept_out else [])
                        + ([f'因單輪上限未列出 {round_kept_out} 組'] if round_kept_out else []))
    came = '、'.join(([f'沒有相關測試的模型威脅 {from_model} 組'] if from_model else [])
                    + ([f'有界回饋的範圍內觀測 {from_observations} 組'] if from_observations else []))
    return (f'- **候選測試宣告（TK-THR-005）**：{came}；已列出宣告 {n["listed"]} 組'
            f'（共 {n["declarations"]} 筆，另有 {n["truncated"]} 筆因上限未列出）、不支援 {n["unsupported"]} 組、'
            f'需人工驗證 {n["needs_manual"]} 組、{kept_out}。宣告在 '
            f'{_code(proposed["file"])}（規則 {_code(proposed["rule"])}，內容摘要 {_code(proposed["digest"])}），'
            '由規則依確認項目、資源與建置配方的測試資料對照表列出，不採用模型的任何說法；'
            '這次執行沒有轉換或執行其中任何一筆，要執行須先經人確認。')


def _feedback_lines(record):
    """〈定義：有界回饋流程〉 (TK-RUN-011): the round, what it used, what it proposed and why it stopped, whether
    or not the run made any observation; a run without a feedback record has none."""
    lines = []
    if isinstance(record, dict):
        lines += ['', '### 有界回饋（TK-RUN-011）', '']
        lines.append(f'- **狀態**：{FEEDBACK_ENABLED_LABELS[record["enabled"]]}，第 {record["round"]} 回合，'
                     f'累計費用 ${record["cumulative_cost_usd"]:.4f}、累計時間 {record["cumulative_duration_seconds"]:.2f} 秒')
        lines.append(f'- **觀測摘要**：新增範圍內 {record["in_scope_new"]} 筆、重複略過 {record["duplicates_skipped"]} 筆、'
                     f'範圍外保留 {record["out_of_scope_held"]} 筆；提出候選宣告 {record["proposed_declarations"]} 筆'
                     + (f'（截斷 {record["truncated"]} 筆）' if record['truncated'] else ''))
        state_record = record['state_record']
        lines.append(f'- **跨輪狀態紀錄**：{FEEDBACK_STATE_READ_LABELS[state_record["read"]]}；'
                     + FEEDBACK_STATE_WRITTEN_LABELS[state_record['written']]
                     + ('' if state_record['written'] else f'（{_inline(state_record["reason"])}）'))
        if isinstance(record.get('candidate_declarations'), dict):  # named here when there is no model review
            lines.append(_proposals_line(record['candidate_declarations'], 0, record['proposed_groups'],
                                         record['not_listed_groups']))
        if record['stopped']:
            label = FEEDBACK_STOP_LABELS.get(record['stop_reason'], record['stop_reason'])
            lines.append(f'- **停止條件**：{label}' + (f'（{_inline(record["stop_detail"])}）' if record.get('stop_detail') else ''))
    return lines




def _secrets_lines(found):
    """〈定義：機密掃描與遮罩〉: what was masked on the way to the model and back, and what the project's files
    hold. Types, places and keyed hashes only; never a value."""
    used = found['scanner']
    by = (f'掃描器 {_code(used["name"])}' + (f'（執行檔摘要 {_code("sha256:" + used["binary_sha256"])}）' if used['binary_sha256']
                                            else '（內建，無執行檔）' if used['name'] == 'built-in' else ''))
    lines = ['', f'- **機密掃描與遮罩（TK-SEC-001～006）**：{by}，規則版本 {_code(found["rule_version"] or "—")}。送出前遮罩 '
             f'{found["input_masked"]} 處；模型輸出再掃描後遮罩 {found["output_masked"]} 處；'
             + (f'寫入報告前再掃描遮罩 {found["record_masked"]} 處。' if found['record_masked'] is not None else
                f'寫入報告前的再掃描失敗（{_inline(found.get("record_problem", ""))}），模型與供應商的自由文字不保留。')
             + (f'沒有送出的任務：{_codes(found["not_sent"])}（受阻，未改送原文，TK-SEC-002）。' if found['not_sent'] else '')
             + '找到的機密一律視為仍然有效，工具不以任何方式拿它去登入或驗證（TK-SEC-006）。',
             *[f'  - {_inline(x)}' for x in found['limitations']]]
    return lines + _project_secret_lines(found['project'])


def _project_secret_lines(project):
    lines = []
    if not project['scanned']:
        return lines + [f'  - 專案檔案的機密掃描沒有完成：{_inline(project["problem"])}。沒有掃描不代表沒有機密。']
    files = '、'.join(f'{SECRET_KIND_LABELS[k]} {project["files"][k]} 個' for k in ('source', 'config', 'build_artifact'))
    lines.append(f'  - 專案檔案掃描範圍（TK-SEC-010）：{files}；未掃描 {len(project["not_scanned"])} 個'
                 + (f'（{"；".join(_code(n["file"]) + "：" + _inline(n["reason"]) for n in project["not_scanned"])}），未掃描不代表乾淨'
                    if project['not_scanned'] else '') + f'；不進入的目錄：{_codes(project["skipped_directories"])}。')
    lines.append('  - 忽略規則清單：' + '；'.join(f'{_code(i["pattern"])}（{_inline(i["reason"])}）' for i in project['ignored']))
    lines.append(f'  - 專案檔案中的機密：{len(project["findings"])} 處' + ('。' if project['findings'] else '（規則沒有命中不代表沒有機密）。'))
    for f in project['findings']:
        front = ('；**可能出現在前端產物，尚未驗證是否可下載（TK-SEC-011）**'
                 if f.get('exposure') == 'potentially_exposed' else '；公開狀態未驗證')
        lines.append(f'    - {_code(f["type"])}：{_code(f["file"])} 第 {f["line"]} 行（{SECRET_KIND_LABELS[f["kind"]]}），'
                     f'指紋 {_code(f["fingerprint"])}，視為有效{front}')
    return lines


def _model_review_section(doc):
    """〈定義：模型審查的最小路徑〉: what was asked of which model, what each task came to, and where each
    candidate went. The model's own words are shown as such."""
    reviewed = doc.get('model_review')
    lines = ['', '## 模型審查', '']
    proposed = (reviewed or {}).get('candidate_declarations')
    if not reviewed:
        said = next((s.get('reason') or '' for s in doc.get('stages', []) if s.get('stage') == 'model_review'), '')
        if said.startswith('the run is blocked'):  # #186: a model was given, and the run was blocked before it was asked
            return lines + ['（本次執行沒有模型審查：已設定模型適配器，但執行受阻，沒有任何內容送往模型）']
        if said.startswith('the confirmation list or the project files were not read'):
            return lines + ['（本次執行沒有模型審查：已設定模型適配器，但確認清單或專案檔案沒有讀到，沒有任何內容送往模型）']
        return lines + ['（本次執行沒有模型審查：沒有設定模型適配器，沒有任何內容送往模型）']
    full = sum(t['coverage'] == 'full' for t in reviewed['tasks'])
    partial = sum(t['coverage'] == 'partial' for t in reviewed['tasks'])
    blocked_cnt = len(reviewed['tasks']) - full - partial
    lines += [f'- **審查組合版本（TK-REV-014）**：{_code(reviewed["bundle"]["version"])}'
              f'（檢查清單 {_code(reviewed["bundle"]["checklist_id"])} v{reviewed["bundle"]["checklist_version"]}）',
              f'- **適配器與模型家族**：{_code(reviewed["adapter"]["adapter_id"])}，家族 {_codes(reviewed["families"])}']
    gov = reviewed.get('governance')
    if isinstance(gov, dict):
        route = gov.get('route') or {}
        ledger = gov.get('cost_ledger') or {}
        if route:
            lines.append(f'- **資料路由（TK-RTE-002）**：情境 {_code(route.get("data_context", "—"))}、'
                         f'允許={"是" if route.get("allowed") else "否"}、區域 {_code(route.get("processing_region") or "—")}'
                         + (f'（{_inline(route["reason"])}）' if route.get('reason') else ''))
        if ledger:
            lines.append(f'- **費用帳本（TK-BUD-001）**：上限 {ledger.get("max_cost_usd", "未知")} USD、'
                         f'已使用 {ledger.get("spent_usd", "未知")} USD、保留未定 {ledger.get("uncertain_usd", "未知")} USD')
    lines += ['- **單一模型家族的限制（TK-MOD-013）**：',
              *[f'  - {_inline(x)}' for x in reviewed['limitations']],
              f'- **審查任務**：{len(reviewed["tasks"])} 個，完整審查 {full} 個、部分審查 {partial} 個、受阻 {blocked_cnt} 個。'
              '拒答、空回應、截斷、限流、逾時、端點不可用、格式錯誤與應答模型不符都是受阻，不是未發現（TK-MOD-006、TK-MOD-007）。', '',
              '| 任務 | 結果 | 審查狀態 | 模型逐項的說法（不計入覆蓋率，不是安全證據） |', '| :--- | :--- | :--- | :--- |']
    for t in reviewed['tasks']:
        said = '、'.join(f'{_tcode(i["item_id"])} {ITEM_STATE_LABELS[i["state"]]}' for i in t['item_states']) or '—'
        outcome = REVIEW_OUTCOME_LABELS[t['outcome']] + (f'：{_cell(t["detail"])}' if t['detail'] else '')
        cov_label = REVIEW_COVERAGE_LABELS[t['coverage']]
        if 'parts' in t:
            for number, part in enumerate(t['parts'], 1):
                state = '已送出' if part['sent'] else '未送出'
                cov_label += f'（切片 {number}：{state}，{_tcode(part["input_digest"] or "—")}）'
            # TK-REV-019: what each part said, beside what the task says of them together
            each = '；'.join(
                f'切片 {number}：' + ('、'.join(f'{_tcode(i["item_id"])} {ITEM_STATE_LABELS[i["state"]]}'
                                             for i in part['item_states']) or '—')
                for number, part in enumerate(t['parts'], 1))
            said = (f'合併：{said}（{each}）' if t['item_states'] else each)
        if t.get('omitted_symbols'):
            cov_label += f'（未送審符號：{_codes(t["omitted_symbols"])}）'
        lines.append(f'| {_tcode(t["task_id"])} | {outcome} | {cov_label} | {said} |')
    counts = '；'.join(f'家族 {_code(r["family"])}、組合 {_code(r["bundle_version"])}：{r["rejected"]} 件' for r in reviewed['rejected_counts'])
    lines += ['', f'- **候選（TK-REV-020）**：{len(reviewed["candidates"])} 件；拒收件數 {counts}'
              + ('' if reviewed['candidates'] else '（沒有候選不代表沒有問題）')]
    for c in reviewed['candidates']:
        about = f'{_code(c["object_ref"])}、需求 {_code(c["requirement_id"])}、清單項目 {_code(c["checklist_item"])}、根因 {_code(c["root_cause"])}' \
            if c['decision'] != 'rejected' else '（內容不採用）'
        lines.append(f'  - {_code(c["candidate_id"])}：{GATE_LABELS[c["decision"]]}；{about}'
                     + (f'；原因：{_inline(c["reason"])}' if c['reason'] else ''))
        if 'part' in c:
            lines.append(f'    - 來源切片 {c["part"]}：{_code(c["input_digest"])}')
        if c['preconditions_deduplicated']:  # #224: taken out before the gate
            d = c['preconditions_deduplicated']
            lines.append(f'    - 前置條件去掉重複值：{_codes(d["before"])} → {_codes(d["after"])}（在門檻之前，#224）')
        if c['requirement_id_completed']:  # #225: given before the gate
            d = c['requirement_id_completed']
            lines.append(f'    - 需求識別碼補上資源：{_code(d["before"])} → {_code(d["after"])}（確認清單中唯一符合者，在門檻之前，#225）')
        if c['claim']:
            lines.append(f'    - 模型的主張（原文，僅供閱讀，不參與任何判定）：{_inline(c["claim"])}')
    merged = [g for g in reviewed['groups'] if len(g['members']) > 1]
    lines += ['', f'- **去重（TK-DAT-005）**：未拒收的候選 {sum(len(g["members"]) for g in reviewed["groups"])} 件，'
              f'去重後 {len(reviewed["groups"])} 組，其中 {len(merged)} 組合併了多件。只有需求、資源、根因、程式位置、'
              '入口與權限路徑（前置條件）全部相同才合併；描述相似不合併，根因未知的候選不與任何候選合併。'
              '原始候選與提出者都保留。']
    for g in reviewed['groups']:
        who = '；'.join(f'{_code(m["candidate_id"])}（任務 {_code(m["task_id"])}、家族 {_code(m["family"])}、'
                       f'組合 {_code(m["bundle_version"])}）' for m in g['members'])
        lines.append(f'  - {_code(g["group_id"])}：{GATE_LABELS[g["status"]]}；{_code(g["object_ref"])}、需求 '
                     f'{_code(g["requirement_id"])}、根因 {_code(g["root_cause"])}；原始候選與提出者：{who}')
    lines += ['', f'- **補證隊列（TK-DAT-006）**：{len(reviewed["evidence_queue"])} 組。隊列中的候選是保留、不是拒收，'
              '也不代表安全；沒有完整程式路徑不是拒收的理由。' + ('' if reviewed['evidence_queue'] else '（隊列是空的）')]
    by_id = {c['candidate_id']: c for c in reviewed['candidates']}
    for q in reviewed['evidence_queue']:
        paths = '、'.join(sorted({PATH_LABELS[by_id[i]['path']] for i in q['candidate_ids']}))
        lines.append(f'  - {_code(q["group_id"])}（候選 {_codes(q["candidate_ids"])}）：缺 '
                     + '、'.join(MISSING_LABELS[m] for m in q['missing']) + f'；{paths}；原因：{_inline(q["reason"])}')
    if isinstance(proposed, dict):  # 〈定義：候選測試宣告〉 (#192); the file holds a feedback round's groups too
        observed = (doc.get('feedback') or {}).get('proposed_groups') or 0
        kept_out = (doc.get('feedback') or {}).get('not_listed_groups') or 0
        lines += ['', _proposals_line(proposed, proposed['counts']['groups'] - observed, observed, kept_out)]
    lines += _secrets_lines(reviewed['secrets'])
    guard = reviewed['injection']
    lines += ['', f'- **類指令內容警示（TK-PIJ-004，交由覆核）**：規則版本 {_code(guard["rule_version"])}，{len(guard["warnings"])} 處。'
              '警示只是輔助訊號：不改變任何決定，沒有警示也不代表文字無害。' + ('' if guard['warnings'] else '（沒有警示）'),
              *[f'  - {_inline(x)}' for x in guard['limitations']]]
    for w in guard['warnings']:
        where = f'候選 {_code(w["candidate_id"])}' if w['candidate_id'] else f'任務 {_code(w["task_id"])}'
        lines.append(f'  - {where}，{INJECTION_SOURCE_LABELS[w["source"]]}，欄位 {_code(w["field"])}：'
                     + '、'.join(INJECTION_SIGNAL_LABELS[s] for s in w['signals']))
    lines += ['', '- **來源鏈（TK-PIJ-005）**：每個候選都記下產生它的適配器與模型家族、審查任務、審查組合版本與輸入摘要'
              '（遮罩後實際送出的內容的摘要）；發現輸入被污染時，可依輸入摘要找出受影響的候選與威脅。']
    lines += ['', '- **審查模型的儲存庫權限（TK-EVD-011）**：沒有寫入權限、沒有合併權限；審查工作者只收到文字，'
              '收不到路徑、控制代碼或憑證。自動建立修復 PR 是需要另外明確啟用的獨立功能，這個版本沒有。']
    return lines




def _threats_note(doc):
    """What the threat list leaves untried, for the note of a completed run (TK-RUN-007)."""
    counts = doc.get('threat_summary') or {}
    if not counts.get('untested') and not counts.get('unsupported'):
        return ''
    return (f'威脅清單中另有 {counts.get("untested", 0)} 個威脅未測試、{counts.get("unsupported", 0)} 個不支援，'
            f'未測試與不支援都不代表安全（TK-THR-005、TK-RUN-007）。')


def _threats_section(doc):
    """〈定義：威脅清單與受控轉換〉: every threat with its state, then the declarations that did not become tests."""
    found = doc.get('threats') or []
    lines = ['', '## 威脅清單與測試規劃', '']
    if not found and not doc.get('conversions'):
        return lines + ['（沒有讀到確認清單或測試宣告，未產生威脅清單）']
    counts = doc['threat_summary']
    lines += [f'- **威脅數**：{counts["total"]} 個；已排程 {counts["scheduled"]}、未測試 {counts["untested"]}、'
              f'不支援 {counts["unsupported"]}。威脅由確認項目與盤點產生，不依賴模型告警（TK-THR-003）；'
              f'已排程只表示有測試，結果見各測試；未測試與不支援都不代表安全（TK-THR-005、TK-RUN-007）。', '',
              '| 威脅 | 需求 | 資源 | 操作 | 狀態 | 測試或原因 |', '| :--- | :--- | :--- | :--- | :--- | :--- |']
    results = {e['test_id']: e['result'] for e in doc.get('execution_records') or []
               if isinstance(e.get('test_id'), str)}  # a declaration whose id is not text has a record all the same
    for t in found:
        detail = _codes(t['declarations'], cell=True) if t['state'] == 'scheduled' else _cell(t['reason'])
        if t['source'] in threats.PROPOSAL_SOURCES:  # #190: the tests of its requirement and resource, and what they do not show
            ran = '、'.join(f'{_tcode(d)}（{RESULT_LABELS[results[d]]}）' if d in results else _tcode(d)
                           for d in t.get('related_tests') or [])
            what = THREAT_PROPOSAL_LABELS[t['source']]  # 候選 (the model's) or 觀測提案 (an observation's)
            claim = THREAT_CLAIM_LABELS[t['source']]
            detail = (f'同一個需求與資源有測試：{ran}。這不表示{claim}的路徑被測過，{what}不因此排除' if ran
                      else '沒有任何測試宣告涵蓋這個需求與資源')
            origin = (f'由執行 {_tcode(t["carried_from"]["run_id"])} 的{THREAT_ORIGIN_LABELS[t["source"]]}提出；'
                      if t.get('carried_from') else '')
            if t['declarations']:  # #194: declarations listed for the candidate, confirmed by a person, became tests
                own = '、'.join(f'{_tcode(d)}（{RESULT_LABELS[results[d]]}）' if d in results else _tcode(d) for d in t['declarations'])
                detail = (f'{origin}為這個{what}列出並經人確認的宣告已成為測試：{own}。這些測試以測試資料對照表的資料列與身分'
                          f'嘗試這個需求；{claim}的若是對照表與範本表達不了的路徑，不算被測過')
            elif t.get('carried_from'):
                detail = f'{origin}為它列出的宣告沒有一筆成為測試：{_cell(t["reason"])}'
        operation = THREAT_OPERATION_LABELS[t['operation']] if t['operation'] else f'（{THREAT_SOURCE_LABELS[t["source"]]}）'
        lines.append(f'| {_tcode(t["threat_id"])} | {_tcode(t["requirement_id"])} v{t["requirement_version"]} | {_tcode(t["resource"])} | '
                     f'{operation} | {THREAT_STATE_LABELS[t["state"]]} | {detail} |')
    failed = [c for c in doc.get('conversions') or [] if c['result'] != 'converted']
    lines += ['', f'- **測試宣告的轉換（TK-DAT-010）**：{len(doc.get("conversions") or [])} 筆，其中 {len(failed)} 筆沒有轉成測試'
              + ('：' if failed else '')]
    for c in failed:
        unmet = next((PRECONDITION_LABELS[name] for name, held in c['preconditions'].items() if held is False), None)
        lines.append(f'  - {_code(c["declaration"])}：{CONVERSION_LABELS[c["result"]]}' + (f'（{unmet}）' if unmet else '')
                     + f'；{_inline(c["reason"])}')
    return lines + _candidate_source_lines(doc)


def _candidate_source_lines(doc):
    """〈定義：威脅清單與受控轉換〉 候選來源的宣告 (#194): each declaration listed for a candidate group, with the
    run that listed it and who confirmed it, and the two records the run checked them against."""
    listed = [c for c in doc.get('conversions') or [] if c.get('candidate')]
    if not listed:
        return []
    used = sum(c['result'] == 'converted' for c in listed)
    lines = ['', f'- **候選來源的宣告（TK-THR-004）**：{len(listed)} 筆宣告是規則為模型的候選列出的，其中 {used} 筆經人確認後成為測試。'
             '沒有確認、確認的是另一個提交，或內容與確認時不同的宣告不產生測試，也不送出任何請求。'
             '確認者是確認紀錄中宣告的名稱，工具沒有向平台查證身分。']
    for key, label in (('candidate_declarations', '候選測試宣告檔'), ('declaration_decisions', '確認紀錄')):
        ref = doc.get(key)
        if ref:
            lines.append(f'  - {label}：{_code(ref["path"])}（{_code(ref["digest"])}）'
                         + (f'，由執行 {_code(ref["run_id"])} 產生' if ref.get('run_id') else ''))
    for c in listed:
        a = c['candidate']
        lines.append(f'  - {_code(c["declaration"])}：候選組 {_code(a["group_id"])}；'
                     + (f'由 {_inline(a["confirmer"])} 於 {_inline(a["decided_at"])} 接受，理由：{_inline(a["reason"])}'
                        if a.get('confirmer') else '沒有可用的確認，未成為測試'))
    return lines


def _relaxations_section(doc):
    """〈定義：第二人核准〉 (TK-REQ-014): each relaxation with who proposed and who decided, and the single
    approvals as the list for periodic review."""
    found = doc.get('relaxations') or []
    lines = ['', '## 放寬預設的核准', '']
    if not found:
        return lines + ['（本次執行沒有放寬預設的項目）']
    lines += ['| 種類 | 對象 | 版本 | 核准狀態 | 提出者 | 決定者 | 工單 |', '| :--- | :--- | ---: | :--- | :--- | :--- | ---: |']
    for r in found:
        a = r['approval']
        decision = a.get('decision')
        lines.append(f'| {RELAXATION_KIND_LABELS[r["kind"]]} | {_tcode(r["subject"])} | {_cell(r["version"] if r["version"] else "—")} | '
                     f'{APPROVAL_LABELS[a["state"]]} | {"、".join(_account(p) for p in a["proposed_by"]) or "—"} | '
                     f'{_account(decision["by"]) + "，" + _tcode(decision["at"]) if decision else "—"} | '
                     f'{_cell(a["issue"] if a["issue"] is not None else "未開立")} |')
    single = [r for r in found if r['approval']['state'] == 'single_approval']
    lines += ['', f'- **定期覆核清單（單人核准，{len(single)} 項）**：' + ('' if single else '（無）')]
    for r in single:
        a = r['approval']
        when = ('尚未開立工單，未開始計期' if a['issue'] is None else
                f'{_code(a["opened_at"])} 起，覆核期限 {_code(a["review_due"])}' + ('，**已逾期**' if a['overdue'] else ''))
        lines.append(f'  - {RELAXATION_KIND_LABELS[r["kind"]]} {_code(r["subject"])}：{when}')
    for r in found:
        if r['approval']['state'] == 'rejected':
            lines.append(f'- **已退回、不套用**：{RELAXATION_KIND_LABELS[r["kind"]]} {_code(r["subject"])}；'
                         f'理由：{_inline(r["approval"]["decision"]["reason"])}')
    return lines


def render_relaxation_issue(r, doc, option_of_label):
    """Title and body of the issue a relaxation is proposed and approved on (〈定義：第二人核准〉 工單)."""
    title = f'放寬預設的核准：{RELAXATION_KIND_LABELS[r["kind"]]} {_inline(r["subject"])}'
    options = '、'.join(f'`{label}`（{RELAXATION_OPTION_LABELS[option]}）' for label, option in option_of_label.items())
    body = (f'- 對象：{RELAXATION_KIND_LABELS[r["kind"]]} {_code(r["subject"])}'
            + (f' 第 {r["version"]} 版' if r['version'] else '') + '\n'
            f'- 內容摘要：{_code(r["content_digest"])}（內容改動後須重新提出與核准）\n'
            f'- 提交：{_code(doc["commit"])}，執行：{_code(doc["run_id"])}\n\n'
            f'處理方式：先留言寫下理由，再加上標籤：{options}。應用負責人提出，資安人員或指定的第二人核准或退回；'
            f'核准者不得是提出者。留言本身不算決定。')
    return title, body


def _test_data_lines(test_data, relaxations=None):
    """TK-SBX-011, TK-SBX-012: who states the test data is synthetic, and each domain exception with its second
    approval (TK-REQ-014)."""
    st = test_data['synthetic_statement']
    lines = [f'- **合成資料來源聲明（TK-SBX-011）**：{_inline(st["method"])}；確認者 {_inline(st["confirmed_by"])}，'
             f'{_code(st["confirmed_at"])}（資料是否為合成資料以此聲明為準，工具不自行推定）']
    for e in test_data['domain_exceptions']:
        lines.append(f'- **網域例外（TK-SBX-012，{_approval_label(relaxations, "domain_exception", e["account"])}）**：{_code(e["account"])}；理由：{_inline(e["reason"])}；'
                     f'確認者 {_inline(e["confirmed_by"])}，{_code(e["confirmed_at"])}')
    return lines


def _isolation_lines(isolation):
    """〈定義：E1 隔離〉 as checked after the stack started (TK-SBX-004, TK-ENV-008), with what it does not cover
    (TK-EVD-014)."""
    return [f'- **對外連線（TK-SBX-004）**：{OUTBOUND_LABELS[isolation["outbound"]]}'
            f'（{ISOLATION_METHOD_LABELS[isolation["method"]]}）',
            '- **宿主機入口（TK-ENV-008，只在本機回送位址）**：' + (_codes(isolation['host_access']) or '（無）'),
            '- **已檢查的容器（非特權、只接內部網路、未掛載宿主機控制通訊端與專案以外的路徑）**：'
            + _codes(isolation['containers_checked']),
            '- **每個容器的資源限制（TK-SBX-003）**：' + _resource_limits(isolation['resource_limits']),
            '- **隔離未涵蓋的範圍**：',
            *[f'  - {_inline(x)}' for x in isolation['limits']]]




def _resource_limits(limits):
    return '、'.join(label.format(limits[name]) for name, label in RESOURCE_LIMIT_LABELS.items() if name in limits)


def _build_lines(build):
    """〈定義：建置沙盒〉 (TK-SBX-008): where the build commands ran, with what the sandbox does not cover."""
    if build is None:
        return ['- **建置沙盒（TK-SBX-008）**：配方沒有建置命令，未執行任何建置']
    return [f'- **建置沙盒（TK-SBX-008）**：{len(build["commands"])} 個建置命令在沙盒內完成；映像 {_code(build["image"])}，'
            f'身分 {_code(build["user"])}（非特權、無能力），無網路，來源唯讀',
            '  - 資源限制（TK-SBX-003）：' + _resource_limits(build['limits']),
            '  - 沙盒未涵蓋的範圍：',
            *[f'    - {_inline(x)}' for x in build['not_covered']]]






def _attempts(count):
    """成功 n／嘗試 m, or that the part was not reached: a part without an attempt has no rate."""
    return f'成功 {count["successes"]}／嘗試 {count["attempts"]}' if count['attempts'] else '未嘗試'


def _build_measure_section(measure):
    """〈定義：環境建置的量測〉 (TK-ENV-006): each part on its own line, authentication per identity; never mixed into
    the coverage or any detection rate."""
    if not measure:
        return []
    lines = ['', '## 環境建置量測', '',
             '各項分開計算，不併入覆蓋比率與漏洞檢出率（TK-ENV-006）；沒有走到的步驟記為未嘗試，不算進分母。', '']
    for part in BUILD_PART_ORDER:
        if part == 'authentication':
            lines.append('- **各角色的認證成功率**：' + ('' if measure['authentication'] else '（沒有由工具登入的身分）'))
            lines += [f'  - {_code(name)}：{_attempts(count)}' for name, count in sorted(measure['authentication'].items())]
        else:
            lines.append(f'- **{BUILD_PART_LABELS[part]}**：{_attempts(measure[part])}')
    return lines




def _resume_section(doc):
    """〈定義：續跑〉 (TK-RUN-003): which run this one resumed, what was carried over from it and what ran again."""
    resume = doc.get('resume')
    if not resume:
        return []
    lines = ['', '## 續跑', '',
             f'- **續跑的對象**：執行 {_code(resume["previous_run_id"])}，依據：{RESUME_SOURCE_LABELS[resume["source"]]}',
             f'- **前次執行日誌的內容摘要**：{_code(resume["journal_digest"])}']
    if resume['report_digest']:
        lines.append(f'- **前次報告的內容摘要**：{_code(resume["report_digest"])}')
    lines.append(f'- **前次執行的環境**：{PREVIOUS_ENVIRONMENT_LABELS[resume["previous_environment"]]}')
    if resume['refused']:
        lines.append('- **拒絕續跑**：兩次執行的下列項目不同，沒有沿用任何結果，也沒有啟動環境：')
        lines += [f'  - {_inline(x)}' for x in resume['refused']]
        return lines
    lines.append(f'- **沿用的結果（{len(resume["carried"])} 個，本次沒有重新派送；證據留在前次執行，本報告不複製）**：'
                 + ('' if resume['carried'] else '（無）'))
    lines += [f'  - {_code(c["test_id"])}：前次紀錄 {_code(c["execution_id"])}（{_code(c["execution_digest"])}）'
              for c in resume['carried']]
    lines.append(f'- **本次重跑或重新檢查的案例（{len(resume["rerun"])} 個）**：' + ('' if resume['rerun'] else '（無）'))
    lines += [f'  - {_code(r["test_id"])}：{_inline(r["reason"])}' for r in resume['rerun']]
    return lines


def _cleanup_section(doc):
    """〈定義：中止與清理〉: the abort, if there was one, with its steps and times (TK-RUN-004 to TK-RUN-006), and
    whether the environment is gone (TK-ENV-003)."""
    abort, cleanup = doc.get('abort'), doc.get('cleanup')
    if not abort and not cleanup:
        return []
    lines = ['', '## 中止與清理', '']
    if abort:
        lines.append(f'- **中止（TK-RUN-004）**：由{ABORT_SOURCE_LABELS[abort["source"]]}觸發，'
                     f'{_code(abort["requested_at"])}；原因：{_inline(abort["reason"])}')
        lines.append('- **處理順序（TK-RUN-005）**：')
        lines += [f'  {i}. {ABORT_STEP_LABELS[s["step"]]}：{_code(s["at"])}（第 {s["seconds"]:g} 秒）'
                  for i, s in enumerate(abort['steps'], 1)]
        lines.append('- **中止時間（TK-RUN-006）**：')
        for name, label in ABORT_TIME_LABELS.items():
            value, limit = abort['seconds'][name], abort['limits_seconds'][name]
            shown = '未達到' if value is None else f'{value:g} 秒'
            lines.append(f'  - {label}：{shown}（上限 {limit:g} 秒）' + ('，**超過上限**' if name in abort['over_limit'] else ''))
        if abort['sessions']:
            lines.append('- **測試工作階段**：' + '、'.join(f'{_code(n)} {SESSION_LABELS[v]}'
                                                         for n, v in sorted(abort['sessions'].items())))
        lines.append('- **在途案例**：' + (f'{_code(abort["in_flight"])} 未完成，結果未知' if abort['in_flight']
                                         else '中止時沒有案例在執行'))
        lines.append('- **中止未涵蓋的範圍**：')
        lines += [f'  - {_inline(x)}' for x in abort['not_covered']]
    if cleanup:
        lines.append(f'- **環境清理（TK-ENV-003）**：{CLEANUP_LABELS[cleanup["environment"]]}')
        lines += [f'  - 殘留：{_inline(x)}' for x in cleanup['leftovers']]
    return lines


def _environment_section(env, relaxations=None):
    """〈定義：核心資料物件與相依紀錄〉 EnvironmentProfile: support-matrix warnings (TK-SCP-001) and known
    differences from E2 or production (TK-ENV-007, TK-EVD-005)."""
    lines = ['', '## 測試環境與差異', '']
    if not env:
        lines.append('- **測試環境**：本次執行未建立測試環境，尚無環境差異紀錄')
        return lines
    lines.append(f'- **環境模式**：{_code(env["mode"])}（{_code(env["profile_digest"])}）')
    if env['unsupported']:
        lines.append('- **支援矩陣外版本（不支援，TK-SCP-001）**：')
        lines += [f'  - {_inline(u)}' for u in env['unsupported']]
    if env['known_differences']:
        lines.append('- **環境差異（TK-ENV-007、TK-EVD-005）**：')
        lines += [f'  - {_inline(d)}' for d in env['known_differences']]
    else:
        lines.append('- **環境差異**：（無宣告差異）')
    return (lines + _test_data_lines(env['test_data'], relaxations) + _build_lines(env['build_sandbox'])
            + _isolation_lines(env['isolation']))


def _limits_section(limits):
    """〈定義：執行限制的執行〉: each limit as stated and what the run used of it."""
    def stated(value, unit=''):
        return f'{value}{unit}' if value is not None else '（未提供）'
    return ['', '## 執行限制', '',
            f'- 請求數：已用 {limits["requests"]}，上限 {stated(limits["max_requests"])}'
            '（測試案例的行為者請求與觀測者讀取；環境建置與重置的請求不計）',
            f'- 時間：已用 {limits["elapsed_seconds"]:.0f} 秒，上限 {stated(limits["max_duration_seconds"], " 秒")}',
            f'- 並行數：實際 {limits["concurrency"]}，上限 {stated(limits["max_concurrency"])}',
            '- 費用上限：案例的請求不計費；有模型審查時由費用帳本在送出前依它預留（TK-BUD-001）。'
            '網路允許清單在這個版本只檢查是否提供，清單所列目的地不會開放（TK-EVD-014）']


def _waiting_first(finding):
    """Sort key: findings waiting for review (待覆核, 逾期覆核) first, the longest wait first, those with no
    issue opened yet after them; decided findings last. sorted() keeps the report's order among equals."""
    review = finding['review']
    if review['state'] not in WAITING_STATES:
        return 2, 0
    opened = control.utc_time(review.get('opened_at'))
    return (1, 0) if opened is None else (0, opened.timestamp())


def _review_section(doc):
    """〈定義：覆核紀錄〉 報告: the record used, the count per review state and each finding's review."""
    ref = doc['review_record']
    lines = ['', '## 覆核', '',
             f'- **覆核紀錄**：{_code(ref["path"])}（{_code(ref["digest"])}）' if ref
             else '- **覆核紀錄**：這次執行沒有使用覆核紀錄，每一筆問題都待覆核',
             '- **數量**：' + '、'.join(f'{FINDING_REVIEW_LABELS[k]} {n}' for k, n in doc['review_summary'].items())]
    if not doc['findings']:
        return lines
    if any(f['fingerprint_version'] == 'fp-candidate-v1' for f in doc['findings']):
        lines.append('- **未重現問題的處置（TK-HRV-002）**：「本次未重現」表示為候選列出並經確認的測試全部通過，不表示候選已排除；'
                     '須由資安人員擇一處置並寫下理由。改為已排除須有登記的反證檔與提出者以外的第二人核准；'
                     '工具只核對反證檔的位置與摘要，內容是否成立由提出者與核准者負責。')
    lines += ['', '| 問題 | 覆核狀態 | 開始覆核 | 目前的決定 |', '| :--- | :--- | :--- | :--- |']
    for f in sorted(doc['findings'], key=_waiting_first):
        r = f['review']
        d = r.get('decision')
        decided = (f'{OPTION_LABELS[d["option"]]}：{_cell(d["by"]["login"])}（帳號 {_cell(d["by"]["id"])}）{_cell(d["at"])}；'
                   f'理由：{_cell(d["reason"])}' if d else '—')
        x = r.get('exclusion')
        if x:  # TK-HRV-002: who proposed the exclusion and what it rests on
            decided += (f'；排除由 {_cell(x["proposed_by"]["login"])}（帳號 {_cell(x["proposed_by"]["id"])}）於 {_cell(x["proposed_at"])} 提出，'
                        '反證檔：' + '、'.join(f'{_tcode(e["path"])}（{_tcode(e["digest"])}）' for e in x['counter_evidence']))
        if r.get('problem'):
            decided += f'；排除未生效：{_cell(r["problem"])}'
        lines.append(f'| {_tcode(f["id"])} | {FINDING_REVIEW_LABELS[r["state"]]} | {_cell(r.get("opened_at", "—"))} '
                     f'| {decided} |')
    return lines


# 〈定義：覆蓋面向〉 in Chinese: the completeness of the inventory, what the report claims to cover, the rates and what
# a rate with no number is called (TK-EVD-009).


def _coverage_lines(c):
    """The 覆蓋 section: counts, rates (a rate with no number says why, never a percentage), the tables and
    policies, and the unresolved, unsupported, excluded and refused-exclusion items one by one."""
    inv, tp = c['inventory'], c['tables_and_policies']
    rates = '；'.join(f"{RATE_LABELS[name]}：" + (f'{c[name] * 100:.1f}%' if c['states'][name] == 'measured'
                                                else RATE_STATE_LABELS[c['states'][name]]) for name in RATE_LABELS)
    lines = ['', '## 覆蓋', '', f'- 盤點來源：{_inline(c["inventory_source"])}',
             f'- 盤點完整性：{COMPLETENESS_LABELS[inv["completeness"]]}；宣告範圍：{CLAIM_LABELS[c["claim"]]}；'
             f'擷取規則 {_inline(inv["rule"])}、支援版本 {_inline(inv["supported_version"])}',
             f'- 分母 {c["denominator"]}、已執行 {c["executed"]}、有效判定 {c["valid_judgements"]}、受阻 {c["blocked"]}、'
             f'錯誤 {c["errors"]}、未測 {c["untested"]}、取消 {c["cancelled"]}、不支援 {c["unsupported"]}',
             f'- {rates}',
             f'- 資料表與政策：已盤點 {tp["inventoried"]}、已啟用 RLS {tp["rls_enabled"]}、尚無政策 {tp["without_policy"]}、'
             f'未解析 {tp["unresolved"]}、已判定 {tp["judged"]}']
    lines += [f'  - 未解析：{_code(u["file"] + (":" + str(u["line"]) if u["line"] else ""))}（{_inline(u["reason"])}）'
              for u in inv['unresolved']]
    lines += [f'  - 不支援：{_code(u["scope"])}（{_inline(u["reason"])}'
              f'{"；需補充觀測" if u.get("needs_supplement") else ""}）'
              for u in c['unsupported_items']]
    lines += [f'  - 排除：{_code(e["ref"])}（{_inline(e["reason"])}；確認者 {_inline(e["confirmed_by"])}、'
              f'版本 {_inline(e["version"])}）' for e in c['excluded']]
    if c['excluded_record_ids']:
        lines.append('  - 隨排除項移出分母的執行紀錄：' + '、'.join(_code(i) for i in c['excluded_record_ids']))
    lines += [f'  - 被拒絕的排除：{_code(r["ref"])}（{_inline(r["problem"])}）' for r in c['rejected_exclusions']]
    return lines


def _shown(value, default=''):
    """A field of a test that could not run is recorded as given, which may be no text at all (TK-IDN-009)."""
    return default if value is None else value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)


# 〈定義：故障注入〉: what a reader must know before reading the results of such a run.


def _scope_section(scope):
    """TK-EVD-005 範圍: what the ScanManifest put in scope; a report whose scope could not be read says so."""
    lines = ['', '## 範圍', '']
    if not scope:
        return lines + ['- 這次執行的 ScanManifest 沒有可讀取的受測範圍。']
    return lines + [f'- **受測端點**：{_codes(scope["endpoints"]) or "（無）"}',
                    f'- **受測資源**：{_codes(scope["resources"]) or "（無）"}',
                    f'- **允許操作**：{_codes(scope["allowed_operations"]) or "（無）"}',
                    f'- **資料範圍**：{_inline(scope["data_scope"])}']


# TK-EVD-005: the three lists of findings a report always has, by the status of 〈定義：問題狀態〉.


def _findings_by_status(findings):
    lines = []
    for status, title in FINDING_LISTS:
        ids = [f['id'] for f in findings if f['status'] == status]
        lines.append(f'- **{title}**：' + (_codes(ids) if ids else '（無）'))
    return lines + ['']


def _not_judged_section(records):
    """TK-EVD-005 受阻與未測試清單: every test without a verdict, with why. A report is not only its findings."""
    lines = ['', '## 受阻與未測試清單', '']
    rows = [e for e in records if e['result'] in NOT_JUDGED]
    if not rows:
        return lines + ['（無：計畫內的測試都取得了判定）']
    lines += ['| 測試 | 結果 | 原因 |', '| :--- | :--- | :--- |']
    lines += [f'| {_tcode(_shown(e.get("test_id"), e["id"]))} | {RESULT_LABELS[e["result"]]} | {_cell(e.get("error") or "（未記錄）")} |'
              for e in rows]
    return lines


def _exceptions_section(doc):
    """TK-EVD-005 例外: everything that let this run do or accept more than the default, in one place: the
    confirmation items a person modified or set aside, the extra approvals tests ran under, the domain exceptions
    of the test data and the items excluded from the coverage."""
    lines = ['', '## 例外', '']
    items = [f'確認項目 {_code(r["id"])}：{REVIEW_LABELS[r["status"]]}' for r in doc['requirements']
             if r.get('status') in ('modified', 'not_applicable')]
    approvals = sorted({e['approval_id'] for e in doc['execution_records'] if e.get('approval_id')})
    items += [f'額外核准 {_code(a)}（測試授權紀錄）' for a in approvals]
    env = doc.get('environment') or {}
    items += [f'網域例外 {_code(e["account"])}（{_approval_label(doc.get("relaxations"), "domain_exception", e["account"])}）'
              for e in (env.get('test_data') or {}).get('domain_exceptions', [])]
    items += [f'覆蓋排除項 {_code(x["ref"])}' for x in doc['coverage'].get('excluded', [])]
    return lines + ([f'- {i}' for i in items] if items else ['（無）'])




def _evidence_package_section(package):
    """〈定義：最低證據包的項目〉 (TK-EVD-001, TK-EVD-006): every item with whether the report holds it; what is
    missing is named, and a report with a missing item says what its conclusions do not reach."""
    missing = [i for i in package if i['status'] == 'missing']
    lines = ['', '## 證據包', '',
             f'- 具備 {sum(i["status"] == "present" for i in package)} 項、缺件 {len(missing)} 項、'
             f'不適用 {sum(i["status"] == "not_applicable" for i in package)} 項']
    if missing:
        lines += [f'- **缺件**：' + '、'.join(PACKAGE_ITEM_LABELS[i['item']] for i in missing), '', f'> {INCOMPLETE_NOTE}']
    lines += ['', '| 項目 | 狀態 | 位置或原因 |', '| :--- | :--- | :--- |']
    lines += [f'| {PACKAGE_ITEM_LABELS[i["item"]]} | {PACKAGE_STATUS_LABELS[i["status"]]} | {_cell(i["note"] or "—")} |'
              for i in package]
    return lines


def render_markdown(doc):
    """Markdown for human review, generated from a valid JSON report. Raises ValueError if invalid."""
    problems = validate(doc)
    if problems:
        raise ValueError('invalid report: ' + '; '.join(problems))
    # TK-DAT-001: a report blocked at preflight may name no commit.
    commit_text = _code(doc['commit']) if doc['commit'] is not None else '（未提供）'
    lines = [f'# 執行報告 {_code(doc["run_id"])}', '',
             f'- **整體執行狀態**：{RUN_LABELS[doc["status"]]}（`{doc["status"]}`）'
             + (f'；原因：{_inline(doc["status_reason"])}' if doc.get('status_reason') else ''),
             f'- **受測提交**：{commit_text}',
             f'- **報告建立時間**：{_inline(doc["created_at"])}']
    if doc.get('self_validation'):
        lines.append(f'- **執行類型**：{SELF_VALIDATION_NOTE}')
    if doc.get('environment'):
        lines.append(f'- **環境模式**：{_inline(doc["environment"].get("mode", ""))}')
    lines.append(f'- **工具版本**：{_code(doc["toolkit_version"])}')
    if doc['status'] == 'completed':
        lines += ['', f'> {COMPLETED_NOTE}{_threats_note(doc)}']
    lines += _scope_section(doc.get('scope'))

    if doc.get('requirements'):
        lines += ['', '## 安全需求（確認項目）', '', '| 確認項目 | 來源 | 內容 | 處理狀態 | 確認者 |',
                  '| :--- | :--- | :--- | :--- | :--- |']
        for r in doc['requirements']:
            c = r['confirmation']
            state = REVIEW_LABELS[r['status']] + ('（範圍外）' if r['out_of_scope'] else '')
            if c.get('allowed_tests'):
                state += ('（合法例外：放行 ' + _codes(c['allowed_tests'], cell=True)
                          + f'，到期 {_cell(c.get("expiry", "（未填）"))}）')
            if c.get('expired_during_run'):  # #219: blocked from then on; the list is reset by the next run
                state += '（本次執行中到期，之後的放行測試受阻；下一次執行重設為待確認）'
            who = f'{_cell(c["by"])} {_cell(c["at"])}' if c['by'] else '（未確認）'
            lines.append(f'| {_tcode(r["id"])} v{_cell(c["version"])} | {r["source"]} | {_cell(r["statement"])} '
                         f'| {state} | {who} |')

    if doc.get('confirmation_list'):
        lines += _confirmation_summary(doc['confirmation_list'])

    if doc.get('authorization'):
        lines += _authorization_section(doc)

    lines += _observations_section(doc)
    if 'project_secrets' in doc:
        lines += ['', '## 專案機密掃描（本機，未呼叫模型）', ''] + _project_secret_lines(doc['project_secrets'])
    lines += _model_review_section(doc)
    lines += _threats_section(doc)
    lines += _relaxations_section(doc)
    lines += _environment_section(doc.get('environment'), doc.get('relaxations'))
    lines += _build_measure_section(doc.get('environment_build'))
    lines += _cleanup_section(doc)
    lines += _resume_section(doc)
    lines += _limits_section(doc['limits'])

    if doc.get('authorization_matrix'):
        lines += ['', '## 授權矩陣中的身分', '', '| 身分 | 傳遞方式 | 路徑 |', '| :--- | :--- | :--- |']
        for m in doc['authorization_matrix']:
            lines.append(f'| {_tcode(m["identity"])} | {_cell(m["transport"])} | {_cell(m["path"])} |')

    lines += ['', '## 測試結果', '', '| 測試 | 行為者 | 資源 | 結果 |', '| :--- | :--- | :--- | :--- |']
    for e in doc['execution_records']:
        lines.append(f'| {_tcode(_shown(e.get("test_id"), e["id"]))} | {_tcode(_shown(e.get("actor_ref")))} '
                     f'| {_tcode(_shown(e.get("resource_ref")))} | {RESULT_LABELS[e["result"]]} |')

    lines += _not_judged_section(doc['execution_records'])

    lines += ['', '## 問題紀錄', '']
    lines += _findings_by_status(doc['findings'])
    if doc['findings']:
        lines += ['| 問題 | 狀態 | 需求 | 根因 | 指紋 |', '| :--- | :--- | :--- | :--- | :--- |']
        for f in doc['findings']:
            lines.append(f'| {_tcode(f["id"])} | {FINDING_LABELS[f["status"]]} | {_tcode(f["requirement_id"])} '
                         f'| {_cell(f["root_cause"])} | {_tcode(f["fingerprint"])}（{_cell(f["fingerprint_version"])}） |')
    else:
        lines.append('本次計畫內的測試未產生問題紀錄；這只代表上列測試的結果，不涵蓋計畫以外的範圍。')
    for f in doc['findings']:
        if f.get('candidate_groups'):  # #194: the finding traces back to the candidate a model raised
            lines.append(f'- {_code(f["id"])} 所依據的測試中，有為候選組 {_codes(f["candidate_groups"])} 列出並經人確認的宣告；'
                         '提出候選的執行、審查組合版本與確認者見「威脅清單與測試規劃」。')

    lines += _review_section(doc)

    lines += _exceptions_section(doc)
    lines += _coverage_lines(doc['coverage'])
    lines += _evidence_package_section(doc['evidence_package'])
    lines.append('')
    return '\n'.join(lines)


# --- acceptance record (〈定義：v0.1 驗收〉) ---------------------------------------------------------------------



def _seal_line(seals):
    """The line on whether the seal of each report was authenticated by the control zone's key (〈定義：v0.1 驗收〉
    命令列 seals, #218); none for a record that says nothing of it or was given no report."""
    if not seals:
        return []
    lone = sorted(name for name, state in seals.items() if state != 'authenticated')
    if not lone:
        return ['- **封存鑑別**：每份報告的封存紀錄都經控制區金鑰鑑別']
    return [f'- **封存鑑別**：未經控制區金鑰鑑別：{_codes(lone)}（只核對了內容摘要，能寫入輸出目錄的人可以連同封存紀錄一起改寫）']


def render_acceptance_markdown(record):
    """The acceptance record as Markdown (TK-VAL-003, TK-VAL-004): what the set is, how many cases each group
    has, which case was not met, and what a pass does not mean. No ratio is shown: the groups are finite sets."""
    decision = []
    if 'mode' in record:
        mode = ACCEPTANCE_MODE_LABELS[record['mode']]
        decision.append(f'- **{mode}驗收**：{ACCEPTANCE_RESULT_LABELS[record["decision"]]}')
        if 'independent_review' in record:
            review = record['independent_review']
            decision.append(f'- **逐條獨立覆核** {INDEPENDENT_REVIEW_LABELS[review["result"]]}')
            if review.get('receipt'):
                receipt = review['receipt']
                decision.append(f'- 覆核者 {receipt["reviewer"]}，到期日 {_code(receipt["expires"])}，'
                                f'決定摘要 {_code(receipt["decision"])}')
            state = BASELINE_LABELS[record['baseline']['decision']]
            decision.append(f'- **已知缺口基準線** {state}')
        if 'confidence' in record:
            verdict = CONFIDENCE_LABELS[record['confidence']['result']]
            decision.append(f'- **分組信賴區間（Wilson 95%）** {verdict}')
        if record['blockers']:
            decision.append(f'- **發布受阻項目**：{_codes(record["blockers"])}')
    lines = ['# 工具包驗收紀錄', '', *decision,
             f'- **已評估群組結果**：{ACCEPTANCE_RESULT_LABELS[record["result"]]}',
             *([f'- **階段驗收狀態**：{ACCEPTANCE_OVERALL_LABELS[record["overall_status"]]}'] if 'overall_status' in record else []),
             f'- **工具包版本**：{_code(record["toolkit_version"])}，產生時間 {_code(record["created_at"])}',
             *_seal_line(record.get('seals')),
             '', '> 本紀錄只說明下列驗收集合的結果。集合全部通過，表示這些案例通過，'
             '不表示對集合以外的未知漏洞有任何偵測率（TK-VAL-003）。各群組是有限案例集合：'
             '任一案例不符即該群組未通過，不以比例或平均判定（TK-VAL-004）。',
             '', '## 驗收集合', '',
             f'- **樣本**：{_code(record["set"]["sample"])}，共 {len(record["set"]["runs"])} 次執行、{record["set"]["cases"]} 個案例',
             f'- **平台自身防護（TK-SCP-005）**：{record["set"]["protection_cases"]} 個案例，由驗收自行執行；'
             '審查工作者是依手寫腳本回答的替身，不呼叫任何模型，也不需要測試環境',
             '', '| 執行 | 樣本版本 | 類別 | 案例數 | 執行識別碼 | 執行狀態 |', '| :--- | :--- | :--- | ---: | :--- | :--- |']
    for run in record['set']['runs']:
        lines.append(f'| {_code(run["run"])} | {_code(run["sample_version"])} | {ACCEPTANCE_RUN_LABELS[run["kind"]]} | {run["cases"]} | '
                     + (f'{_code(run["run_id"])} | {RUN_LABELS[run["status"]]} |' if not run['problem']
                        else f'（無） | 沒有可用的報告：{_inline(run["problem"])} |'))
    lines += ['', '## 各驗收群組', '']
    if 'controls_commit' in record:
        lines += [f'補充案例的提交為 {_code(record["controls_commit"])}。個別測試名稱與結果列於 acceptance.json。', '']
    for group in record['groups']:
        lines.append(f'### {group["group"]} {ACCEPTANCE_GROUP_LABELS[group["group"]]}：{ACCEPTANCE_RESULT_LABELS[group["result"]]}')
        lines += ['', f'- **案例數**：{group["cases"]} 個，其中 {group["met"]} 個符合']
        for case in group.get('unmet', []):
            actual = RESULT_LABELS.get(case['actual'], '沒有結果')
            lines.append(f'  - 不符：{_code(case["run"])} 的 {_code(case["test_id"])}，預期{ACCEPTANCE_EXPECTED_LABELS[case["expected"]]}，'
                         f'實際{actual}' + (f'（{_inline(case["note"])}）' if case['note'] else ''))
        if 'checks' in group:
            lines.append('  - 案例：' + '、'.join(f'{_code(c["case_id"])}（{_code(c["requirement"])}）' for c in group['checks']))
        for case in group.get('unmet_checks', []):
            lines.append(f'  - 不符：{_code(case["case_id"])}（{_code(case["requirement"])}）'
                         + (f'：{_inline(case["note"])}' if case['note'] else ''))
        for gap in group.get('gaps', []):
            lines.append(f'  - 缺口：{ACCEPTANCE_KIND_LABELS[gap["kind"]]} {_code(gap["component"])} 沒有'
                         + '、'.join(ACCEPTANCE_MISSING_LABELS[m] for m in gap['missing']))
        lines += [f'  - 變更紀錄不完整：{_inline(p)}' for p in group.get('problems', [])]
        lines.append('')
    truth = record['ground_truth']
    lines += ['## 基準答案（TK-VAL-013）', '',
              f'- **內容摘要**：{_code(truth["digest"])}',
              f'- **標註方式**：{_inline(truth["method"])}',
              f'- **依據的證據**：{_code(truth["evidence"])}',
              f'- **標註者**：{_inline(truth["labelled_by"])}，{_code(truth["labelled_at"])}',
              '- **覆核者**：' + (f'{_inline(truth["reviewed_by"])}，{_code(truth["reviewed_at"])}' if truth['reviewed_by'] else '（尚無）'),
              '- **使用的模型輸出**：無',
              '- **本次評估看過輸出的模型**：' + '、'.join(f'{_code(m["adapter_id"])}（家族 {_code(m["family"])}）' for m in truth['evaluated_models'])
              + '。它們的輸出是受評對象，沒有任何一項用來標註基準答案',
              '', '## 固定的元件（TK-SUP-002）', '', '| 種類 | 元件 | 版本 | 來源 | 摘要 |', '| :--- | :--- | :--- | :--- | :--- |']
    for c in record['components']:
        cells = [_code(c[f]) if c[f] else '（未固定）' for f in ('component', 'version', 'source', 'digest')]
        lines.append(f'| {ACCEPTANCE_KIND_LABELS[c["kind"]]} | ' + ' | '.join(cells) + ' |')
    if 'group_evidence' in record:
        lines += ['', '## 本機、回放與 E1 補充案例', '',
                  '下表只核對指定案例。條文須另行逐項驗收，仍待獨立覆核。', '',
                  '| 群組 | 名稱 | 必做條文數 | 指定案例數 | 案例結果 |',
                  '| --- | --- | ---: | ---: | --- |']
        for name, item in record['group_evidence']['groups'].items():
            result = GROUP_CASE_LABELS[item.get('case_result', 'not_evaluated')]
            lines.append(f'| {_code(name)} | {_inline(item["name"])} | {len(item["requirements"])} | '
                         f'{len(item["cases"])} | {result} |')
    lines += ['', '## 待處理事項', '']
    lines += [f'- {ACCEPTANCE_OPEN_LABELS[item]}' for item in record['open_items']] or ['- （無）']
    lines += ['', '## 本紀錄未評估的範圍', '']
    lines += [f'- **{ACCEPTANCE_SCOPE_LABELS[n["scope"]]}**（{_inline(n["requirement"])}）：{_inline(n["reason"])}'
              for n in record['not_evaluated']]
    return '\n'.join(lines) + '\n'
