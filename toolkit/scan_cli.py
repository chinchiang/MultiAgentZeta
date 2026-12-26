"""Command-line entry, report sealing, and resume loading for scan runs (〈定義：命令列入口〉)."""
import argparse
import hashlib
import json
import os
import re
import signal
import socket
import stat
from pathlib import Path

from toolkit import (candidate_declarations, control, e1, environment, journal as run_journal, report, scan, scan_common,
                     secrets_scan, transport)

# --- command line (〈定義：命令列入口〉) -----------------------------------------------

REPORT_JSON, REPORT_MARKDOWN, SEAL = 'report.json', 'report.md', 'seal.json'
PROPOSED = candidate_declarations.FILE


def _write_new(directory, name, text, created):
    """Write a file of the report that must not exist yet (exclusive creation: a report that appeared during the
    run is not overwritten either). Its name goes into `created` before the file can exist, so that an
    interrupt at any point leaves nothing of the report unaccounted for."""
    created.append(name)
    try:
        f = open(directory / name, 'x', encoding='utf-8', newline='\n')
    except FileExistsError:
        created.remove(name)  # not ours
        raise
    with f:
        f.write(text)


def journal_key(manifest):
    """〈定義：續跑〉 執行日誌: the key of the run journal and the seal, from the control zone's secret salt the
    ScanManifest references (#212); None when it references none that can be read. The preflight says why a salt
    it needs cannot be read; here none only means the journal carries no codes and cannot be resumed from."""
    ref = manifest.get('secret_salt') if isinstance(manifest, dict) else None
    target = manifest.get('target') if isinstance(manifest, dict) else None
    if not (isinstance(ref, dict) and isinstance(ref.get('path'), str) and isinstance(ref.get('digest'), str)
            and isinstance(target, dict) and isinstance(target.get('project'), str)):
        return None
    try:
        return run_journal.key_from_salt(secrets_scan.read_salt(ref['path'], ref['digest'], target['project']))
    except (control.RecordUnusable, OSError, ValueError):
        return None


def _seal(directory, created, key=None):
    """TK-DAT-009 封存: record the digest of each file of the report and make the files read-only. The seal lets
    a later change of bytes be noticed; with the control zone's key it also carries a keyed code, so that the
    files and the seal cannot be rewritten together by whoever can write the directory (#212). The directory is
    never inside the source under test (TK-SBX-005)."""
    names = [REPORT_JSON, REPORT_MARKDOWN] + [n for n in (PROPOSED, run_journal.FILE) if (directory / n).exists()]
    doc = {'sealed_at': scan_common._now(), 'files': {name: control.file_digest(directory / name) for name in names}}
    if key is not None:
        doc['mac'] = run_journal.mac(key, doc)
    _write_new(directory, SEAL, json.dumps(doc, indent=2) + '\n', created)
    for name in (*names, SEAL):
        path = directory / name
        path.chmod(stat.S_IMODE(path.stat().st_mode) & ~0o222)


def _restore_feedback_state(done, err):
    """〈定義：有界回饋流程〉 跨輪狀態: the run's report was not written, so its round is not counted: the feedback state
    record is put back as it was (done is None when the run itself did not end)."""
    restore = getattr(done, 'feedback_restore', None)
    problem = restore() if callable(restore) else None
    if problem:
        print(f'warning: {problem}; the feedback state record counts a round whose report was not written', file=err)


def _remove_report(directory, created):
    """〈定義：中止與清理〉 強制中斷: a forced stop makes no report. What of it was written before the stop is
    removed, so that the directory holds the journal alone, which --resume takes; a report without its seal
    would refuse the resume. Returns what could not be removed."""
    left = []
    for name in created:
        try:
            (directory / name).unlink(missing_ok=True)
        except OSError:
            left.append(name)
    return left


SEAL_DIGEST = re.compile(r'sha256:[0-9a-f]{64}')


def seal_key(path):
    """The key of the seal of a report directory, from the ScanManifest at path of the run that wrote it: the
    journal key its secret salt gives (〈定義：最低證據包的項目〉 封存, #218). ValueError when the manifest does not
    exist, cannot be read, or references no secret salt that can be read: without the key the seal is only digests,
    which whoever may write the directory can make again."""
    try:
        doc = transport.read_json(path)
    except transport.MISSING as e:
        raise ValueError(f'the ScanManifest {path} does not exist') from e
    except (OSError, ValueError) as e:
        raise ValueError(f'the ScanManifest {path} cannot be read: {transport.unreadable_reason(e)}') from e
    key = journal_key(doc)
    if key is None:
        raise ValueError(f'the ScanManifest {path} references no secret salt that can be read, so no key '
                         'authenticates the seal of its report directory')
    return key


def seal_problems(directory, key=None):
    """What no longer matches the seal of a report directory (#122): a missing or malformed seal, a file the seal
    must cover and does not (the report's two files, and the run journal when the directory has one), a missing
    file, changed bytes, and with a key (a resume #212, an acceptance or a decision on candidate declarations
    #218) a seal whose keyed code that key does not give. The seal
    does not decide what it covers: an empty list is a seal that covers nothing."""
    directory = Path(directory)
    try:
        seal = transport.read_json(directory / SEAL)
    except (OSError, ValueError):
        return [f'{SEAL} is missing or unreadable']
    sealed = seal.get('files') if isinstance(seal, dict) else None
    if not isinstance(sealed, dict):
        return [f'{SEAL} is not a seal: it has no list of the files it covers']
    problems = []
    if key is not None and not run_journal.authentic(key, seal):
        problems.append(f'{SEAL} is not authenticated by the key of this control zone (its secret salt)')
    required = [REPORT_JSON, REPORT_MARKDOWN] + [n for n in (PROPOSED, run_journal.FILE) if (directory / n).exists()]
    problems += [f'{SEAL} does not cover {name}' for name in required if name not in sealed]
    for name, digest in sealed.items():
        if Path(name).name != name or name in ('', '.', '..') or '\x00' in name:  # a NUL: no file can be named so
            problems.append(f'{SEAL} names {name!r}, which is not a file of this directory')
            continue
        if not isinstance(digest, str) or not SEAL_DIGEST.fullmatch(digest):
            problems.append(f'{SEAL} gives {name} no digest of the form sha256 and 64 hexadecimal digits')
            continue
        try:
            actual = control.file_digest(directory / name)
        except transport.MISSING:
            problems.append(f'{name} is missing')
            continue
        except (OSError, ValueError) as e:  # there but cannot be opened, or a name no path can hold (a NUL):
            # unreadable, not missing (〈定義：JSON 檔的巢狀上限〉), and a problem, never an exception (封存)
            problems.append(f'{name} cannot be read: {transport.unreadable_reason(e)}')
            continue
        if actual != digest:
            problems.append(f'{name} was changed after it was sealed')
    return problems
# Exit status of main(): a report was written, whatever the run's status; the command line, the ScanManifest
# or the output directory was refused before anything was started; the toolkit itself failed.
EXIT_REPORT, EXIT_REFUSED, EXIT_TOOL_ERROR = 0, 2, 3


class _Refused(Exception):
    """An input the command line does not act on: nothing was started and nothing was written."""


def _read_manifest(path):
    """The ScanManifest in the file at path, or _Refused when there is no such file, it is not JSON or it is
    not an object. What the object lacks is for run()'s preflight to say, in a report (TK-SCP-002)."""
    try:
        manifest = transport.read_json(path)
    except transport.MISSING as e:  # missing, which is not unreadable (〈定義：命令列入口〉 開始前拒絕)
        raise _Refused(f'the ScanManifest {path} does not exist') from e
    except OSError as e:
        raise _Refused(f'the ScanManifest {path} cannot be read: {transport.unreadable_reason(e)}') from e
    except json.JSONDecodeError as e:
        raise _Refused(f'the ScanManifest {path} is not valid JSON: {e}') from e
    except ValueError as e:  # not UTF-8, or nested too deeply: unreadable, valid JSON or not (〈定義：JSON 檔的巢狀上限〉)
        raise _Refused(f'the ScanManifest {path} cannot be read: {e}') from e
    if not isinstance(manifest, dict):
        raise _Refused(f'the ScanManifest {path} must be a JSON object')
    return manifest


def _control_record(path, manifest, what):
    """The path of a record of the control zone (the capability verification record, the feedback state record), or
    None when none was named. Like every record of the control zone it may not be inside the source under test,
    where the code under test could write it. A
    ScanManifest that names no project is for run()'s preflight to block, with a report, as the output directory
    has it: such a run reads no source and never gets to the record (TK-SCP-002)."""
    if not path:
        return None
    target = manifest.get('target')
    project = target.get('project') if isinstance(target, dict) else None
    if not (isinstance(project, str) and project.strip()):
        return Path(path)
    try:
        Path(path).resolve()
    except ValueError:  # a path no file can have (a NUL): the record cannot be read, which does not stop the run;
        return Path(path)  # its reader says so in the report, as its definition has it. Only inside the source is refused.
    try:
        return control.outside_source(path, project, what)
    except control.RecordUnusable as e:
        raise _Refused(str(e)) from e


def _output_directory(path, manifest):
    """The directory the report goes to, created and checked before the run so that a run is never made
    whose report cannot be written: outside the source under test, which the code under test could write
    to (TK-SBX-005), and holding no earlier report, which is never overwritten."""
    target = manifest.get('target')
    project = target.get('project') if isinstance(target, dict) else None
    try:
        if isinstance(project, str) and bool(project.strip()):
            control.outside_source(path, project, 'report')
        directory = Path(path)
        directory.mkdir(parents=True, exist_ok=True)
    except control.RecordUnusable as e:
        raise _Refused(str(e)) from e
    except OSError as e:
        raise _Refused(f'the output directory {path} cannot be used: {e.strerror or e}') from e
    existing = [name for name in (REPORT_JSON, REPORT_MARKDOWN, PROPOSED, SEAL, run_journal.FILE) if (directory / name).exists()]
    if existing:
        raise _Refused(f'{directory} already holds {" and ".join(existing)}; a report is not overwritten, '
                       f'give another directory')
    return directory


def _alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:  # it is there and belongs to someone else
        return True
    return True


def load_resume(directory, key):
    """〈定義：續跑〉 續跑前的確認: what the run in `directory` left, or _Refused when it cannot be relied on: no key
    (the ScanManifest references no secret salt), no journal, a journal whose entries do not follow one another or
    do not carry the codes of the key, a report that no longer matches its seal, or a run that may still be going."""
    directory = Path(directory)
    if key is None:
        raise _Refused('cannot resume: the ScanManifest references no secret_salt that can be read, so the journal '
                       f'in {directory} cannot be authenticated (〈定義：續跑〉)')
    entries, journal_digest, problem = run_journal.read_with_digest(directory)
    if problem:
        raise _Refused(f'cannot resume: {problem}')
    sealed = [name for name in (REPORT_JSON, REPORT_MARKDOWN, PROPOSED, SEAL) if (directory / name).exists()]
    if sealed:
        changed = seal_problems(directory, key)
        if changed:
            raise _Refused(f'cannot resume: the report in {directory} does not match its seal: ' + '; '.join(changed))
    # the codes after the chain and the seal, which name a change they see more plainly (#212)
    problem = run_journal.unauthenticated(entries, key, directory / run_journal.FILE)
    if problem:
        raise _Refused(f'cannot resume: {problem}')
    head = entries[0] if entries else {}
    results = [e for e in entries if e['kind'] == 'completed']
    sent = [e for e in entries if e['kind'] == 'dispatched']
    shaped = (head.get('kind') == 'run' and isinstance(head.get('run_id'), str) and isinstance(head.get('inputs'), dict)
              and isinstance(head.get('jobs'), dict) and all(isinstance(j, dict) for j in head['jobs'].values())
              and all(isinstance(e.get('test_id'), str) for e in results + sent)
              and all(isinstance(e.get('execution'), dict) and isinstance(e['execution'].get('id'), str)
                      and isinstance(e.get('finding'), (dict, type(None))) for e in results))
    if not shaped:
        raise _Refused(f'cannot resume: the journal in {directory} does not record a run that got as far as its tests')
    if (not sealed and not any(e['kind'] == 'ended' for e in entries) and head.get('host') == socket.gethostname()
            and isinstance(head.get('pid'), int) and head['pid'] != os.getpid() and _alive(head['pid'])):
        raise _Refused(f'cannot resume: run {head["run_id"]} has not ended and process {head["pid"]} is still '
                       f'there; resuming would remove the environment it is using')
    return scan_common.Resume(run_id=head['run_id'], inputs=head['inputs'], jobs=head['jobs'],
                              completed={e['test_id']: e for e in results}, dispatched={e['test_id'] for e in sent},
                              source='report' if sealed else 'journal',
                              journal_digest=journal_digest,
                              report_digest=control.file_digest(directory / REPORT_JSON) if sealed else None)


ABORT_SIGNALS = ('SIGINT', 'SIGTERM')


class _Signals:
    """〈定義：中止與清理〉 操作者中止與強制中斷: the first SIGINT or SIGTERM asks the run to abort, and the run ends
    with a report. The second forces it to stop without a report: at once, unless the stack is being stopped or
    destroyed, which is not broken into (#118); the run then ends when that is over. Later ones change nothing.
    Outside the main thread no handler can be set."""

    def __init__(self, abort, err):
        self.abort, self.err, self.asked, self.forced, self.earlier = abort, err, [], False, {}
        for name in ABORT_SIGNALS:
            try:
                self.earlier[name] = signal.signal(getattr(signal, name), self.handle)
            except (ValueError, OSError, AttributeError):
                pass

    def _say(self, message):
        """Write a signal notice without re-entering Python's buffered I/O when backed by an OS fd."""
        line = message + '\n'
        try:
            fd = self.err.fileno()
        except (AttributeError, OSError, ValueError):
            self.err.write(line)
            return
        try:
            os.write(fd, line.encode('utf-8', 'replace'))
        except OSError:
            pass

    def handle(self, number, frame):
        name = signal.Signals(number).name
        self.asked.append(name)
        if len(self.asked) == 1:
            self.abort.request(f'stopped by the operator ({name})', source='operator')  # keeps an earlier request
            self._say(f'abort requested ({name}): no further case is dispatched; the report follows. '
                      f'Send it again to force the run to stop without a report.')
        elif not self.forced:
            self.forced = True
            if not e1.stopping():
                raise KeyboardInterrupt
            self._say(f'forced stop ({name}): the stack is being removed; the run ends without a report once that is '
                      f'over.')
            e1.when_stopped(self._interrupt)  # as soon as the stack is stopped, not after the report is made
        elif e1.stopping():
            self._say(f'({name}) the stack is still being removed; the run ends once that is over.')
        else:
            self._say(f'({name}) the run is already stopping without a report.')

    @staticmethod
    def _interrupt():
        raise KeyboardInterrupt

    def restore(self):
        for name, handler in self.earlier.items():
            signal.signal(getattr(signal, name), handler)


def _after_forced_stop(manifest, clear):
    """What Docker says is left of the stack after a forced stop (#118), checked rather than assumed; what is
    left is removed, as before a resume (〈定義：續跑〉)."""
    try:
        found = clear(manifest['target']['project'])
    except (RuntimeError, OSError, KeyError, TypeError) as e:
        return f'the stack may still be there: {e}'
    return ('Docker lists nothing of the stack' if found == 'absent'
            else 'what was left of the stack was removed, and Docker lists nothing of it now')


def main(argv, out, err, prepare=environment.prepare, clear=environment.clear):
    """The command line of one scan run (〈定義：命令列入口〉): read the ScanManifest, run it, and write the
    JSON report and the Markdown made from it (TK-EVD-003) to the output directory. Everything about the run
    is run()'s; this only reads, writes and reports. The run's status goes to out, why nothing was done or
    what failed goes to err; no credential is printed or written (TK-IDN-005). Returns the exit status."""
    parser = argparse.ArgumentParser(prog='scan_run.py', description='Run one scan from a ScanManifest.')
    parser.add_argument('--manifest', required=True, help='the ScanManifest, a JSON file')
    parser.add_argument('--self-validation', action='store_true',
                        help="a run of the toolkit's own acceptance: only such a run takes tests with a fault to inject")
    parser.add_argument('--out', required=True, help='directory for report.json and report.md, outside the '
                                                     'source under test; an earlier report is not overwritten')
    parser.add_argument('--resume', help='the output directory of an earlier run of the same ScanManifest inputs: '
                                         'its judged cases are carried over, the others run again')
    parser.add_argument('--model', help='optional model id from toolkit/model-registry.json (TK-MOD-001)')
    parser.add_argument('--capability-record', help='with --model: a file of the control zone that keeps a '
                                                    'capability probe that succeeded, so that a run within its '
                                                    'validity period does not probe again (TK-MOD-011)')
    parser.add_argument('--feedback-state', help='with limits.feedback: a file of the control zone that keeps the '
                                                 'state of the bounded feedback rounds, read before this round and '
                                                 'written after it (TK-RUN-011)')
    args = parser.parse_args(argv)
    resume = None
    entry = None
    model_adapter = None
    try:
        if args.capability_record and not args.model:
            raise _Refused('--capability-record is only used with --model')
        if args.model:
            from toolkit import adapters, model_registry
            try:
                entry = model_registry.find_model(model_registry.load_registry(), args.model)
            except (ValueError, OSError) as exc:
                raise _Refused('cannot read the model registry') from exc
            if entry is None:
                raise _Refused(f'model {args.model!r} is not in toolkit/model-registry.json (TK-MOD-010)')
            if model_registry.entry_problems(entry):
                raise _Refused('invalid model registry entry')
            try:
                entry = model_registry.with_endpoint(entry)  # env:NAME: the operator's intranet URL
            except ValueError as exc:
                raise _Refused(str(exc)) from exc
            adapter_class = adapters.PROVIDERS.get(entry.get('provider'))
            if adapter_class is not None:
                model_adapter = adapter_class(model_id=entry['model_id'], endpoint=entry['endpoint'])
            else:
                raise _Refused(f'provider {entry.get("provider")!r} has no CLI adapter enabled in this version')
        manifest = _read_manifest(args.manifest)
        capability_record = _control_record(args.capability_record, manifest, 'capability verification record')
        feedback_state = _control_record(args.feedback_state, manifest, 'feedback state record')
        key = journal_key(manifest)
        if args.resume:
            resume = load_resume(args.resume, key)
        directory = _output_directory(args.out, manifest)
        if resume:  # 〈定義：續跑〉 續跑前的確認: what the earlier run left of its environment goes first
            try:
                target = manifest.get('target')
                resume.previous_environment = clear(target['project'])
            except (RuntimeError, OSError, KeyError, TypeError) as e:
                raise _Refused(f'cannot resume: what run {resume.run_id} left of its environment could not be '
                               f'removed: {e}') from e
            unfinished = sorted(resume.dispatched - set(resume.completed))
            print(f'resuming run {resume.run_id} (from its {resume.source}): {len(resume.completed)} cases have a '
                  f'recorded result, {len(unfinished)} were sent without one'
                  + (f' ({", ".join(unfinished)})' if unfinished else '')
                  + f'; its environment: {resume.previous_environment}', file=err)
        log = run_journal.Journal(directory, key)
    except _Refused as e:
        print(f'not started: {e}', file=err)
        return EXIT_REFUSED
    except OSError as e:
        print(f'not started: the journal cannot be written in {args.out}: {e.strerror or e}', file=err)
        return EXIT_REFUSED
    abort = scan_common.Abort()
    signals = _Signals(abort, err)
    created = []  # the files of the report written so far
    done = None  # the run, once it has ended
    try:
        done = scan.run(manifest, prepare=prepare, abort=abort, self_validation=args.self_validation, journal=log,
                        resume=resume, model=model_adapter, registry_entry=entry,
                        capability_record=capability_record, feedback_state=feedback_state)
        if signals.forced:  # forced while the stack was being removed: that is over, and there is still no report
            raise KeyboardInterrupt
        log.write('ended', status=done.report['status'])
        log.close()
        _write_new(directory, REPORT_JSON, json.dumps(done.report, ensure_ascii=False, indent=2) + '\n', created)
        _write_new(directory, REPORT_MARKDOWN, done.markdown, created)
        if done.candidate_declarations is not None:  # 〈定義：候選測試宣告〉: the file the report names
            _write_new(directory, PROPOSED, json.dumps(done.candidate_declarations, ensure_ascii=False, indent=2) + '\n', created)
        _seal(directory, created, key)
    except (RuntimeError, OSError) as e:
        _restore_feedback_state(done, err)
        print(f'failed: {type(e).__name__}: {e}', file=err)
        return EXIT_TOOL_ERROR
    except KeyboardInterrupt:  # the second signal: no report is made; what is left of the stack is checked
        _restore_feedback_state(done, err)
        left = _remove_report(directory, created)
        if left:  # the directory cannot be resumed from as it is: say so instead of offering it
            print(f'interrupted: the run was forced to stop while its report was being written, and '
                  f'{" and ".join(left)} could not be removed; the report is not sealed and is not a report of the '
                  f'run. {_after_forced_stop(manifest, clear)}. Remove {" and ".join(left)} from {directory} '
                  f'before giving that directory to --resume', file=err)
            return EXIT_TOOL_ERROR
        print(f'interrupted: the run was forced to stop; no report was written. '
              f'{_after_forced_stop(manifest, clear)}. Its journal is in {directory}: '
              f'give that directory to --resume to carry over the cases it judged', file=err)
        return EXIT_TOOL_ERROR
    finally:
        log.close()
        signals.restore()
    status = done.report['status']
    print(f'run {done.report["run_id"]}: {status} ({report.RUN_LABELS[status]})', file=out)
    if done.report.get('status_reason'):
        print(f'reason: {done.report["status_reason"]}', file=out)
    print(f'report: {directory / REPORT_JSON}', file=out)
    print(f'markdown: {directory / REPORT_MARKDOWN}', file=out)
    if done.candidate_declarations is not None:
        print(f'candidate declarations: {directory / PROPOSED}', file=out)
    print(f'seal: {directory / SEAL}', file=out)
    return EXIT_REPORT


def cli_main():
    import sys
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, 'reconfigure'):
            stream.reconfigure(encoding='utf-8')
    sys.exit(main(sys.argv[1:], sys.stdout, sys.stderr))
