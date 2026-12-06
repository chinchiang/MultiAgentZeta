"""Pull the build images the support matrix pins, by digest, before anything needs them (TK-SUP-002, #145).

    python3 -I toolkit/tools/pull_build_images.py

Run by CI before the tests. Without it the first sandbox test pulls the image, late in the run, and a registry that
refuses shows up there as "the sandbox could not be started". Here a pull that fails is tried again a bounded
number of times, and what the registry said is printed each time. Exit status 0 when every build image is here
under the pinned digest; 1 when one could not be pulled, came under another digest, or the matrix pins none.
"""
import json
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
MATRIX = REPO / 'toolkit' / 'support-matrix.json'

# Waits between attempts, in seconds; one more attempt than waits. No refused pull has been measured recovering:
# the registry's documented limit for pulls without a login is an amount of data per month (Amazon ECR Public
# service quotas, read 2026-12-06), which a wait of this length does not clear. The retries are for a fault of the
# network or the registry that passes, and are kept short so that a refusal still ends this step within about a
# minute of waiting (10 + 30 = 40 s) rather than after the 35 minutes it took to surface before (#107).
WAITS = (10, 30)
# One pull. The only build image is under 5 MB; the limit is for a pull that hangs, not one that is slow.
PULL_SECONDS = 300


def _docker(args, timeout):
    """(exit code, output) of a Docker command; (None, why) when it did not complete."""
    try:
        done = subprocess.run(['docker', *args], capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired, UnicodeDecodeError) as e:
        return None, type(e).__name__
    return done.returncode, (done.stdout + done.stderr).strip()


def references(matrix):
    """([(name, 'image@digest', digest)], problems) of the matrix's build images. A matrix that pins no build
    image, or an entry without its image or digest, is a problem: nothing to pull is not the same as pulled."""
    images = matrix.get('build_images') if isinstance(matrix, dict) else None
    if not isinstance(images, dict) or not images:
        return [], ['the support matrix pins no build image']
    found, problems = [], []
    for name, pinned in sorted(images.items()):
        image = pinned.get('image') if isinstance(pinned, dict) else None
        digest = pinned.get('digest') if isinstance(pinned, dict) else None
        if not (isinstance(image, str) and image and isinstance(digest, str) and digest.startswith('sha256:')):
            problems.append(f'build image {name}: the support matrix does not pin its image and digest')
        else:
            found.append((name, f'{image}@{digest}', digest))
    return found, problems


def pull(reference, digest, docker=_docker, sleep=time.sleep, say=print):
    """Pull one image by digest and check what is here. Returns the problem, or None when the image is here
    under the pinned digest. Every attempt that fails is reported through `say` with what Docker answered."""
    attempts = len(WAITS) + 1
    for attempt in range(1, attempts + 1):
        code, said = docker(['pull', reference], PULL_SECONDS)
        if code == 0:
            break
        say(f'pull of {reference} failed (attempt {attempt} of {attempts}, exit {code}): {said}')
        if attempt == attempts:
            return f'{reference} could not be pulled in {attempts} attempts; the last answer was: {said}'
        sleep(WAITS[attempt - 1])
    code, said = docker(['image', 'inspect', '--format', '{{json .RepoDigests}}', reference], 60)
    try:
        here = json.loads(said) if code == 0 else None
    except ValueError:
        here = None
    if not isinstance(here, list):
        return f'{reference} was pulled but could not be inspected (exit {code}): {said}'
    if not any(isinstance(d, str) and d.endswith('@' + digest) for d in here):
        return f'{reference} is here under {here}, not under the pinned digest {digest}'
    return None


def main(out=sys.stdout, err=sys.stderr, docker=_docker, sleep=time.sleep, matrix_path=MATRIX):
    try:
        matrix = json.loads(Path(matrix_path).read_text(encoding='utf-8'))
    except (OSError, ValueError) as e:
        print(f'cannot read the support matrix: {e}', file=err)
        return 1
    found, problems = references(matrix)
    for name, reference, digest in found:
        problem = pull(reference, digest, docker, sleep, say=lambda line: print(line, file=err, flush=True))
        if problem:
            problems.append(f'build image {name}: {problem}')
        else:
            print(f'build image {name}: {reference} is here', file=out, flush=True)
    for problem in problems:
        print(f'build images not ready: {problem}', file=err)
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
