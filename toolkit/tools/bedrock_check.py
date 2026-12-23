"""Send only a synthetic structured-output probe. Never log credentials or provider text."""
import json
import os
from pathlib import Path
import sys

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from toolkit import bedrock


def main(args):
    if args != ['--live'] or os.environ.get('MAZ_LIVE_MODEL_TESTS') != '1':
        print('Live probe disabled. Requires --live and MAZ_LIVE_MODEL_TESTS=1.')
        return 2
    stage = 'identity and catalog'
    try:
        adapter = bedrock.connect()
        stage = 'invoke'
        result = adapter.probe()
        usage = result['usage']
        if not (all(result[k] is True for k in ('model_exists', 'account_available', 'structured_output'))
                and usage and usage[0] > 0 and usage[2] > 0):
            raise ValueError('incomplete probe')
        print(json.dumps(dict(result, region=bedrock.REGION, model=adapter.model_id)))
        return 0
    except Exception as error:
        print(json.dumps(dict(stage=stage, error=type(error).__name__)))
        return 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
